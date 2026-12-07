"""SQLite-backed OAuth 2.1 + PKCE authorization server provider for MCP."""

from __future__ import annotations

import hashlib
import html
import json
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

OAUTH_SCOPES: tuple[str, ...] = ("notes:read", "notes:write")
PENDING_AUTH_TTL_SECONDS = 600
AUTH_CODE_TTL_SECONDS = 300
CONSENT_PATH = "/oauth/consent"
CSRF_COOKIE_NAME = "sphinx_notes_oauth_csrf"
_SUBJECT = "owner"


def hash_token(raw_token: str) -> str:
    """Return a SHA-256 hex digest so raw bearer tokens are never stored."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _normalize_resource(url: str) -> str:
    return url.strip().rstrip("/")


@dataclass(slots=True)
class PendingAuthorization:
    """Short-lived state while waiting for owner consent in the browser."""

    request_id: str
    client_id: str
    client_name: str
    params: AuthorizationParams
    csrf_token: str
    expires_at: float


class SphinxOAuthProvider:
    """Single-owner OAuth 2.1 provider with SQLite client/token persistence.

    Implements ``OAuthAuthorizationServerProvider`` and ``TokenVerifier`` for
    MCP Streamable HTTP clients such as Gemini Web Custom Apps.
    """

    def __init__(
        self,
        *,
        db_path: Path,
        resource_url: str,
        issuer_url: str,
        access_token_ttl: int,
        refresh_token_ttl: int,
        allowed_redirect_hosts: tuple[str, ...] = (),
    ) -> None:
        self._db_path = db_path
        self._resource_url = _normalize_resource(resource_url)
        self._issuer_url = issuer_url.rstrip("/")
        self._access_token_ttl = access_token_ttl
        self._refresh_token_ttl = refresh_token_ttl
        self._allowed_redirect_hosts = frozenset(
            host.strip().lower()
            for host in allowed_redirect_hosts
            if host.strip()
        )
        self._pending: dict[str, PendingAuthorization] = {}
        self._auth_codes: dict[str, AuthorizationCode] = {}
        self._init_db()

    def _is_redirect_uri_allowed(self, redirect_uri: str) -> bool:
        if not self._allowed_redirect_hosts:
            return True
        host = (urlparse(redirect_uri).hostname or "").lower()
        return host in self._allowed_redirect_hosts

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._db_path, timeout=10.0)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                yield conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    metadata_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """,
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    token_type TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    resource TEXT,
                    subject TEXT
                )
                """,
            )

    def _prune_expired(self) -> None:
        now = time.time()
        expired_pending = [
            req_id
            for req_id, item in self._pending.items()
            if item.expires_at < now
        ]
        for req_id in expired_pending:
            self._pending.pop(req_id, None)

        expired_codes = [
            code
            for code, item in self._auth_codes.items()
            if item.expires_at < now
        ]
        for code in expired_codes:
            self._auth_codes.pop(code, None)

        with self._connect() as conn:
            conn.execute(
                "DELETE FROM oauth_tokens WHERE expires_at < ?",
                (int(now),),
            )

    async def get_client(
        self,
        client_id: str,
    ) -> OAuthClientInformationFull | None:
        """Load a registered OAuth client by client_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT metadata_json FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if row is None:
            return None
        return OAuthClientInformationFull.model_validate_json(
            row["metadata_json"],
        )

    async def register_client(
        self,
        client_info: OAuthClientInformationFull,
    ) -> None:
        """Persist a dynamically registered OAuth client."""
        if not client_info.client_id or not client_info.client_id.strip():
            raise ValueError("client_id is required")
        for uri in client_info.redirect_uris or []:
            if not self._is_redirect_uri_allowed(str(uri)):
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description="Redirect URI host is not allowed",
                )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_clients
                    (client_id, metadata_json, created_at)
                VALUES (?, ?, ?)
                """,
                (
                    client_info.client_id,
                    client_info.model_dump_json(),
                    time.time(),
                ),
            )

    async def authorize(
        self,
        client: OAuthClientInformationFull,
        params: AuthorizationParams,
    ) -> str:
        """Create a pending request and redirect to the owner consent form."""
        if not self._is_redirect_uri_allowed(str(params.redirect_uri)):
            raise AuthorizeError(
                error="invalid_request",
                error_description="Redirect URI host is not allowed",
            )
        self._prune_expired()
        request_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        client_name = client.client_name or client.client_id or "MCP Client"
        self._pending[request_id] = PendingAuthorization(
            request_id=request_id,
            client_id=client.client_id or "",
            client_name=client_name,
            params=params,
            csrf_token=csrf_token,
            expires_at=time.time() + PENDING_AUTH_TTL_SECONDS,
        )
        query = urlencode({"request_id": request_id})
        return f"{self._issuer_url}{CONSENT_PATH}?{query}"

    def get_pending_authorization(
        self,
        request_id: str,
    ) -> PendingAuthorization | None:
        """Return an active pending authorization request if unexpired."""
        self._prune_expired()
        return self._pending.get(request_id)

    def complete_authorization(
        self,
        pending: PendingAuthorization,
        *,
        approved: bool,
    ) -> str:
        """Finalize a pending authorization request and return redirect URL."""
        self._pending.pop(pending.request_id, None)
        params = pending.params
        if not approved:
            return construct_redirect_uri(
                str(params.redirect_uri),
                error="access_denied",
                error_description="Authorization denied by owner",
                state=params.state,
            )

        code = secrets.token_urlsafe(32)
        scopes = list(params.scopes) if params.scopes else list(OAUTH_SCOPES)
        resource = (
            _normalize_resource(params.resource)
            if params.resource
            else self._resource_url
        )
        self._auth_codes[code] = AuthorizationCode(
            code=code,
            scopes=scopes,
            expires_at=time.time() + AUTH_CODE_TTL_SECONDS,
            client_id=pending.client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=(
                params.redirect_uri_provided_explicitly
            ),
            resource=resource,
            subject=_SUBJECT,
        )
        return construct_redirect_uri(
            str(params.redirect_uri),
            code=code,
            state=params.state,
        )

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AuthorizationCode | None:
        """Load an active authorization code belonging to ``client``."""
        self._prune_expired()
        stored = self._auth_codes.get(authorization_code)
        if stored is None or stored.client_id != client.client_id:
            return None
        return stored

    def _issue_token_pair(
        self,
        *,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str | None,
    ) -> OAuthToken:
        now = int(time.time())
        raw_access = secrets.token_urlsafe(32)
        raw_refresh = secrets.token_urlsafe(32)
        access_exp = now + self._access_token_ttl
        refresh_exp = now + self._refresh_token_ttl
        scopes_json = json.dumps(scopes)
        effective_resource = (
            _normalize_resource(resource) if resource else self._resource_url
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oauth_tokens
                    (token_hash, token_type, client_id, scopes_json,
                     expires_at, resource, subject)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hash_token(raw_access),
                    "access",
                    client_id,
                    scopes_json,
                    access_exp,
                    effective_resource,
                    subject or _SUBJECT,
                ),
            )
            conn.execute(
                """
                INSERT INTO oauth_tokens
                    (token_hash, token_type, client_id, scopes_json,
                     expires_at, resource, subject)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hash_token(raw_refresh),
                    "refresh",
                    client_id,
                    scopes_json,
                    refresh_exp,
                    effective_resource,
                    subject or _SUBJECT,
                ),
            )

        return OAuthToken(
            access_token=raw_access,
            token_type="Bearer",  # noqa: S106
            expires_in=self._access_token_ttl,
            scope=" ".join(scopes),
            refresh_token=raw_refresh,
        )

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        """Consume an authorization code and mint access + refresh tokens."""
        self._auth_codes.pop(authorization_code.code, None)
        self._prune_expired()
        return self._issue_token_pair(
            client_id=client.client_id or authorization_code.client_id,
            scopes=list(authorization_code.scopes),
            resource=authorization_code.resource,
            subject=authorization_code.subject,
        )

    async def load_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: str,
    ) -> RefreshToken | None:
        """Load a valid refresh token belonging to ``client``."""
        digest = hash_token(refresh_token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT client_id, scopes_json, expires_at, resource, subject
                FROM oauth_tokens
                WHERE token_hash = ? AND token_type = 'refresh'
                """,
                (digest,),
            ).fetchone()
        if row is None or row["client_id"] != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=row["client_id"],
            scopes=json.loads(row["scopes_json"]),
            expires_at=row["expires_at"],
            resource=row["resource"],
            subject=row["subject"],
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        """Rotate a refresh token and issue a fresh access/refresh pair."""
        self._delete_token_hash(hash_token(refresh_token.token))
        self._prune_expired()
        return self._issue_token_pair(
            client_id=client.client_id or refresh_token.client_id,
            scopes=scopes,
            resource=refresh_token.resource,
            subject=refresh_token.subject,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        """Verify an OAuth access token by its SHA-256 digest and expiry."""
        digest = hash_token(token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT client_id, scopes_json, expires_at, resource, subject
                FROM oauth_tokens
                WHERE token_hash = ? AND token_type = 'access'
                """,
                (digest,),
            ).fetchone()
        if row is None:
            return None
        if row["expires_at"] < int(time.time()):
            self._delete_token_hash(digest)
            return None
        token_resource = row["resource"]
        if (
            token_resource
            and _normalize_resource(token_resource) != self._resource_url
        ):
            return None
        return AccessToken(
            token=token,
            client_id=row["client_id"],
            scopes=json.loads(row["scopes_json"]),
            expires_at=row["expires_at"],
            resource=token_resource,
            subject=row["subject"],
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verify an access token (TokenVerifier protocol alias)."""
        return await self.load_access_token(token)

    def _delete_token_hash(self, token_hash: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM oauth_tokens WHERE token_hash = ?",
                (token_hash,),
            )

    async def revoke_token(
        self,
        token: AccessToken | RefreshToken,
    ) -> None:
        """Revoke an access or refresh token (RFC 7009)."""
        self._delete_token_hash(hash_token(token.token))


def render_consent_page(
    pending: PendingAuthorization,
    *,
    error_message: str | None = None,
) -> str:
    """Render a minimal, CSP-safe HTML consent page for single-owner auth."""
    client_label = html.escape(pending.client_name)
    redirect_host = html.escape(
        urlparse(str(pending.params.redirect_uri)).netloc
        or str(pending.params.redirect_uri),
    )
    scopes = (
        ", ".join(pending.params.scopes)
        if pending.params.scopes
        else ", ".join(OAUTH_SCOPES)
    )
    scopes_escaped = html.escape(scopes)
    req_id = html.escape(pending.request_id)
    csrf = html.escape(pending.csrf_token)
    error_block = (
        f'<p class="err">{html.escape(error_message)}</p>'
        if error_message
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize Sphinx Notes MCP</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 440px;
           margin: 4rem auto; padding: 0 1rem; color: #111; }}
    .card {{ border: 1px solid #ddd; border-radius: 8px; padding: 1.5rem; }}
    .meta {{ background: #f6f8fa; padding: 0.75rem; border-radius: 6px;
             font-size: 0.9rem; margin: 1rem 0; }}
    .err {{ color: #b91c1c; font-weight: 600; }}
    label {{ display: block; font-weight: 600; margin-bottom: 0.4rem; }}
    input[type="password"] {{ width: 100%; padding: 0.5rem;
                              box-sizing: border-box; margin-bottom: 1rem; }}
    .actions {{ display: flex; gap: 0.75rem; }}
    button {{ padding: 0.55rem 1.1rem; border-radius: 6px; cursor: pointer;
              border: 1px solid #ccc; font-weight: 600; }}
    button.approve {{ background: #1d4ed8; color: #fff;
                      border-color: #1d4ed8; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize MCP Client</h1>
    <p><strong>{client_label}</strong> requests access to Sphinx Notes.</p>
    <div class="meta">
      <div><strong>Redirect host:</strong> {redirect_host}</div>
      <div><strong>Scopes:</strong> {scopes_escaped}</div>
    </div>
    {error_block}
    <form method="post" action="{CONSENT_PATH}">
      <input type="hidden" name="request_id" value="{req_id}">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <label for="password">Owner secret</label>
      <input id="password" name="password" type="password"
             autocomplete="current-password" autofocus>
      <div class="actions">
        <button type="submit" name="action" value="approve"
                class="approve">Approve</button>
        <button type="submit" name="action" value="deny">Deny</button>
      </div>
    </form>
  </div>
</body>
</html>
"""
