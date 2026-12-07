"""Unit and integration tests for OAuth 2.1 + PKCE support."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from sphinx_notes import Settings, create_app
from sphinx_notes.oauth import (
    CONSENT_PATH,
    SphinxOAuthProvider,
    hash_token,
)

STATIC_TOKEN = "static-cli-token"
ADMIN_SECRET = "owner-consent-password"
ISSUER = "https://mcp.example.com"
REDIRECT_URI = "https://oauth-redirect.googleusercontent.com/r/test-app"


def _pkce_pair(
    verifier: str = "test-pkce-verifier-0123456789abcdef",
) -> tuple[
    str,
    str,
]:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def _parse_mcp_payload(response: httpx.Response) -> dict[str, Any]:
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                raw = line.removeprefix("data:").strip()
                if raw:
                    return json.loads(raw)
        raise AssertionError(f"No SSE data frame in body: {response.text!r}")
    return response.json()


def _oauth_settings(
    docs_repo: Path,
    db_path: Path,
    *,
    api_token: str = STATIC_TOKEN,
    admin_password: str = ADMIN_SECRET,
    access_ttl: int = 3600,
    refresh_ttl: int = 86400,
    allow_registration: bool = True,
    allowed_redirect_hosts: tuple[str, ...] = (),
) -> Settings:
    return Settings(
        docs_dir=docs_repo,
        api_token=api_token,
        mcp_allowed_hosts=(
            "127.0.0.1:*",
            "mcp.example.com",
            "mcp.example.com:*",
        ),
        mcp_allowed_origins=("https://mcp.example.com",),
        oauth_issuer_url=ISSUER,
        oauth_admin_password=admin_password,
        oauth_db_path=db_path,
        oauth_access_token_ttl=access_ttl,
        oauth_refresh_token_ttl=refresh_ttl,
        oauth_allow_registration=allow_registration,
        oauth_allowed_redirect_hosts=allowed_redirect_hosts,
    )


def _register_dcr_client(
    client: TestClient,
    *,
    auth_method: str = "client_secret_post",
) -> dict[str, Any]:
    res = client.post(
        "/register",
        json={
            "client_name": "Gemini Test Client",
            "redirect_uris": [REDIRECT_URI],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def _extract_hidden_field(html_body: str, name: str) -> str:
    match = re.search(
        rf'name="{re.escape(name)}" value="([^"]+)"',
        html_body,
    )
    assert match is not None, f"Missing hidden input {name!r}"
    return match.group(1)


def _complete_pkce_flow(
    client: TestClient,
    reg: dict[str, Any],
    *,
    verifier: str,
    challenge: str,
    state: str = "state-xyz",
    secret: str = ADMIN_SECRET,
) -> dict[str, Any]:
    auth_res = client.get(
        "/authorize",
        params={
            "client_id": reg["client_id"],
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "resource": f"{ISSUER}/mcp",
        },
        follow_redirects=False,
    )
    assert auth_res.status_code == 302
    consent_url = urlparse(auth_res.headers["location"])
    assert consent_url.path == CONSENT_PATH
    request_id = parse_qs(consent_url.query)["request_id"][0]

    form_res = client.get(CONSENT_PATH, params={"request_id": request_id})
    assert form_res.status_code == 200
    assert "Gemini Test Client" in form_res.text
    csp = form_res.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in csp
    assert "form-action" not in csp
    assert form_res.headers["X-Frame-Options"] == "DENY"
    csrf = _extract_hidden_field(form_res.text, "csrf_token")

    approve_res = client.post(
        CONSENT_PATH,
        data={
            "request_id": request_id,
            "csrf_token": csrf,
            "action": "approve",
            "password": secret,
        },
        follow_redirects=False,
    )
    assert approve_res.status_code == 302
    callback = urlparse(approve_res.headers["location"])
    assert f"{callback.scheme}://{callback.netloc}{callback.path}" == (
        REDIRECT_URI
    )
    cb_params = parse_qs(callback.query)
    assert cb_params["state"] == [state]
    code = cb_params["code"][0]

    token_data: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "client_id": reg["client_id"],
        "code_verifier": verifier,
    }
    if reg.get("client_secret"):
        token_data["client_secret"] = reg["client_secret"]

    token_res = client.post("/token", data=token_data)
    assert token_res.status_code == 200, token_res.text
    return token_res.json()


def test_oauth_discovery_dcr_pkce_mcp_refresh_revoke_and_persistence(
    docs_repo: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "oauth" / "oauth.db"
    settings = _oauth_settings(docs_repo, db_path)
    app = create_app(settings)

    with TestClient(app, base_url=ISSUER) as client:
        # 1. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate.
        unauth = client.post("/mcp", json={})
        assert unauth.status_code == 401
        expected_meta = f"{ISSUER}/.well-known/oauth-protected-resource/mcp"
        assert (
            f'resource_metadata="{expected_meta}"'
            in (unauth.headers["www-authenticate"])
        )

        # 2. Protected resource & authorization server metadata discovery.
        for pr_path in (
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource",
        ):
            pr_res = client.get(pr_path)
            assert pr_res.status_code == 200
            pr_json = pr_res.json()
            assert pr_json["resource"] == f"{ISSUER}/mcp"
            assert pr_json["authorization_servers"] == [ISSUER]

        for as_path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            as_res = client.get(as_path)
            assert as_res.status_code == 200
            as_json = as_res.json()
            assert as_json["issuer"] == ISSUER
            assert as_json["authorization_endpoint"] == f"{ISSUER}/authorize"
            assert as_json["token_endpoint"] == f"{ISSUER}/token"
            assert as_json["registration_endpoint"] == f"{ISSUER}/register"
            assert as_json["revocation_endpoint"] == f"{ISSUER}/revoke"
            assert as_json["code_challenge_methods_supported"] == ["S256"]

        # 3. Dynamic Client Registration + PKCE S256 token issuance.
        reg = _register_dcr_client(client)
        verifier, challenge = _pkce_pair()
        tokens = _complete_pkce_flow(
            client,
            reg,
            verifier=verifier,
            challenge=challenge,
        )
        access_token = tokens["access_token"]
        refresh_token = tokens["refresh_token"]
        assert tokens["token_type"].lower() == "bearer"

        # 4. Raw tokens are never stored in SQLite (only SHA-256 digests).
        with closing(sqlite3.connect(db_path)) as conn:
            hashes = {
                row[0]
                for row in conn.execute("SELECT token_hash FROM oauth_tokens")
            }
        assert hash_token(access_token) in hashes
        assert hash_token(refresh_token) in hashes
        assert access_token not in hashes
        assert refresh_token not in hashes

        # 5. OAuth access token works against /mcp Streamable HTTP.
        mcp_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        init_res = client.post(
            "/mcp",
            headers=mcp_headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "gemini-web", "version": "1.0"},
                },
            },
            follow_redirects=False,
        )
        assert init_res.status_code == 200
        assert "result" in _parse_mcp_payload(init_res)

        # 6. Static API_TOKEN continues working simultaneously.
        static_res = client.get(
            "/notes",
            headers={"Authorization": f"Bearer {STATIC_TOKEN}"},
        )
        assert static_res.status_code == 200

    # 7. Simulate container restart: new app instance reuses SQLite state.
    restarted_app = create_app(settings)
    with TestClient(restarted_app, base_url=ISSUER) as restarted_client:
        # Existing access token still works after restart.
        ok_after_restart = restarted_client.get(
            "/notes",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert ok_after_restart.status_code == 200

        # Refresh token rotates both access and refresh tokens.
        refreshed = restarted_client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert refreshed.status_code == 200, refreshed.text
        new_tokens = refreshed.json()
        assert new_tokens["access_token"] != access_token
        assert new_tokens["refresh_token"] != refresh_token

        # Old refresh token cannot be reused after rotation.
        reused = restarted_client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert reused.status_code == 400

        # Revoking the new access token immediately blocks it.
        rev_res = restarted_client.post(
            "/revoke",
            data={
                "token": new_tokens["access_token"],
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert rev_res.status_code == 200
        revoked_check = restarted_client.get(
            "/notes",
            headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
        )
        assert revoked_check.status_code == 401


def test_oauth_consent_security_errors_deny_and_pkce_failure(
    docs_repo: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "oauth.db"
    app = create_app(_oauth_settings(docs_repo, db_path))

    with TestClient(app, base_url=ISSUER) as client:
        reg = _register_dcr_client(client, auth_method="none")
        verifier, challenge = _pkce_pair("public-client-pkce-verifier-987654")

        # Invalid/unknown request_id rejected on GET and POST.
        assert (
            client.get(CONSENT_PATH, params={"request_id": "bad"}).status_code
            == 400
        )
        assert (
            client.post(CONSENT_PATH, data={"request_id": "bad"}).status_code
            == 400
        )

        # Start authorize flow.
        auth_res = client.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "deny-test",
            },
            follow_redirects=False,
        )
        req_id = parse_qs(urlparse(auth_res.headers["location"]).query)[
            "request_id"
        ][0]
        form_res = client.get(CONSENT_PATH, params={"request_id": req_id})
        csrf = _extract_hidden_field(form_res.text, "csrf_token")

        # CSRF mismatch -> 403.
        bad_csrf = client.post(
            CONSENT_PATH,
            data={
                "request_id": req_id,
                "csrf_token": "wrong-csrf",
                "action": "approve",
                "password": ADMIN_SECRET,
            },
            follow_redirects=False,
        )
        assert bad_csrf.status_code == 403

        # Wrong password -> 401, request remains active for retry or deny.
        bad_pw = client.post(
            CONSENT_PATH,
            data={
                "request_id": req_id,
                "csrf_token": csrf,
                "action": "approve",
                "password": "wrong-password",
            },
            follow_redirects=False,
        )
        assert bad_pw.status_code == 401
        assert "Invalid owner secret." in bad_pw.text

        # Deny -> 302 with error=access_denied and original state.
        deny_res = client.post(
            CONSENT_PATH,
            data={
                "request_id": req_id,
                "csrf_token": csrf,
                "action": "deny",
                "password": "",
            },
            follow_redirects=False,
        )
        assert deny_res.status_code == 302
        deny_qs = parse_qs(urlparse(deny_res.headers["location"]).query)
        assert deny_qs["error"] == ["access_denied"]
        assert deny_qs["state"] == ["deny-test"]

        # New flow verifying wrong PKCE code_verifier is rejected.
        auth_2 = client.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "pkce-fail",
            },
            follow_redirects=False,
        )
        req_2 = parse_qs(urlparse(auth_2.headers["location"]).query)[
            "request_id"
        ][0]
        form_2 = client.get(CONSENT_PATH, params={"request_id": req_2})
        csrf_2 = _extract_hidden_field(form_2.text, "csrf_token")
        ok_2 = client.post(
            CONSENT_PATH,
            data={
                "request_id": req_2,
                "csrf_token": csrf_2,
                "action": "approve",
                "password": ADMIN_SECRET,
            },
            follow_redirects=False,
        )
        code = parse_qs(urlparse(ok_2.headers["location"]).query)["code"][0]

        bad_pkce = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "client_id": reg["client_id"],
                "code_verifier": "completely-wrong-verifier-value",
            },
        )
        assert bad_pkce.status_code == 400
        assert bad_pkce.json()["error"] == "invalid_grant"

        # Valid verifier succeeds for public client without client_secret.
        good_pkce = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "client_id": reg["client_id"],
                "code_verifier": verifier,
            },
        )
        assert good_pkce.status_code == 200

        # Authorization code cannot be replayed.
        replay = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "client_id": reg["client_id"],
                "code_verifier": verifier,
            },
        )
        assert replay.status_code == 400


def test_oauth_consent_fails_closed_when_secret_unset(
    docs_repo: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "oauth.db"
    app = create_app(
        _oauth_settings(docs_repo, db_path, api_token="", admin_password=""),
    )
    with TestClient(app, base_url=ISSUER) as client:
        reg = _register_dcr_client(client)
        _, challenge = _pkce_pair()
        auth_res = client.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        req_id = parse_qs(urlparse(auth_res.headers["location"]).query)[
            "request_id"
        ][0]
        form_res = client.get(CONSENT_PATH, params={"request_id": req_id})
        csrf = _extract_hidden_field(form_res.text, "csrf_token")
        res = client.post(
            CONSENT_PATH,
            data={
                "request_id": req_id,
                "csrf_token": csrf,
                "action": "approve",
                "password": "anything",
            },
            follow_redirects=False,
        )
        assert res.status_code == 503


def test_oauth_provider_edge_cases_expiry_and_resource_binding(
    tmp_path: Path,
) -> None:
    provider = SphinxOAuthProvider(
        db_path=tmp_path / "edge.db",
        resource_url=f"{ISSUER}/mcp",
        issuer_url=ISSUER,
        access_token_ttl=60,
        refresh_token_ttl=120,
    )

    # register_client requires non-empty client_id.
    no_id_client = OAuthClientInformationFull(
        client_id="   ",
        redirect_uris=[AnyUrl(REDIRECT_URI)],
    )
    with pytest.raises(ValueError, match="client_id is required"):
        asyncio.run(provider.register_client(no_id_client))

    client_a = OAuthClientInformationFull(
        client_id="client-a",
        redirect_uris=[AnyUrl(REDIRECT_URI)],
    )
    client_b = OAuthClientInformationFull(
        client_id="client-b",
        redirect_uris=[AnyUrl(REDIRECT_URI)],
    )
    asyncio.run(provider.register_client(client_a))
    assert asyncio.run(provider.get_client("missing-client")) is None

    # Authorize and manually expire pending request -> pruned on lookup.
    params = AuthorizationParams(
        state="s1",
        scopes=["notes:read"],
        code_challenge="challenge",
        redirect_uri=AnyUrl(REDIRECT_URI),
        redirect_uri_provided_explicitly=True,
        resource="https://other.example.com/mcp",
    )
    url = asyncio.run(provider.authorize(client_a, params))
    req_id = parse_qs(urlparse(url).query)["request_id"][0]
    pending = provider.get_pending_authorization(req_id)
    assert pending is not None
    pending.expires_at = time.time() - 10
    assert provider.get_pending_authorization(req_id) is None

    # Create valid code, verify cross-client isolation & expiration pruning.
    url2 = asyncio.run(provider.authorize(client_a, params))
    req_id2 = parse_qs(urlparse(url2).query)["request_id"][0]
    pending2 = provider.get_pending_authorization(req_id2)
    assert pending2 is not None
    cb = provider.complete_authorization(pending2, approved=True)
    code = parse_qs(urlparse(cb).query)["code"][0]

    assert (
        asyncio.run(provider.load_authorization_code(client_b, code)) is None
    )
    loaded = asyncio.run(provider.load_authorization_code(client_a, code))
    assert loaded is not None

    # Exchange code issued for a DIFFERENT resource -> verify_token rejects it.
    other_tokens = asyncio.run(
        provider.exchange_authorization_code(client_a, loaded),
    )
    assert (
        asyncio.run(provider.verify_token(other_tokens.access_token)) is None
    )
    assert (
        asyncio.run(
            provider.load_refresh_token(client_b, other_tokens.refresh_token),
        )
        is None
    )

    # Expired code pruning branch.
    url3 = asyncio.run(provider.authorize(client_a, params))
    req_id3 = parse_qs(urlparse(url3).query)["request_id"][0]
    pending3 = provider.get_pending_authorization(req_id3)
    assert pending3 is not None
    cb3 = provider.complete_authorization(pending3, approved=True)
    code3 = parse_qs(urlparse(cb3).query)["code"][0]
    provider._auth_codes[code3].expires_at = time.time() - 10
    assert (
        asyncio.run(provider.load_authorization_code(client_a, code3)) is None
    )

    # Expired access token returns None and deletes row.
    expired_provider = SphinxOAuthProvider(
        db_path=tmp_path / "edge.db",
        resource_url=f"{ISSUER}/mcp",
        issuer_url=ISSUER,
        access_token_ttl=-5,
        refresh_token_ttl=120,
    )
    expired_pair = expired_provider._issue_token_pair(
        client_id="client-a",
        scopes=["notes:read"],
        resource=f"{ISSUER}/mcp",
        subject="owner",
    )
    assert (
        asyncio.run(expired_provider.verify_token(expired_pair.access_token))
        is None
    )
    assert (
        asyncio.run(expired_provider.verify_token(expired_pair.access_token))
        is None
    )
    assert (
        asyncio.run(
            expired_provider.load_refresh_token(client_a, "nonexistent"),
        )
        is None
    )


def test_oauth_lockdown_registration_and_redirect_host_allowlist(
    docs_repo: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "lockdown.db"
    strict_settings = _oauth_settings(
        docs_repo,
        db_path,
        allow_registration=True,
        allowed_redirect_hosts=("oauth-redirect.googleusercontent.com",),
    )

    with TestClient(create_app(strict_settings), base_url=ISSUER) as client:
        # Disallowed redirect_uri host rejected at DCR time.
        bad_reg = client.post(
            "/register",
            json={
                "client_name": "Untrusted",
                "redirect_uris": ["https://evil.example.com/cb"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert bad_reg.status_code == 400
        assert bad_reg.json()["error"] == "invalid_redirect_uri"

        # Allowed Google callback host registers and completes PKCE cleanly.
        reg = _register_dcr_client(client)
        verifier, challenge = _pkce_pair("strict-host-pkce-verifier-01234567")
        tokens = _complete_pkce_flow(
            client,
            reg,
            verifier=verifier,
            challenge=challenge,
        )

    # Pre-existing client with a now-disallowed redirect host is rejected on
    # /authorize if allowed_redirect_hosts is tightened later.
    tighter_settings = _oauth_settings(
        docs_repo,
        db_path,
        allow_registration=False,
        allowed_redirect_hosts=("other-allowed.example.com",),
    )
    with TestClient(
        create_app(tighter_settings),
        base_url=ISSUER,
    ) as locked_client:
        # /register is absent from public paths (401) and routes (404).
        reg_payload = {
            "client_name": "Late Client",
            "redirect_uris": ["https://other-allowed.example.com/cb"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        }
        assert locked_client.post(
            "/register", json=reg_payload
        ).status_code == (401)
        assert (
            locked_client.post(
                "/register",
                headers={"Authorization": f"Bearer {STATIC_TOKEN}"},
                json=reg_payload,
            ).status_code
            == 404
        )
        meta = locked_client.get("/.well-known/oauth-authorization-server")
        assert "registration_endpoint" not in meta.json()

        # /authorize rejects redirect URI outside allowed_redirect_hosts.
        _, challenge2 = _pkce_pair("blocked-authorize-verifier-01234567")
        blocked_auth = locked_client.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "code_challenge": challenge2,
                "code_challenge_method": "S256",
                "state": "s-blocked",
            },
            follow_redirects=False,
        )
        assert blocked_auth.status_code == 302
        qs = parse_qs(urlparse(blocked_auth.headers["location"]).query)
        assert qs["error"] == ["invalid_request"]

        # Existing registered client can still refresh and use /mcp.
        refreshed = locked_client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert refreshed.status_code == 200
        tok = refreshed.json()["access_token"]
        assert (
            locked_client.get(
                "/notes",
                headers={"Authorization": f"Bearer {tok}"},
            ).status_code
            == 200
        )
