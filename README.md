# Sphinx Notes (FastAPI + MCP v2 + Git)

Self-hosted Sphinx + MyST Markdown knowledge base with a Bearer-authenticated
FastAPI REST API, Streamable HTTP MCP v2 server, and atomic Git commits and
rollbacks.

## Architecture

- **`api` service** (`gunicorn` + `uvicorn-worker`, `-w 1`): serves REST
  endpoints and `/mcp` (Streamable HTTP MCP v2), validates note paths, and
  commits/reverts changes inside `docs/.git` under an async lock.
- **`docs` service** (`sphinx-autobuild` + `myst-parser`): mounts `docs/`
  read-only and serves live-reloading HTML documentation.

## Quick Start (Containers: `nerdctl` or `docker`)

1. Initialize the local `docs/` Git repository and `.env` file:

   ```bash
   bash scripts/init_docs.sh
   ```

2. Build and launch both services (defaults to `127.0.0.1` only):

   ```bash
   # containerd / nerdctl (rootless or rootful)
   nerdctl compose up -d --build

   # Docker
   docker compose up -d --build
   ```

3. Open the live-reloading documentation at `http://127.0.0.1:8000/`.

## Deploying on a LAN Host

Copy the repository to the target host, run `bash scripts/init_docs.sh`, and
update `.env` on that host:

```ini
API_TOKEN=<strong-random-token>
API_BIND_HOST=0.0.0.0
DOCS_BIND_HOST=0.0.0.0
MCP_ALLOWED_HOSTS=127.0.0.1:*,localhost:*,192.0.2.10:*,notes.local:*
MCP_ALLOWED_ORIGINS=http://127.0.0.1:*,http://localhost:*,http://192.0.2.10:*
```

Replace `192.0.2.10` / `notes.local` with your server's actual LAN IP or
hostname so MCP v2 DNS rebinding protection accepts requests to that host.
On a trusted LAN, the read-only Sphinx HTML viewer (`8000`) requires no auth,
while API and MCP writes (`8001`) remain protected by `API_TOKEN`.

## Public Network Deployment (Nginx & Gemini Source IPs)

When exposing MCP to the public internet, keep `API_BIND_HOST=127.0.0.1` in
`.env` and expose **only** `/mcp` through Nginx with TLS and IP allowlisting.
Keep the read-only Sphinx HTML viewer (`8000`) off the public internet (set
`DOCS_BIND_HOST` to your LAN IP for direct LAN viewing without auth, or keep
`127.0.0.1` for VPN/SSH tunnel access). Sample configurations are provided in:

- `deploy/nginx/sphinx-notes.conf.example` (HTTPS vhost for `mcp.example.com`
  with unbuffered SSE `/mcp` proxying, rate limiting, IP allowlist, optional
  mTLS, and `404` on all other paths)
- `deploy/nginx/allowed-ips.conf.example`
- `scripts/generate_google_allowlist.py`

Update `.env` on the public host to allow the public MCP domain (and enable
OAuth 2.1 + PKCE if connecting from `gemini.google.com` Custom Apps):

```ini
MCP_ALLOWED_HOSTS=127.0.0.1:*,localhost:*,mcp.example.com,mcp.example.com:*
MCP_ALLOWED_ORIGINS=https://mcp.example.com
OAUTH_ISSUER_URL=https://mcp.example.com
# Optional: defaults to API_TOKEN if left empty
OAUTH_ADMIN_PASSWORD=
# Optional: restrict OAuth redirects to Google's callback host
OAUTH_ALLOWED_REDIRECT_HOSTS=oauth-redirect.googleusercontent.com
# Set to false after linking gemini.google.com to disable /register
OAUTH_ALLOW_REGISTRATION=true
```

When `OAUTH_ISSUER_URL` is set, the API server exposes RFC 9728 Protected
Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic
Client Registration (`/register`), PKCE `S256` authorization + owner consent
(`/authorize`, `/oauth/consent`), rotating refresh tokens (`/token`), and
revocation (`/revoke`) while continuing to accept static `API_TOKEN` for CLI
clients and REST calls. OAuth clients and SHA-256 token digests persist in
`./data/oauth.db` across container restarts.

To connect from **Gemini Web (`gemini.google.com`)**:
1. Open `https://gemini.google.com` -> **Settings** -> **Connected Apps** ->
   **Custom apps** -> **Add a custom app** (or debug at `gemini.google.com/devmode`).
2. Enter `https://mcp.example.com/mcp`.
3. Approve access on the consent page using your `OAUTH_ADMIN_PASSWORD` (or
   `API_TOKEN`).

### Choosing Source IPs for Gemini Clients

- **Local clients (Antigravity CLI/IDE, Gemini CLI, local SDK)**: MCP requests
  originate from **your own machine's public IP** (or VPN/Tailscale gateway),
  not from Google's servers. Allowlist your client/VPN IP(s).
- **Cloud-hosted Gemini Enterprise / Vertex AI**: Outbound traffic defaults to
  a shared dynamic Google IP pool. Google does not publish a small static IP
  list dedicated solely to Gemini MCP. For strict IP allowlisting, route Gemini
  Enterprise egress through **Agent Gateway + VPC + Cloud NAT** with reserved
  static IP(s) and allowlist only those Cloud NAT IP(s).
- **Optional broad Google service allowlist**: As defense-in-depth alongside
  HTTPS and strong Bearer tokens (and optional mTLS), you can periodically
  generate Google's service ranges (`goog.json` minus `cloud.json`) via:

  ```bash
  python3 scripts/generate_google_allowlist.py \
    > /etc/nginx/snippets/google-service-ips.conf
  ```

### Container File Ownership Note

- **Rootless `nerdctl`**: Container UID `0` maps directly to your host user
  UID via user namespaces, so files committed into `./docs` are owned by your
  host user automatically.
- **Rootful Docker**: If you want `./docs` files owned by a non-root host user,
  ensure `./docs` is writable by that UID and override `user:` in a local
  Compose override file.

## Local Development (`.venv`)

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pre-commit install
bash scripts/init_docs.sh

# Lint, format check, test with branch coverage, and strict Sphinx build
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pytest -v
.venv/bin/sphinx-build -b html -W docs .build/sphinx
```

Run services directly from `.venv` (loopback only):

```bash
set -a && source .env && set +a
.venv/bin/gunicorn sphinx_notes.app:app \
  -k uvicorn_worker.UvicornWorker -w 1 -b 127.0.0.1:8001

# In a second terminal:
.venv/bin/sphinx-autobuild docs .build/sphinx \
  --host 127.0.0.1 --port 8000 --re-ignore "(^|/)\.git(/|$)"
```

## API & MCP Usage

```bash
# Health check (no auth required)
curl http://127.0.0.1:8001/health

# Create or update a note
curl -X PUT http://127.0.0.1:8001/notes/notes/hello.md \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"content": "# Hello\n\nWritten via API.\n", "message": "add hello note"}'

# Inspect Git history
curl -H "Authorization: Bearer ${API_TOKEN}" \
  "http://127.0.0.1:8001/git/log?limit=5"

# Revert a commit
curl -X POST http://127.0.0.1:8001/git/revert \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"commit_hash": "<commit-hash>"}'
```

Point any Streamable HTTP MCP client to:
- **URL**: `http://127.0.0.1:8001/mcp` (or `http://<lan-host>:8001/mcp`)
- **Header**: `Authorization: Bearer <API_TOKEN>`
