# Sphinx Notes (Rust Nightly + Axum + rmcp + libgit2 + Sphinx)

Self-hosted Sphinx + MyST Markdown knowledge base with separated **build** and
**serving** layers: a Rust nightly server (`axum`, `rmcp`, `git2`, `rusqlite`)
handles REST, Streamable HTTP MCP, OAuth 2.1 + PKCE, atomic in-process Git
commits/rollbacks, and static HTML serving, while a portless Python Sphinx
sidecar compiles Markdown into static HTML.

## Architecture

- **`api` service** (`sphinx-notes serve-api`, Rust nightly, port `8001`):
  serves Bearer/OAuth-authenticated REST endpoints, `/mcp` (Streamable HTTP
  MCP), and OAuth 2.1 routes, validating note paths and committing/reverting
  inside `docs/.git` in-process via vendored `libgit2` (`git2`).
- **`docs` service** (`sphinx-notes serve-docs`, same Rust image, port `8000`):
  runs with `read_only: true`, zero secrets, and read-only access to the
  compiled HTML volume, serving compressed (`gzip`/`br`) Sphinx documentation.
- **`sphinx` service** (`Dockerfile.sphinx`, Python 3.15, `network_mode: none`):
  portless build-only sidecar that mounts `./docs` read-only, runs incremental
  `sphinx-build` (MyST Markdown, Read the Docs theme, Mermaid diagrams via
  `sphinxcontrib-mermaid`, code block copy buttons via `sphinx-copybutton`) on
  filesystem changes via `watchfiles`, and atomically swaps the `current`
  release symlink in the shared HTML volume.

## Quick Start (Containers: `nerdctl` or `docker`)

1. Initialize the local `docs/` Git repository and `.env` file:

   ```bash
   bash scripts/init_docs.sh
   ```

2. Build and launch all services (defaults to `127.0.0.1` only):

   ```bash
   # containerd / nerdctl (rootless or rootful)
   nerdctl compose up -d --build

   # Docker
   docker compose up -d --build
   ```

3. Open the compiled Sphinx documentation at `http://127.0.0.1:8000/`.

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
hostname so MCP DNS rebinding protection accepts requests to that host.
On a trusted LAN, the read-only Sphinx HTML viewer (`8000`) requires no auth
and carries zero secrets, while API and MCP writes (`8001`) remain protected by
`API_TOKEN` (and optional OAuth 2.1).

## Public Network Deployment (Nginx, Gemini & Claude Remote MCP)

When exposing MCP to the public internet, keep `API_BIND_HOST=127.0.0.1` in
`.env` and expose **only** `/mcp` (and OAuth 2.1 routes) through Nginx with TLS
and IP allowlisting. Keep the read-only Sphinx HTML viewer (`8000`) off the
public internet (bind `DOCS_BIND_HOST` to your LAN IP for direct LAN viewing,
or `127.0.0.1` for VPN/SSH tunnel access). Sample configurations live in:

- `deploy/nginx/sphinx-notes.conf.example` (HTTPS vhost for `mcp.example.com`
  with unbuffered SSE `/mcp` proxying, rate limiting, IP allowlist, and `404`
  on all non-MCP/OAuth paths)
- `deploy/nginx/allowed-ips.conf.example` (including optional Anthropic
  outbound IPv4 ranges for `claude.ai` remote MCP connectors)
- `scripts/generate_google_allowlist.py`

Update `.env` on the host to allow the public MCP domain and enable OAuth 2.1:

```ini
MCP_ALLOWED_HOSTS=127.0.0.1:*,localhost:*,mcp.example.com,mcp.example.com:*
MCP_ALLOWED_ORIGINS=https://mcp.example.com
OAUTH_ISSUER_URL=https://mcp.example.com
# Optional: defaults to API_TOKEN if left empty
OAUTH_ADMIN_PASSWORD=
# Optional: restrict OAuth redirects to Gemini / Claude callback hosts
OAUTH_ALLOWED_REDIRECT_HOSTS=oauth-redirect.googleusercontent.com,oauth-redirect-sandbox.googleusercontent.com,oauth-redirect-test.googleusercontent.com,claude.ai,claude.com
# Set to false after linking clients to disable /register
OAUTH_ALLOW_REGISTRATION=true
```

When `OAUTH_ISSUER_URL` is set, the server exposes RFC 9728 Protected Resource
Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client
Registration (`/register`), PKCE `S256` authorization + owner consent
(`/authorize`, `/oauth/consent`), rotating refresh tokens (`/token`), and
revocation (`/revoke`) while continuing to accept static `API_TOKEN` for CLI
clients and REST calls. OAuth clients and SHA-256 token digests persist in
`./data/oauth.db` (SQLite `WAL` mode) across container restarts.

To connect from **Gemini Web (`gemini.google.com`)**:
1. Open `https://gemini.google.com` -> **Settings** -> **Connected Apps** ->
   **Custom apps** -> **Add a custom app** (or debug at `gemini.google.com/devmode`).
2. Enter `https://mcp.example.com/mcp`.
3. Approve access on the consent page using `OAUTH_ADMIN_PASSWORD` (or
   `API_TOKEN`).

To connect from **Claude (`claude.ai`)**:
1. Allow Anthropic's outbound IPv4 ranges (`160.79.104.0/21`, `153.61.208.0/20`)
   in Nginx and include `claude.ai,claude.com` in `OAUTH_ALLOWED_REDIRECT_HOSTS`.
2. Add `https://mcp.example.com/mcp` as a custom connector and approve consent.

### Choosing Source IPs for Remote Clients

- **Local clients (Antigravity CLI/IDE, Gemini CLI, local SDK)**: MCP requests
  originate from **your own machine's public IP** (or VPN/Tailscale gateway).
- **Cloud-hosted Gemini Enterprise / Vertex AI**: Route egress through **Agent
  Gateway + VPC + Cloud NAT** with reserved static IP(s) and allowlist those
  Cloud NAT IP(s).
- **Optional broad Google service allowlist**: Generate Google's service ranges
  (`goog.json` minus `cloud.json`) via:

  ```bash
  python3 scripts/generate_google_allowlist.py \
    > /etc/nginx/snippets/google-service-ips.conf
  ```

### Container File Ownership Note

- **Rootless `nerdctl`**: Container UID `0` maps directly to your host user
  UID via user namespaces, so files committed into `./docs` are owned by your
  host user automatically.
- **Rootful Docker**: Ensure `./docs` is writable by the target UID and
  override `user:` in a local Compose override file if needed.

## Local Development (Rust Nightly + Sphinx `.venv`)

```bash
# 1. Rust checks (tracked via rust-toolchain.toml -> nightly)
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release

# 2. Sphinx builder & script checks
python3 -m venv .venv
.venv/bin/pip install -r sphinx/requirements.txt ruff pre-commit
.venv/bin/pre-commit install
bash scripts/init_docs.sh
.venv/bin/ruff check scripts/
.venv/bin/ruff format --check scripts/
DOCS_DIR=docs HTML_ROOT=.build/html DOCTREES_DIR=.build/doctrees \
  .venv/bin/python scripts/sphinx_builder.py --once
```

Run locally in a single Rust process (loopback only):

```bash
set -a && source .env && set +a
API_LISTEN_ADDR=127.0.0.1:8001 \
DOCS_LISTEN_ADDR=127.0.0.1:8000 \
DOCS_HTML_DIR=.build/html/current \
  cargo run -- serve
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
