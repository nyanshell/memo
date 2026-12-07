#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCS_DIR="${ROOT_DIR}/docs"
ENV_FILE="${ROOT_DIR}/.env"
AUTHOR_NAME="${GIT_AUTHOR_NAME:-LLM Notes Bot}"
AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-bot@localhost}"

mkdir -p "${DOCS_DIR}/notes"

if [[ ! -f "${DOCS_DIR}/conf.py" ]]; then
  cat <<'EOF' > "${DOCS_DIR}/conf.py"
"""Sphinx configuration for the local Markdown knowledge base."""

project = "Notes"
extensions = [
    "myst_parser",
    "sphinx_rtd_theme",
    "sphinxcontrib.mermaid",
    "sphinx_copybutton",
]
source_suffix = {".md": "markdown"}
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store", ".git"]
html_theme = "sphinx_rtd_theme"
myst_enable_extensions = ["colon_fence", "deflist", "tasklist"]
myst_fence_as_directive = ["mermaid"]
copybutton_prompt_text = r">>> |\.\.\. |\$ "
copybutton_prompt_is_regexp = True
EOF
fi

if [[ ! -f "${DOCS_DIR}/index.md" ]]; then
  cat <<'EOF' > "${DOCS_DIR}/index.md"
# Knowledge Base

```{toctree}
:maxdepth: 2
:glob:

notes/*
```
EOF
fi

if [[ ! -f "${DOCS_DIR}/notes/welcome.md" ]]; then
  cat <<'EOF' > "${DOCS_DIR}/notes/welcome.md"
# Welcome

Self-hosted Sphinx knowledge base managed via REST API and MCP v2.
EOF
fi

if [[ ! -d "${DOCS_DIR}/.git" ]]; then
  git -C "${DOCS_DIR}" init
fi

git -C "${DOCS_DIR}" config --local user.name "${AUTHOR_NAME}"
git -C "${DOCS_DIR}" config --local user.email "${AUTHOR_EMAIL}"

if ! git -C "${DOCS_DIR}" rev-parse --verify HEAD >/dev/null 2>&1; then
  git -C "${DOCS_DIR}" add conf.py index.md notes/welcome.md
  GIT_AUTHOR_NAME="${AUTHOR_NAME}" \
  GIT_AUTHOR_EMAIL="${AUTHOR_EMAIL}" \
  GIT_COMMITTER_NAME="${AUTHOR_NAME}" \
  GIT_COMMITTER_EMAIL="${AUTHOR_EMAIL}" \
    git -C "${DOCS_DIR}" commit -m "init: sphinx knowledge base"
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  if [[ -x "${ROOT_DIR}/.venv/bin/python" ]]; then
    PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
  else
    PYTHON_BIN="python3"
  fi
  GENERATED_TOKEN="$("${PYTHON_BIN}" -c "import secrets; print(secrets.token_urlsafe(32))")"
  (
    umask 077
    cat <<EOF > "${ENV_FILE}"
API_TOKEN=${GENERATED_TOKEN}
API_BIND_HOST=127.0.0.1
DOCS_BIND_HOST=127.0.0.1
API_PORT=8001
DOCS_PORT=8000
MCP_ALLOWED_HOSTS=127.0.0.1:*,localhost:*
MCP_ALLOWED_ORIGINS=http://127.0.0.1:*,http://localhost:*
GIT_AUTHOR_NAME=${AUTHOR_NAME}
GIT_AUTHOR_EMAIL=${AUTHOR_EMAIL}
EOF
  )
  echo "Created local .env with a generated API_TOKEN (mode 600)."
fi

echo "Initialized docs repository at ${DOCS_DIR}"
