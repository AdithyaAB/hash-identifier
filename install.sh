#!/usr/bin/env bash
# One-shot setup for macOS, Linux and WSL.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v uv >/dev/null 2>&1; then
    echo "Installing uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
fi
command -v just >/dev/null 2>&1 || uv tool install rust-just

uv sync --extra dev
uv run pytest -q
echo "Done. Try: uv run hashid 5f4dcc3b5aa765d61d8327deb882cf99"
echo "If 'just' is not found, open a new terminal or run: uv tool update-shell"
