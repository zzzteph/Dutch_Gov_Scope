#!/usr/bin/env bash
# Install everything the refresh needs: Python deps, a Chromium for Tier 1.5,
# and Subfinder. Idempotent: safe to re-run. Prints the env line to source.
set -euo pipefail
ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$ROOT"

echo "== Python dependencies"
python3 -m pip install -q -r engine/requirements.txt 2>&1 | grep -v "Running pip as the 'root'" || true

echo "== Chromium for Playwright (Python)"
# Cloud sessions ship a Chromium under /opt/pw-browsers that matches the
# preinstalled Node Playwright. Pin Python Playwright to that same version so it
# finds the browser, instead of downloading another (the CDN may be blocked).
if [ -d /opt/pw-browsers ] && command -v node >/dev/null 2>&1; then
  PWV="$(cd /tmp && node -p "require('playwright/package.json').version" 2>/dev/null || true)"
  if [ -n "$PWV" ]; then
    python3 -m pip install -q "playwright==$PWV" 2>&1 | grep -v "Running pip as the 'root'" || true
  fi
  export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
else
  python3 -m playwright install --with-deps chromium \
    || echo "WARN: browser install failed; Tier 1.5 (rendered DOM) will be skipped"
fi
if python3 -c "
from playwright.sync_api import sync_playwright
with sync_playwright() as p: p.chromium.launch(headless=True).close()" >/dev/null 2>&1; then
  echo "chromium: OK"
else
  echo "WARN: chromium does not launch; Tier 1.5 (rendered DOM) will fail"
fi

echo "== Subfinder"
GOBIN_DIR="$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"
export PATH="$GOBIN_DIR:$HOME/.local/bin:$PATH"
if ! command -v subfinder >/dev/null 2>&1; then
  if command -v go >/dev/null 2>&1; then
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  else
    echo "ERROR: no subfinder and no Go toolchain to build it" >&2
    exit 1
  fi
fi
echo "subfinder: $(command -v subfinder)"

echo
echo "Before running the refresh, export:"
echo "  export PATH=\"$GOBIN_DIR:\$PATH\""
[ -d /opt/pw-browsers ] && echo "  export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers"
exit 0
