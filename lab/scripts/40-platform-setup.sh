#!/usr/bin/env bash
# Installs the platform's tools in the lab: uv, OPA and the Python environment.
# Run as the "lab" user from anywhere. Safe to re-run.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
opa_version=v1.23.3
opa_sha256=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
opa_url="https://github.com/open-policy-agent/opa/releases/download/$opa_version/opa_linux_amd64_static"

[[ "$(id -un)" == "lab" ]] || { echo "Run as the lab user." >&2; exit 1; }
mkdir -p "$HOME/.local/bin"

if [[ ! -x "$HOME/.local/bin/uv" ]]; then
  python3 -m venv "$HOME/.local/uv-venv"
  "$HOME/.local/uv-venv/bin/pip" install -q uv
  ln -sf "$HOME/.local/uv-venv/bin/uv" "$HOME/.local/bin/uv"
fi

if [[ "$("$HOME/.local/bin/opa" version 2>/dev/null | awk '/^Version/ {print "v"$2}')" != "$opa_version" ]]; then
  tmp="$(mktemp -d)"
  curl -sfL -o "$tmp/opa" "$opa_url"
  echo "$opa_sha256  $tmp/opa" | sha256sum -c -
  install -m 0755 "$tmp/opa" "$HOME/.local/bin/opa"
  rm -r "$tmp"
fi

# Keep the environment on the Linux disk: /mnt/c is slow and does not support its links.
if [[ -f "$repo/pyproject.toml" ]]; then
  cd "$repo"
  UV_PROJECT_ENVIRONMENT="$HOME/.venvs/secauto" "$HOME/.local/bin/uv" sync -q
  ln -sf "$HOME/.venvs/secauto/bin/secauto" "$HOME/.local/bin/secauto"
fi
"$HOME/.local/bin/uv" --version
"$HOME/.local/bin/opa" version | head -1
