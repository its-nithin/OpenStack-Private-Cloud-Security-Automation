#!/usr/bin/env bash
# Runs the same checks as CI, inside the lab. Changes nothing in OpenStack.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$HOME/.local/bin:$HOME/.venvs/secauto/bin:$PATH"
ruff check
ruff format --check
opa check --strict policies
opa fmt --fail --list policies
opa test policies
pytest
