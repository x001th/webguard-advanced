#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
echo
echo "[OK] WebGuard installed."
echo "Run: source .venv/bin/activate && webguard doctor"
