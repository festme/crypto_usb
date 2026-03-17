#!/usr/bin/env bash
# run.sh — launch crypto-usb daemon without sudo
# mount/umount permissions configured via /etc/sudoers.d/crypto-usb

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python3"

if [[ ! -x "$VENV_PYTHON" ]]; then
    echo "[ERROR] Virtual environment not found: $VENV_PYTHON"
    echo "Create it: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
    exit 1
fi

exec "$VENV_PYTHON" "$SCRIPT_DIR/main/daemon.py" "$@"
