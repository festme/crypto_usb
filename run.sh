#!/usr/bin/env bash
# run.sh — запуск демона crypto-usb без sudo
# Права на mount/umount настроены через /etc/sudoers.d/crypto-usb

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python3"

if [[ ! -x "$VENV_PYTHON" ]]; then
    echo "[ОШИБКА] Виртуальное окружение не найдено: $VENV_PYTHON"
    echo "Создай его: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
    exit 1
fi

exec "$VENV_PYTHON" "$SCRIPT_DIR/main/daemon.py" "$@"
