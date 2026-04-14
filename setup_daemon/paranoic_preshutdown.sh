#!/bin/bash
# Параноидальный пре-шатдаун: затираем ключ шифрования перед выключением системы
set -euo pipefail

WORK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY_PATH="$WORK_DIR/key.txt"
DB_PATH="$WORK_DIR/config.db"

check_paranoic_mode() {
    # Возвращает 0 (успех) если PARANOIC_MODE=1 в config.db, иначе 1
    python3 -c "
import sqlite3, sys
try:
    con = sqlite3.connect('$DB_PATH')
    cur = con.cursor()
    cur.execute('SELECT PARANOIC_MODE FROM settings LIMIT 1')
    row = cur.fetchone()
    sys.exit(0 if row and row[0] == 1 else 1)
except Exception:
    sys.exit(1)
"
}
wipe_key() {
    # Затираем ключ 3 раза случайными данными + удаляем файл
    if [[ -f "$KEY_PATH" ]]; then
        shred -zn 3 "$KEY_PATH"   # без -u — файл остаётся, только содержимое затёрто
    else
        echo "[!] Файл ключа не найден: $KEY_PATH"
    fi
}

main() {
    wipe_key
}

# Если параноидальный режим выключен — ничего не затираем
if ! check_paranoic_mode; then
    echo "[i] Paranoic mode is OFF. Key wipe skipped."
    exit 0
fi

# systemd-inhibit задерживает выключение пока скрипт не завершится
exec systemd-inhibit \
    --what=shutdown \
    --who="crypto-usb" \
    --why="Paranoic Mode on. wipe encryption key" \
    --mode=delay \
    bash -c "$(declare -f wipe_key main); KEY_PATH='$KEY_PATH' main"
