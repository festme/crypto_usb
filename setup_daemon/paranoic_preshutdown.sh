#!/bin/bash
# Параноидальный пре-шатдаун: затираем ключ шифрования перед выключением системы
set -euo pipefail

WORK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY_PATH="$WORK_DIR/key.txt"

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

# systemd-inhibit задерживает выключение пока скрипт не завершится
exec systemd-inhibit \
    --what=shutdown \
    --who="crypto-usb" \
    --why="Paranoic Mode on. wipe encryption key" \
    --mode=delay \
    bash -c "$(declare -f wipe_key main); KEY_PATH='$KEY_PATH' main"
