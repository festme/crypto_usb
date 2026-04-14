import dbus
import os
import sqlite3
from pathlib import Path


work_dir = Path(__file__).parent.parent
key_path = work_dir / "key.txt"
db_path = work_dir / "config.db"


def get_paranoic_mode() -> int:
    """Читает флаг параноидального режима из config.db."""
    try:
        con = sqlite3.connect(str(db_path))
        cur = con.cursor()
        cur.execute("SELECT PARANOIC_MODE FROM settings LIMIT 1")
        row = cur.fetchone()
        return row[0] if row else 0
    except Exception:
        return 0


def take_shutdown_lock():
    bus = dbus.SystemBus()
    login1 = bus.get_object(
        "org.freedesktop.login1",
        "/org/freedesktop/login1"
    )
    manager = dbus.Interface(login1, "org.freedesktop.login1.Manager")
    # capture lock
    lock_fd = manager.Inhibit(
        "shutdown",
        "crypto-usb",
        "Paranoic Mode on. wipe encryption key",
        "delay"
    )
    return lock_fd.take()

def wipe_key(key_path: Path):
    """Затираем ключ случайными данными"""
    if key_path.exists():
        with key_path.open("wb") as f:  # wb - бинарный режим
            size = key_path.stat().st_size
            for _ in range(3):
                f.seek(0)
                f.write(os.urandom(size))
            f.seek(0)
            f.write(b"\x00" * size)  # финальный проход нулями
# Если параноидальный режим выключен — ничего не затираем
if get_paranoic_mode() != 1:
    print("[i] Paranoic mode is OFF. Key wipe skipped.")
    raise SystemExit(0)

lock = take_shutdown_lock()

wipe_key(key_path)

os.close(lock)