import dbus
import os
from pathlib import Path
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
            f.write(os.urandom(32))     # сразу пишем байты, не hex

lock = take_shutdown_lock()
#wipe opreations here
work_dir = Path(__file__).parent.parent
key_path = work_dir / "key.txt"

wipe_key(key_path)

os.close(lock)

