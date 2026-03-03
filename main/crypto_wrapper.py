"""
crypto_wrapper.py — Python-обёртка для libcrypto_usb.so (ctypes).

Предоставляет чистый Python API для шифрования / расшифровки файлов и буферов.
Загружает скомпилированную библиотеку из той же директории.

Использование:
    from crypto_wrapper import encrypt_file, decrypt_file, encrypt_bytes, decrypt_bytes

    # Шифрование файла
    encrypt_file("/mnt/usb/secret.txt", "/mnt/usb/secret.txt.cusb", key_hex)

    # Расшифровка файла
    decrypt_file("/mnt/usb/secret.txt.cusb", "/tmp/secret.txt", key_hex)

    # Шифрование данных в памяти (для pipe / на лету)
    encrypted = encrypt_bytes(b"hello world", key_hex)
    decrypted = decrypt_bytes(encrypted, key_hex)
"""

import ctypes
from ctypes import c_char_p, c_int, c_size_t, c_uint8, c_void_p, POINTER, byref
from pathlib import Path
from typing import Optional, Callable


# ==================== Загрузка библиотеки ====================

_LIB_DIR = Path(__file__).parent
_LIB_PATH = _LIB_DIR / "libcrypto_usb.so"

if not _LIB_PATH.exists():
    raise FileNotFoundError(
        f"Библиотека {_LIB_PATH} не найдена.\n"
        "Скомпилируй: make (из корня проекта)"
    )

_lib = ctypes.CDLL(str(_LIB_PATH))


# ==================== Типы ====================

_uint8_p  = POINTER(c_uint8)
_uint8_pp = POINTER(_uint8_p)


# ==================== Сигнатуры функций ====================

# crypto_encrypt_file(in_path, out_path, key_hex, method) -> int
_lib.crypto_encrypt_file.argtypes = [c_char_p, c_char_p, c_char_p, c_int]
_lib.crypto_encrypt_file.restype  = c_int

# crypto_decrypt_file(in_path, out_path, key_hex) -> int
_lib.crypto_decrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
_lib.crypto_decrypt_file.restype  = c_int

# crypto_encrypt_file_inplace(path, key_hex, method) -> int
_lib.crypto_encrypt_file_inplace.argtypes = [c_char_p, c_char_p, c_int]
_lib.crypto_encrypt_file_inplace.restype  = c_int

# crypto_decrypt_file_inplace(path, key_hex) -> int
_lib.crypto_decrypt_file_inplace.argtypes = [c_char_p, c_char_p]
_lib.crypto_decrypt_file_inplace.restype  = c_int

# crypto_encrypt_buffer(in, in_len, out, out_len, key_hex, method) -> int
_lib.crypto_encrypt_buffer.argtypes = [
    _uint8_p, c_size_t,
    _uint8_pp, POINTER(c_size_t),
    c_char_p, c_int,
]
_lib.crypto_encrypt_buffer.restype = c_int

# crypto_decrypt_buffer(in, in_len, out, out_len, key_hex) -> int
_lib.crypto_decrypt_buffer.argtypes = [
    _uint8_p, c_size_t,
    _uint8_pp, POINTER(c_size_t),
    c_char_p,
]
_lib.crypto_decrypt_buffer.restype = c_int

# crypto_free(ptr)
_lib.crypto_free.argtypes = [c_void_p]
_lib.crypto_free.restype  = None

# crypto_get_error() -> char*
_lib.crypto_get_error.argtypes = []
_lib.crypto_get_error.restype  = c_char_p

# crypto_version() -> char*
_lib.crypto_version.argtypes = []
_lib.crypto_version.restype  = c_char_p

# crypto_verify_header(path) -> int
_lib.crypto_verify_header.argtypes = [c_char_p]
_lib.crypto_verify_header.restype  = c_int


# --- decrypt_usb.cpp: новые функции ---

# crypto_detect_method(path) -> int
_lib.crypto_detect_method.argtypes = [c_char_p]
_lib.crypto_detect_method.restype  = c_int

# Тип callback для прогресса
PROGRESS_FN = ctypes.CFUNCTYPE(None, c_char_p, c_int, c_int, c_int)

# crypto_process_directory(dir, key, action, method, recursive, callback) -> int
_lib.crypto_process_directory.argtypes = [
    c_char_p, c_char_p, c_int, c_int, c_int, PROGRESS_FN,
]
_lib.crypto_process_directory.restype = c_int

# crypto_count_encrypted(dir, recursive) -> int
_lib.crypto_count_encrypted.argtypes = [c_char_p, c_int]
_lib.crypto_count_encrypted.restype  = c_int

# crypto_count_plain(dir, recursive) -> int
_lib.crypto_count_plain.argtypes = [c_char_p, c_int]
_lib.crypto_count_plain.restype  = c_int

# crypto_has_aes_ni() -> int
_lib.crypto_has_aes_ni.argtypes = []
_lib.crypto_has_aes_ni.restype  = c_int

# crypto_fs_get_error() -> char*
_lib.crypto_fs_get_error.argtypes = []
_lib.crypto_fs_get_error.restype  = c_char_p


# ==================== Константы (коды ошибок) ====================

RC_OK          =  0
RC_ERR_OPENSSL = -1
RC_ERR_ARGS    = -2
RC_ERR_IO      = -3
RC_ERR_FORMAT  = -4
RC_ERR_AUTH    = -5
RC_ERR_VERSION = -6
RC_ERR_ALLOC   = -7

# Метод шифрования
METHOD_AES_256_GCM       = 0
METHOD_CHACHA20_POLY1305 = 1


# ==================== Исключения ====================

class CryptoError(Exception):
    """Базовое исключение криптомодуля."""

    def __init__(self, code: int, message: str):
        self.code = code
        super().__init__(f"[код {code}] {message}")


class CryptoAuthError(CryptoError):
    """Аутентификация провалена — данные повреждены или ключ неверный."""
    pass


# ==================== Внутренние утилиты ====================

def _get_last_error() -> str:
    """Получает описание последней ошибки из C-библиотеки."""
    err = _lib.crypto_get_error()
    if err:
        return err.decode("utf-8", errors="replace")
    return "неизвестная ошибка"


def _check(rc: int) -> None:
    """Проверяет код возврата, выбрасывает исключение при ошибке."""
    if rc == RC_OK:
        return
    msg = _get_last_error()
    if rc == RC_ERR_AUTH:
        raise CryptoAuthError(rc, msg)
    raise CryptoError(rc, msg)


def _to_bytes_path(path: str | Path) -> bytes:
    """Конвертирует путь в bytes для C-функции."""
    return str(path).encode("utf-8")


# ==================== Публичный API ====================

def encrypt_file(input_path: str | Path,
                 output_path: str | Path,
                 key_hex: str,
                 method: int = METHOD_AES_256_GCM) -> None:
    """Шифрует файл.

    Args:
        input_path: Путь к исходному файлу.
        output_path: Путь к выходному зашифрованному файлу.
        key_hex: Мастер-ключ в hex-формате.
        method: Метод шифрования (0=AES-256-GCM, 1=ChaCha20-Poly1305).

    Raises:
        CryptoError: При ошибке шифрования.
        CryptoAuthError: Не возникает при шифровании.
    """
    rc = _lib.crypto_encrypt_file(
        _to_bytes_path(input_path),
        _to_bytes_path(output_path),
        key_hex.encode("utf-8"),
        method,
    )
    _check(rc)


def decrypt_file(input_path: str | Path,
                 output_path: str | Path,
                 key_hex: str) -> None:
    """Расшифровывает файл. Метод определяется из заголовка автоматически.

    Args:
        input_path: Путь к зашифрованному файлу (.cusb).
        output_path: Путь к выходному расшифрованному файлу.
        key_hex: Мастер-ключ в hex-формате.

    Raises:
        CryptoError: При ошибке расшифровки.
        CryptoAuthError: При неверном ключе или повреждённых данных.
    """
    rc = _lib.crypto_decrypt_file(
        _to_bytes_path(input_path),
        _to_bytes_path(output_path),
        key_hex.encode("utf-8"),
    )
    _check(rc)


def encrypt_file_inplace(path: str | Path,
                         key_hex: str,
                         method: int = METHOD_AES_256_GCM) -> None:
    """Шифрует файл на месте (атомарная замена через temp файл).

    Args:
        path: Путь к файлу (будет перезаписан зашифрованной версией).
        key_hex: Мастер-ключ в hex-формате.
        method: Метод шифрования.

    Raises:
        CryptoError: При ошибке. Оригинальный файл не тронут.
    """
    rc = _lib.crypto_encrypt_file_inplace(
        _to_bytes_path(path),
        key_hex.encode("utf-8"),
        method,
    )
    _check(rc)


def decrypt_file_inplace(path: str | Path, key_hex: str) -> None:
    """Расшифровывает файл на месте (атомарная замена через temp файл).

    Args:
        path: Путь к зашифрованному файлу.
        key_hex: Мастер-ключ в hex-формате.

    Raises:
        CryptoError: При ошибке. Оригинальный файл не тронут.
        CryptoAuthError: При неверном ключе. Оригинальный файл не тронут.
    """
    rc = _lib.crypto_decrypt_file_inplace(
        _to_bytes_path(path),
        key_hex.encode("utf-8"),
    )
    _check(rc)


def encrypt_bytes(data: bytes,
                  key_hex: str,
                  method: int = METHOD_AES_256_GCM) -> bytes:
    """Шифрует данные в памяти (для pipe / на лету).

    Args:
        data: Исходные данные.
        key_hex: Мастер-ключ в hex-формате.
        method: Метод шифрования.

    Returns:
        bytes: Зашифрованные данные (заголовок + шифротекст + auth tag).

    Raises:
        CryptoError: При ошибке шифрования.
    """
    in_buf = (c_uint8 * len(data))(*data) if data else (c_uint8 * 0)()
    out_ptr = _uint8_p()
    out_len = c_size_t(0)

    rc = _lib.crypto_encrypt_buffer(
        in_buf, c_size_t(len(data)),
        byref(out_ptr), byref(out_len),
        key_hex.encode("utf-8"),
        method,
    )
    _check(rc)

    try:
        result = bytes(out_ptr[:out_len.value])
    finally:
        _lib.crypto_free(out_ptr)

    return result


def decrypt_bytes(data: bytes, key_hex: str) -> bytes:
    """Расшифровывает данные в памяти (для pipe / на лету).

    При провале аутентификации данные НЕ возвращаются (безопасно).

    Args:
        data: Зашифрованные данные (включая заголовок и auth tag).
        key_hex: Мастер-ключ в hex-формате.

    Returns:
        bytes: Расшифрованные данные.

    Raises:
        CryptoAuthError: При неверном ключе или повреждённых данных.
        CryptoError: При других ошибках.
    """
    in_buf = (c_uint8 * len(data))(*data)
    out_ptr = _uint8_p()
    out_len = c_size_t(0)

    rc = _lib.crypto_decrypt_buffer(
        in_buf, c_size_t(len(data)),
        byref(out_ptr), byref(out_len),
        key_hex.encode("utf-8"),
    )
    _check(rc)

    try:
        result = bytes(out_ptr[:out_len.value])
    finally:
        _lib.crypto_free(out_ptr)

    return result


def is_encrypted(path: str | Path) -> bool:
    """Проверяет, является ли файл зашифрованным (валидный заголовок CUSB).

    Не выполняет расшифровку — только проверка формата заголовка.

    Args:
        path: Путь к файлу.

    Returns:
        True если файл зашифрован данной программой, False иначе.
    """
    return _lib.crypto_verify_header(_to_bytes_path(path)) == RC_OK


def get_version() -> str:
    """Возвращает строку версии криптомодуля.

    Returns:
        Строка с информацией о версии и поддерживаемых алгоритмах.
    """
    return _lib.crypto_version().decode("utf-8")


# ==================== Директорийные операции (decrypt_usb.cpp) ====================

def detect_method(path: str | Path) -> int:
    """Определяет метод шифрования из заголовка файла.

    Args:
        path: Путь к зашифрованному файлу.

    Returns:
        0 = AES-256-GCM, 1 = ChaCha20-Poly1305.

    Raises:
        CryptoError: Если файл не зашифрован или повреждён.
    """
    rc = _lib.crypto_detect_method(_to_bytes_path(path))
    if rc < 0:
        msg = _lib.crypto_fs_get_error()
        msg = msg.decode("utf-8", errors="replace") if msg else "неизвестная ошибка"
        raise CryptoError(rc, msg)
    return rc


def process_directory(
    dir_path: str | Path,
    key_hex: str,
    action: int,
    method: int = METHOD_AES_256_GCM,
    recursive: bool = True,
    on_progress: Optional["Callable[[str, int, int, int], None]"] = None,
) -> int:
    """Обрабатывает все файлы в директории (шифрование / расшифровка).

    При расшифровке метод определяется автоматически из заголовка каждого файла.
    Оптимизировано для USB: sequential readahead + prefetch следующего файла.

    Args:
        dir_path: Путь к директории (точка монтирования USB).
        key_hex: Мастер-ключ в hex-формате.
        action: 0 = зашифровать, 1 = расшифровать.
        method: Метод шифрования (только для action=0).
        recursive: Рекурсивный обход поддиректорий.
        on_progress: Callback(file_path, current, total, status).

    Returns:
        Количество успешно обработанных файлов.

    Raises:
        CryptoError: При критической ошибке (невалидная директория и т.д.).
    """
    # Сохраняем ссылку на callback чтобы GC не собрал его
    if on_progress:
        def _cb(path_b: bytes, current: int, total: int, status: int) -> None:
            on_progress(path_b.decode("utf-8", errors="replace"),
                        current, total, status)
        c_callback = PROGRESS_FN(_cb)
    else:
        c_callback = PROGRESS_FN(0)  # NULL

    rc = _lib.crypto_process_directory(
        _to_bytes_path(dir_path),
        key_hex.encode("utf-8"),
        action,
        method,
        1 if recursive else 0,
        c_callback,
    )

    if rc < 0:
        msg = _lib.crypto_fs_get_error()
        msg = msg.decode("utf-8", errors="replace") if msg else "неизвестная ошибка"
        raise CryptoError(rc, msg)
    return rc


def count_encrypted(dir_path: str | Path, recursive: bool = True) -> int:
    """Считает зашифрованные файлы в директории.

    Args:
        dir_path: Путь к директории.
        recursive: Рекурсивный подсчёт.

    Returns:
        Количество файлов с валидным заголовком CUSB.
    """
    rc = _lib.crypto_count_encrypted(
        _to_bytes_path(dir_path), 1 if recursive else 0,
    )
    if rc < 0:
        raise CryptoError(rc, "Ошибка подсчёта зашифрованных файлов")
    return rc


def count_plain(dir_path: str | Path, recursive: bool = True) -> int:
    """Считает незашифрованные файлы в директории.

    Args:
        dir_path: Путь к директории.
        recursive: Рекурсивный подсчёт.

    Returns:
        Количество обычных файлов без заголовка CUSB.
    """
    rc = _lib.crypto_count_plain(
        _to_bytes_path(dir_path), 1 if recursive else 0,
    )
    if rc < 0:
        raise CryptoError(rc, "Ошибка подсчёта незашифрованных файлов")
    return rc


def has_aes_ni() -> bool:
    """Проверяет аппаратную поддержку AES-NI.

    Returns:
        True если CPU поддерживает AES-NI (аппаратное ускорение AES).
    """
    return _lib.crypto_has_aes_ni() == 1


# ==================== USB Mount хелперы ====================

import subprocess
import tempfile
import logging


def find_usb_partitions(device_node: str) -> list[str]:
    """Находит разделы USB-устройства.

    Args:
        device_node: Путь к блочному устройству (например, /dev/sdb).

    Returns:
        Список путей к разделам (например, ['/dev/sdb1', '/dev/sdb2']).
        Если разделов нет — возвращает [device_node] (superfloppy).
    """
    try:
        result = subprocess.run(
            ["lsblk", "-nlo", "NAME,TYPE", device_node],
            capture_output=True, text=True, timeout=5,
        )
        partitions = []
        for line in result.stdout.strip().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "part":
                partitions.append(f"/dev/{parts[0]}")
        return partitions if partitions else [device_node]
    except (subprocess.SubprocessError, OSError):
        return [device_node]


def get_mount_point(partition: str) -> str | None:
    """Проверяет, смонтирован ли раздел, и возвращает точку монтирования.

    Args:
        partition: Путь к разделу (например, /dev/sdb1).

    Returns:
        Путь монтирования или None если не смонтирован.
    """
    try:
        result = subprocess.run(
            ["findmnt", "-n", "-o", "TARGET", partition],
            capture_output=True, text=True, timeout=5,
        )
        target = result.stdout.strip()
        return target if target else None
    except (subprocess.SubprocessError, OSError):
        return None


def _is_mount_readonly(mount_point: str) -> bool:
    """Проверяет, смонтирована ли точка в read-only.

    Args:
        mount_point: Путь к точке монтирования.

    Returns:
        True если ФС смонтирована в ro, False если rw или не определено.
    """
    try:
        result = subprocess.run(
            ["findmnt", "-n", "-o", "OPTIONS", mount_point],
            capture_output=True, text=True, timeout=5,
        )
        opts = result.stdout.strip()
        # Опции вида "ro,nosuid,nodev,relatime,..." — проверяем первый токен
        return opts.startswith("ro,") or opts == "ro"
    except (subprocess.SubprocessError, OSError):
        return False


def _remount_rw(partition: str, mount_point: str) -> bool:
    """Перемонтирует раздел в read-write режим.

    Используется когда DE (udisks2) смонтировал ФС в ro из-за
    dirty-бита FAT32 после аварийного извлечения.

    Args:
        partition: Путь к разделу (например, /dev/sdb1).
        mount_point: Текущая точка монтирования.

    Returns:
        True при успешном перемонтировании, False при ошибке.
    """
    import os
    mount_cmd = ["mount"] if os.geteuid() == 0 else ["sudo", "mount"]
    try:
        subprocess.run(
            mount_cmd + ["-o", "remount,rw", partition, mount_point],
            capture_output=True, text=True, timeout=10,
            check=True,
        )
        logging.info(f"  → Перемонтировано в rw: {mount_point}")
        return True
    except subprocess.CalledProcessError as e:
        logging.warning(f"  → remount rw не удался: {e.stderr.strip()}")
        return False
    except (subprocess.SubprocessError, OSError) as e:
        logging.warning(f"  → remount rw не удался: {e}")
        return False


def _detect_fs_type(partition: str) -> str | None:
    """Определяет тип файловой системы раздела через blkid.

    Args:
        partition: Путь к разделу (например, /dev/sdb1).

    Returns:
        Тип ФС в нижнем регистре ('vfat', 'exfat', 'ntfs', 'ext4' и т.д.)
        или None при ошибке.
    """
    import os
    # blkid может потребовать root для чтения суперблока
    cmd = ["blkid"] if os.geteuid() == 0 else ["sudo", "blkid"]
    try:
        result = subprocess.run(
            cmd + ["-o", "value", "-s", "TYPE", partition],
            capture_output=True, text=True, timeout=5,
        )
        return result.stdout.strip().lower() or None
    except (subprocess.SubprocessError, OSError):
        return None


def mount_partition(partition: str) -> str | None:
    """Монтирует раздел во временную директорию.

    Для FAT32/exFAT/NTFS автоматически добавляет uid/gid текущего
    пользователя, чтобы файлы были доступны для чтения и записи
    без root-прав.

    Args:
        partition: Путь к разделу (например, /dev/sdb1).

    Returns:
        Путь к точке монтирования или None при ошибке.
    """
    import os
    mount_dir = tempfile.mkdtemp(prefix="cusb_mount_")
    # Если запущены не от root — используем sudo (разрешено через /etc/sudoers.d/crypto-usb)
    mount_cmd = ["mount"] if os.geteuid() == 0 else ["sudo", "mount"]

    # FAT/exFAT/NTFS не имеют POSIX-прав — нужно явно указать uid/gid
    fs_type = _detect_fs_type(partition)
    mount_opts: list[str] = []
    if fs_type in ("vfat", "fat32", "fat16", "exfat", "ntfs", "fuseblk"):
        uid = os.getuid()
        gid = os.getgid()
        mount_opts = ["-o", f"rw,uid={uid},gid={gid},umask=0022"]
        logging.info(f"  → ФС: {fs_type} → монтирование с rw,uid={uid},gid={gid}")
    else:
        mount_opts = ["-o", "rw"]

    try:
        subprocess.run(
            mount_cmd + mount_opts + [partition, mount_dir],
            capture_output=True, text=True, timeout=10,
            check=True,
        )
        logging.info(f"✓ Смонтировано: {partition} → {mount_dir}")
        return mount_dir
    except subprocess.CalledProcessError as e:
        logging.error(f"✗ Ошибка монтирования {partition}: {e.stderr.strip()}")
        Path(mount_dir).rmdir()
        return None
    except (subprocess.SubprocessError, OSError) as e:
        logging.error(f"✗ Ошибка монтирования {partition}: {e}")
        Path(mount_dir).rmdir()
        return None


def unmount_partition(mount_point: str) -> bool:
    """Размонтирует раздел и удаляет временную директорию.

    Args:
        mount_point: Путь к точке монтирования.

    Returns:
        True при успехе, False при ошибке.
    """
    try:
        import os
        # Если запущены не от root — используем sudo (разрешено через /etc/sudoers.d/crypto-usb)
        _use_sudo = os.geteuid() != 0
        sync_cmd  = ["sudo", "sync"]  if _use_sudo else ["sync"]
        umount_cmd = ["sudo", "umount"] if _use_sudo else ["umount"]
        # sync перед размонтированием — гарантия записи на USB
        subprocess.run(sync_cmd, timeout=30)
        subprocess.run(
            umount_cmd + [mount_point],
            capture_output=True, text=True, timeout=10,
            check=True,
        )
        # Удаляем temp-директорию если создавали сами
        mp = Path(mount_point)
        if mp.exists() and str(mp).startswith("/tmp/cusb_mount_"):
            mp.rmdir()
        logging.info(f"✓ Размонтировано: {mount_point}")
        return True
    except (subprocess.CalledProcessError, OSError) as e:
        logging.error(f"✗ Ошибка размонтирования {mount_point}: {e}")
        return False


def get_or_mount_usb(device_node: str) -> tuple[str | None, bool]:
    """Находит или монтирует первый раздел USB-устройства с правами rw.

    Логика:
    1. Если раздел уже смонтирован (DE автомонтирование):
       a) rw → используем как есть.
       b) ro → пробуем remount rw; если не получилось →
          размонтируем DE mount и монтируем сами с rw.
    2. Если не смонтирован → монтируем сами.

    Args:
        device_node: Путь к блочному устройству (/dev/sdb).

    Returns:
        Tuple (mount_point, need_unmount).
        mount_point = None при ошибке.
        need_unmount = True если мы смонтировали сами (или перемонтировали).
    """
    partitions = find_usb_partitions(device_node)
    if not partitions:
        logging.error(f"✗ Разделы не найдены на {device_node}")
        return None, False

    # Берём первый раздел
    partition = partitions[0]

    # Проверяем, смонтирован ли уже (DE / udisks2)
    existing = get_mount_point(partition)
    if existing:
        # Проверяем, не в read-only ли ФС
        if _is_mount_readonly(existing):
            logging.warning(f"  → {partition} смонтирован в READ-ONLY ({existing})")
            logging.info("  → Попытка перемонтирования в rw...")

            if _remount_rw(partition, existing):
                # remount rw прошёл — используем существующую точку
                logging.info(f"→ Раздел {partition} перемонтирован rw в {existing}")
                return existing, False

            # remount не удался → размонтируем DE и монтируем сами
            logging.info("  → Размонтирование DE-mount и монтирование с rw...")
            unmount_partition(existing)
            # Теперь монтируем сами (ниже)
        else:
            logging.info(f"→ Раздел {partition} уже смонтирован в {existing}")
            return existing, False

    # Монтируем сами (с uid/gid для FAT/exFAT/NTFS)
    mount_point = mount_partition(partition)
    return mount_point, mount_point is not None
