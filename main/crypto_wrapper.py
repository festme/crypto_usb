"""
crypto_wrapper.py — Python wrapper for libcrypto_usb.so (ctypes).

Provides a clean Python API for encrypting/decrypting files and buffers.
Loads the compiled library from the same directory.

Usage:
    from crypto_wrapper import encrypt_file, decrypt_file, encrypt_bytes, decrypt_bytes

    # Encrypt a file
    encrypt_file("/mnt/usb/secret.txt", "/mnt/usb/secret.txt.cusb", key_hex)

    # Decrypt a file
    decrypt_file("/mnt/usb/secret.txt.cusb", "/tmp/secret.txt", key_hex)

    # Encrypt data in memory (for pipe / on the fly)
    encrypted = encrypt_bytes(b"hello world", key_hex)
    decrypted = decrypt_bytes(encrypted, key_hex)
"""

import ctypes
from ctypes import c_char_p, c_int, c_size_t, c_uint8, c_void_p, POINTER, byref
from pathlib import Path
from typing import Optional, Callable


# ==================== Library Loading ====================

_LIB_DIR = Path(__file__).parent
_LIB_PATH = _LIB_DIR / "libcrypto_usb.so"

if not _LIB_PATH.exists():
    raise FileNotFoundError(
        f"Library {_LIB_PATH} not found.\n"
        "Build it: make (from project root)"
    )

_lib = ctypes.CDLL(str(_LIB_PATH))


# ==================== Types ====================

_uint8_p  = POINTER(c_uint8)
_uint8_pp = POINTER(_uint8_p)


# ==================== Function Signatures ====================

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


# --- decrypt_usb.cpp: directory functions ---

# crypto_detect_method(path) -> int
_lib.crypto_detect_method.argtypes = [c_char_p]
_lib.crypto_detect_method.restype  = c_int

# Progress callback type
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


# ==================== Constants (Error Codes) ====================

RC_OK          =  0
RC_ERR_OPENSSL = -1
RC_ERR_ARGS    = -2
RC_ERR_IO      = -3
RC_ERR_FORMAT  = -4
RC_ERR_AUTH    = -5
RC_ERR_VERSION = -6
RC_ERR_ALLOC   = -7

# Encryption method
METHOD_AES_256_GCM       = 0
METHOD_CHACHA20_POLY1305 = 1


# ==================== Exceptions ====================

class CryptoError(Exception):
    """Base crypto module exception."""

    def __init__(self, code: int, message: str):
        self.code = code
        super().__init__(f"[code {code}] {message}")


class CryptoAuthError(CryptoError):
    """Authentication failed — data is corrupted or the key is wrong."""
    pass


# ==================== Internal Utilities ====================

def _get_last_error() -> str:
    """Gets the last error description from the C library."""
    err = _lib.crypto_get_error()
    if err:
        return err.decode("utf-8", errors="replace")
    return "unknown error"


def _check(rc: int) -> None:
    """Checks the return code and raises an exception on error."""
    if rc == RC_OK:
        return
    msg = _get_last_error()
    if rc == RC_ERR_AUTH:
        raise CryptoAuthError(rc, msg)
    raise CryptoError(rc, msg)


def _to_bytes_path(path: str | Path) -> bytes:
    """Converts a path to bytes for the C function."""
    return str(path).encode("utf-8")


# ==================== Public API ====================

def encrypt_file(input_path: str | Path,
                 output_path: str | Path,
                 key_hex: str,
                 method: int = METHOD_AES_256_GCM) -> None:
    """Encrypts a file.

    Args:
        input_path: Path to the source file.
        output_path: Path to the encrypted output file.
        key_hex: Master key in hex format.
        method: Encryption method (0=AES-256-GCM, 1=ChaCha20-Poly1305).

    Raises:
        CryptoError: On encryption error.
        CryptoAuthError: Does not occur during encryption.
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
    """Decrypts a file. Method is detected from the header automatically.

    Args:
        input_path: Path to the encrypted file (.cusb).
        output_path: Path to the decrypted output file.
        key_hex: Master key in hex format.

    Raises:
        CryptoError: On decryption error.
        CryptoAuthError: On wrong key or corrupted data.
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
    """Encrypts a file in-place (atomic replacement via temp file).

    Args:
        path: Path to the file (will be overwritten with the encrypted version).
        key_hex: Master key in hex format.
        method: Encryption method.

    Raises:
        CryptoError: On error. The original file remains untouched.
    """
    rc = _lib.crypto_encrypt_file_inplace(
        _to_bytes_path(path),
        key_hex.encode("utf-8"),
        method,
    )
    _check(rc)


def decrypt_file_inplace(path: str | Path, key_hex: str) -> None:
    """Decrypts a file in-place (atomic replacement via temp file).

    Args:
        path: Path to the encrypted file.
        key_hex: Master key in hex format.

    Raises:
        CryptoError: On error. The original file remains untouched.
        CryptoAuthError: On wrong key. The original file remains untouched.
    """
    rc = _lib.crypto_decrypt_file_inplace(
        _to_bytes_path(path),
        key_hex.encode("utf-8"),
    )
    _check(rc)


def encrypt_bytes(data: bytes,
                  key_hex: str,
                  method: int = METHOD_AES_256_GCM) -> bytes:
    """Encrypts data in memory (for pipe / on the fly).

    Args:
        data: Source data.
        key_hex: Master key in hex format.
        method: Encryption method.

    Returns:
        bytes: Encrypted data (header + ciphertext + auth tag).

    Raises:
        CryptoError: On encryption error.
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
    """Decrypts data in memory (for pipe / on the fly).

    On authentication failure, no data is returned (safe behavior).

    Args:
        data: Encrypted data (including header and auth tag).
        key_hex: Master key in hex format.

    Returns:
        bytes: Decrypted data.

    Raises:
        CryptoAuthError: On wrong key or corrupted data.
        CryptoError: On other errors.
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
    """Checks if a file is encrypted (valid CUSB header).

    Does not perform decryption — only checks the header format.

    Args:
        path: Path to the file.

    Returns:
        True if the file was encrypted by this program, False otherwise.
    """
    return _lib.crypto_verify_header(_to_bytes_path(path)) == RC_OK


def get_version() -> str:
    """Returns the crypto module version string.

    Returns:
        String with version information and supported algorithms.
    """
    return _lib.crypto_version().decode("utf-8")


# ==================== Directory Operations (decrypt_usb.cpp) ====================

def detect_method(path: str | Path) -> int:
    """Detects the encryption method from a file's header.

    Args:
        path: Path to the encrypted file.

    Returns:
        0 = AES-256-GCM, 1 = ChaCha20-Poly1305.

    Raises:
        CryptoError: If the file is not encrypted or is corrupted.
    """
    rc = _lib.crypto_detect_method(_to_bytes_path(path))
    if rc < 0:
        msg = _lib.crypto_fs_get_error()
        msg = msg.decode("utf-8", errors="replace") if msg else "unknown error"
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
    """Processes all files in a directory (encryption / decryption).

    For decryption, the method is detected automatically from each file's header.
    Optimized for USB: sequential readahead + prefetch of the next file.

    Args:
        dir_path: Path to the directory (USB mount point).
        key_hex: Master key in hex format.
        action: 0 = encrypt, 1 = decrypt.
        method: Encryption method (only for action=0).
        recursive: Recursive directory traversal.
        on_progress: Callback(file_path, current, total, status).

    Returns:
        Number of successfully processed files.

    Raises:
        CryptoError: On critical error (invalid directory, etc.).
    """
    # Keep a reference to the callback to prevent GC from collecting it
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
        msg = msg.decode("utf-8", errors="replace") if msg else "unknown error"
        raise CryptoError(rc, msg)
    return rc


def count_encrypted(dir_path: str | Path, recursive: bool = True) -> int:
    """Counts encrypted files in a directory.

    Args:
        dir_path: Path to the directory.
        recursive: Recursive counting.

    Returns:
        Number of files with a valid CUSB header.
    """
    rc = _lib.crypto_count_encrypted(
        _to_bytes_path(dir_path), 1 if recursive else 0,
    )
    if rc < 0:
        raise CryptoError(rc, "Error counting encrypted files")
    return rc


def count_plain(dir_path: str | Path, recursive: bool = True) -> int:
    """Counts unencrypted files in a directory.

    Args:
        dir_path: Path to the directory.
        recursive: Recursive counting.

    Returns:
        Number of regular files without a CUSB header.
    """
    rc = _lib.crypto_count_plain(
        _to_bytes_path(dir_path), 1 if recursive else 0,
    )
    if rc < 0:
        raise CryptoError(rc, "Error counting unencrypted files"))
    return rc


def has_aes_ni() -> bool:
    """Checks for hardware AES-NI support.

    Returns:
        True if the CPU supports AES-NI (hardware AES acceleration).
    """
    return _lib.crypto_has_aes_ni() == 1


# ==================== USB Mount Helpers ====================

import subprocess
import tempfile
import logging


def find_usb_partitions(device_node: str) -> list[str]:
    """Finds partitions on a USB device.

    Args:
        device_node: Path to the block device (e.g., /dev/sdb).

    Returns:
        List of partition paths (e.g., ['/dev/sdb1', '/dev/sdb2']).
        If no partitions found — returns [device_node] (superfloppy).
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
    """Checks if a partition is mounted and returns the mount point.

    Args:
        partition: Path to the partition (e.g., /dev/sdb1).

    Returns:
        Mount path or None if not mounted.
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
    """Checks if the mount point is read-only.

    Args:
        mount_point: Path to the mount point.

    Returns:
        True if the filesystem is mounted as ro, False if rw or undetermined.
    """
    try:
        result = subprocess.run(
            ["findmnt", "-n", "-o", "OPTIONS", mount_point],
            capture_output=True, text=True, timeout=5,
        )
        opts = result.stdout.strip()
        # Options like "ro,nosuid,nodev,relatime,..." — check the first token
        return opts.startswith("ro,") or opts == "ro"
    except (subprocess.SubprocessError, OSError):
        return False


def _remount_rw(partition: str, mount_point: str) -> bool:
    """Remounts a partition as read-write.

    Used when a desktop environment (udisks2) mounted the filesystem as ro
    due to a FAT32 dirty bit after an unexpected removal.

    Args:
        partition: Path to the partition (e.g., /dev/sdb1).
        mount_point: Current mount point.

    Returns:
        True on successful remount, False on error.
    """
    import os
    mount_cmd = ["mount"] if os.geteuid() == 0 else ["sudo", "mount"]
    try:
        subprocess.run(
            mount_cmd + ["-o", "remount,rw", partition, mount_point],
            capture_output=True, text=True, timeout=10,
            check=True,
        )
        logging.info(f"  → Remounted as rw: {mount_point}")
        return True
    except subprocess.CalledProcessError as e:
        logging.warning(f"  → remount rw failed: {e.stderr.strip()}")
        return False
    except (subprocess.SubprocessError, OSError) as e:
        logging.warning(f"  → remount rw failed: {e}")
        return False


def _detect_fs_type(partition: str) -> str | None:
    """Detects the filesystem type of a partition via blkid.

    Args:
        partition: Path to the partition (e.g., /dev/sdb1).

    Returns:
        Filesystem type in lowercase ('vfat', 'exfat', 'ntfs', 'ext4', etc.)
        or None on error.
    """
    import os
    # blkid may require root to read the superblock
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
    """Mounts a partition to a temporary directory.

    For FAT32/exFAT/NTFS, automatically adds uid/gid of the current
    user so files are accessible for reading and writing without root.

    Args:
        partition: Path to the partition (e.g., /dev/sdb1).

    Returns:
        Path to the mount point or None on error.
    """
    import os
    mount_dir = tempfile.mkdtemp(prefix="cusb_mount_")
    # If not running as root — use sudo (permitted via /etc/sudoers.d/crypto-usb)
    mount_cmd = ["mount"] if os.geteuid() == 0 else ["sudo", "mount"]

    # FAT/exFAT/NTFS lack POSIX permissions — need explicit uid/gid
    fs_type = _detect_fs_type(partition)
    mount_opts: list[str] = []
    if fs_type in ("vfat", "fat32", "fat16", "exfat", "ntfs", "fuseblk"):
        uid = os.getuid()
        gid = os.getgid()
        mount_opts = ["-o", f"rw,uid={uid},gid={gid},umask=0022"]
        logging.info(f"  → FS: {fs_type} → mounting with rw,uid={uid},gid={gid}")
    else:
        mount_opts = ["-o", "rw"]

    try:
        subprocess.run(
            mount_cmd + mount_opts + [partition, mount_dir],
            capture_output=True, text=True, timeout=10,
            check=True,
        )
        logging.info(f"✓ Mounted: {partition} → {mount_dir}")
        return mount_dir
    except subprocess.CalledProcessError as e:
        logging.error(f"✗ Mount failed for {partition}: {e.stderr.strip()}")
        Path(mount_dir).rmdir()
        return None
    except (subprocess.SubprocessError, OSError) as e:
        logging.error(f"✗ Mount failed for {partition}: {e}")
        Path(mount_dir).rmdir()
        return None


def unmount_partition(mount_point: str) -> bool:
    """Unmounts a partition and removes the temporary directory.

    Args:
        mount_point: Path to the mount point.

    Returns:
        True on success, False on error.
    """
    try:
        import os
        # If not running as root — use sudo (permitted via /etc/sudoers.d/crypto-usb)
        _use_sudo = os.geteuid() != 0
        sync_cmd  = ["sudo", "sync"]  if _use_sudo else ["sync"]
        umount_cmd = ["sudo", "umount"] if _use_sudo else ["umount"]
        # Sync before unmounting — guarantee write to USB
        subprocess.run(sync_cmd, timeout=30)
        subprocess.run(
            umount_cmd + [mount_point],
            capture_output=True, text=True, timeout=10,
            check=True,
        )
        # Remove the temp directory if we created it
        mp = Path(mount_point)
        if mp.exists() and str(mp).startswith("/tmp/cusb_mount_"):
            mp.rmdir()
        logging.info(f"✓ Unmounted: {mount_point}")
        return True
    except (subprocess.CalledProcessError, OSError) as e:
        logging.error(f"✗ Unmount failed for {mount_point}: {e}")
        return False


def get_or_mount_usb(device_node: str) -> tuple[str | None, bool]:
    """Finds or mounts the first partition of a USB device with rw permissions.

    Logic:
    1. If the partition is already mounted (DE auto-mount):
       a) rw → use as-is.
       b) ro → try remount rw; if that fails →
          unmount the DE mount and mount ourselves with rw.
    2. If not mounted → mount ourselves.

    Args:
        device_node: Path to the block device (/dev/sdb).

    Returns:
        Tuple (mount_point, need_unmount).
        mount_point = None on error.
        need_unmount = True if we mounted it ourselves (or remounted).
    """
    partitions = find_usb_partitions(device_node)
    if not partitions:
        logging.error(f"✗ No partitions found on {device_node}")
        return None, False

    # Take the first partition
    partition = partitions[0]

    # Check if already mounted (DE / udisks2)
    existing = get_mount_point(partition)
    if existing:
        # Check if filesystem is read-only
        if _is_mount_readonly(existing):
            logging.warning(f"  → {partition} mounted READ-ONLY ({existing})")
            logging.info("  → Attempting remount as rw...")

            if _remount_rw(partition, existing):
                # remount rw succeeded — use existing mount point
                logging.info(f"→ Partition {partition} remounted rw at {existing}")
                return existing, False

            # remount failed → unmount DE and mount ourselves
            logging.info("  → Unmounting DE-mount, remounting with rw...")
            unmount_partition(existing)
            # Now mount ourselves (below)
        else:
            logging.info(f"→ Partition {partition} already mounted at {existing}")
            return existing, False

    # Mount ourselves (with uid/gid for FAT/exFAT/NTFS)
    mount_point = mount_partition(partition)
    return mount_point, mount_point is not None
