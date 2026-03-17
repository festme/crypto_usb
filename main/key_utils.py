"""
key_utils.py — encryption key utilities.
"""
import hashlib
import hmac
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def get_key() -> str:
    """Reads the encryption key from key.txt.

    Returns:
        Encryption key string.

    Raises:
        FileNotFoundError: If key.txt is not found.
    """
    key_path = PROJECT_ROOT / "key.txt"
    with open(key_path, "r", encoding="utf-8") as f:
        return f.read().strip()


def key_exists() -> bool:
    """Checks if the encryption key exists in the project root.

    Returns:
        True if key.txt exists, False otherwise.
    """
    return (PROJECT_ROOT / "key.txt").exists()


def derive_combined_key(key_hex: str, password: str) -> str:
    """Derives a combined key from the file key and user password.

    Uses HMAC-SHA256(key_bytes, password_bytes) to produce
    a cryptographically strong 256-bit key.

    Security:
        • Without key.txt, decryption is impossible even with the password.
        • Without the password, decryption is impossible even with key.txt.
        • Output: 64 hex characters (32 bytes = 256 bits) — ideal for AES-256.
        • HMAC guarantees: different passwords → completely different keys.

    Args:
        key_hex: Master key from key.txt in hex format.
        password: User password (string).

    Returns:
        64-character hex string (32 bytes) — combined key.
    """
    key_bytes = bytes.fromhex(key_hex)
    password_bytes = password.encode("utf-8")
    combined = hmac.new(key_bytes, password_bytes, hashlib.sha256).hexdigest()
    return combined
