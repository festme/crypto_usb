"""
key_utils.py — утилиты для работы с ключом шифрования.
"""
import hashlib
import hmac
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def get_key() -> str:
    """Читает ключ шифрования из файла key.txt.

    Returns:
        Строка с ключом шифрования.

    Raises:
        FileNotFoundError: если key.txt не найден.
    """
    key_path = PROJECT_ROOT / "key.txt"
    with open(key_path, "r", encoding="utf-8") as f:
        return f.read().strip()


def key_exists() -> bool:
    """Проверяет наличие ключа шифрования в корне проекта.

    Returns:
        True если key.txt существует, иначе False.
    """
    return (PROJECT_ROOT / "key.txt").exists()


def derive_combined_key(key_hex: str, password: str) -> str:
    """Деривация комбинированного ключа из файлового ключа и пароля пользователя.

    Использует HMAC-SHA256(key_bytes, password_bytes) для создания
    криптографически стойкого 256-битного ключа.

    Безопасность:
        • Без key.txt расшифровка невозможна даже с паролем.
        • Без пароля расшифровка невозможна даже с key.txt.
        • Выход: 64 hex символа (32 байта = 256 бит) — идеально для AES-256.
        • HMAC гарантирует: разные пароли → полностью разные ключи.

    Args:
        key_hex: Мастер-ключ из key.txt в hex-формате.
        password: Пароль пользователя (строка).

    Returns:
        64-символьная hex-строка (32 байта) — комбинированный ключ.
    """
    key_bytes = bytes.fromhex(key_hex)
    password_bytes = password.encode("utf-8")
    combined = hmac.new(key_bytes, password_bytes, hashlib.sha256).hexdigest()
    return combined
