"""
key_utils.py — утилиты для работы с ключом шифрования.
"""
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
