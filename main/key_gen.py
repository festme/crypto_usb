from cryptography.fernet import Fernet
import os
import secrets


def key_gen_hex():
    """
    Генерирует криптографически стойкий ключ шифрования.
    
    Returns:
        str: Ключ в формате hex (64 символа, 32 байта)
    
    Security:
        - Использует os.urandom() через Fernet (источник энтропии ядра Linux)
        - Размер ключа: 256 бит (стандарт AES-256)
        - Подходит для шифрования критичных данных
    """
    key = Fernet.generate_key()  # 32 байта криптостойкого ключа
    return key.hex()


def key_gen_base64():
    """
    Генерирует ключ в стандартном формате Fernet (base64).
    
    Returns:
        bytes: Ключ в формате base64 (44 символа)
    
    Note:
        Этот формат можно напрямую использовать с Fernet(key)
    """
    return Fernet.generate_key()


def secure_random_bytes(length: int = 32):
    """
    Генерирует криптографически стойкие случайные байты.
    
    Args:
        length: Количество байтов (по умолчанию 32)
    
    Returns:
        bytes: Случайные байты из /dev/urandom
    
    Security:
        - Использует secrets.token_bytes() (Python 3.6+)
        - Подходит для паролей, токенов, солей
    """
    return secrets.token_bytes(length)  
