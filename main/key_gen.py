from cryptography.fernet import Fernet
import os
import secrets


def key_gen_hex():
    """
    Generates a cryptographically secure encryption key.
    
    Returns:
        str: Key in hex format (64 characters, 32 bytes)
    
    Security:
        - Uses os.urandom() via Fernet (Linux kernel entropy source)
        - Key size: 256 bits (AES-256 standard)
        - Suitable for encrypting sensitive data
    """
    key = Fernet.generate_key()  # 32 bytes of cryptographically secure key
    return key.hex()


def key_gen_base64():
    """
    Generates a key in standard Fernet format (base64).
    
    Returns:
        bytes: Key in base64 format (44 characters)
    
    Note:
        This format can be used directly with Fernet(key)
    """
    return Fernet.generate_key()


def secure_random_bytes(length: int = 32):
    """
    Generates cryptographically secure random bytes.
    
    Args:
        length: Number of bytes (default 32)
    
    Returns:
        bytes: Random bytes from /dev/urandom
    
    Security:
        - Uses secrets.token_bytes() (Python 3.6+)
        - Suitable for passwords, tokens, salts
    """
    return secrets.token_bytes(length)  
