"""
u2f_auth_flipper — FIDO2/U2F авторизация через Flipper Zero.

Экспортирует основные функции для регистрации и аутентификации:
  • u2f_enroll()       — регистрация Flipper + шифрование мастер-ключа
  • u2f_authenticate() — аутентификация + расшифровка мастер-ключа
  • vault_exists()     — проверка наличия хранилища
  • vault_info()       — метаинформация о хранилище
  • delete_vault()     — безопасное удаление хранилища

Использование:
    from u2f_auth_flipper import u2f_enroll, u2f_authenticate

    # Регистрация (один раз)
    u2f_enroll(pin="1234")

    # Аутентификация (каждый раз)
    master_key = u2f_authenticate(pin="1234")
"""

from u2f_auth_flipper.u2f_auth import (
    u2f_enroll,
    u2f_authenticate,
    vault_exists,
    vault_info,
    delete_vault,
    U2FError,
    DeviceNotFoundError,
    VaultNotFoundError,
    AuthenticationError,
)

__all__ = [
    "u2f_enroll",
    "u2f_authenticate",
    "vault_exists",
    "vault_info",
    "delete_vault",
    "U2FError",
    "DeviceNotFoundError",
    "VaultNotFoundError",
    "AuthenticationError",
]
