"""
u2f_auth.py — FIDO2/U2F авторизация через Flipper Zero.

Модуль обеспечивает:
  • Регистрацию Flipper Zero как FIDO2 аутентификатора
  • Аутентификацию с проверкой физического присутствия устройства
  • Шифрование/расшифровку мастер-ключа через U2F-привязанное хранилище (vault)

Архитектура безопасности:
  ┌────────────────────────────────────────────────────────────────┐
  │  Enrollment (регистрация):                                     │
  │    1. FIDO2 make_credential → credential_id + public_key       │
  │    2. vault_key = HKDF(credential_id || PIN, salt)             │
  │    3. AES-256-GCM(master_key, vault_key) → encrypted vault     │
  ├────────────────────────────────────────────────────────────────┤
  │  Authentication (аутентификация):                              │
  │    1. FIDO2 get_assertion → подпись проверяется public_key     │
  │    2. vault_key = HKDF(credential_id || PIN, salt)             │
  │    3. AES-256-GCM decrypt → master_key                        │
  └────────────────────────────────────────────────────────────────┘

Факторы защиты:
  • Физический фактор: FIDO2 assertion требует нажатия кнопки на Flipper
  • Фактор знания (опц.): PIN добавляет второй фактор к vault_key
  • Без Flipper → assertion провалится → ключ не выдаётся
  • Без PIN → vault_key не деривируется → расшифровка невозможна

⚠ credential_id хранится в vault.json (ограничение FIDO2 без hmac-secret).
   Для максимальной безопасности ВСЕГДА используй PIN.
"""

import base64
import hashlib
import json
import logging
import secrets
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from fido2.hid import CtapHidDevice
from fido2.client import Fido2Client, DefaultClientDataCollector, UserInteraction
from fido2.server import Fido2Server
from fido2.webauthn import AttestedCredentialData


log = logging.getLogger(__name__)


# ==================== Константы ====================

# Flipper Zero USB VID/PID
FLIPPER_VID = 0x0483
FLIPPER_PID = 0x5740

# FIDO2 Relying Party
RP_ID = "cryptousb.local"
RP_NAME = "CryptoUSB"
ORIGIN = f"https://{RP_ID}"

# Пользователь FIDO2 (фиксированный — одно устройство на проект)
USER_ID = b"cryptousb_master_user"
USER_NAME = "cryptousb"

# Пути
PROJECT_ROOT = Path(__file__).resolve().parent.parent
VAULT_PATH = PROJECT_ROOT / "u2f_auth_flipper" / "vault.json"
KEY_PATH = PROJECT_ROOT / "key.txt"

# Параметры деривации и шифрования
VAULT_INFO = b"cryptousb-u2f-vault-v1"
VAULT_AAD = b"cryptousb-vault-aead-v1"
VAULT_VERSION = 1


# ==================== Исключения ====================


class U2FError(Exception):
    """Базовое исключение U2F модуля."""
    pass


class DeviceNotFoundError(U2FError):
    """Flipper Zero не обнаружен по USB."""
    pass


class VaultNotFoundError(U2FError):
    """Файл хранилища vault.json не найден."""
    pass


class AuthenticationError(U2FError):
    """Ошибка аутентификации (assertion / PIN / расшифровка)."""
    pass


# ==================== CLI Interaction ====================


class CliInteraction(UserInteraction):
    """Интерактивный UI для CLI — запрос касания и PIN на устройстве."""

    def prompt_up(self) -> None:
        """Запрос физического подтверждения (нажатие кнопки)."""
        print("\n  👆 Нажми кнопку на Flipper Zero...")

    def request_pin(self, permissions, rp_id) -> str | None:
        """Запрос PIN устройства (Flipper не использует FIDO2 PIN)."""
        return None

    def request_uv(self, permissions, rp_id) -> bool:
        """Запрос верификации пользователя."""
        return True


# ==================== Внутренние утилиты ====================


def _find_flipper() -> CtapHidDevice:
    """Ищет подключённый Flipper Zero по USB HID (VID:PID).

    Returns:
        CTAP HID устройство Flipper Zero.

    Raises:
        DeviceNotFoundError: Flipper Zero не подключён.
    """
    for dev in CtapHidDevice.list_devices():
        desc = dev.descriptor
        if desc.vid == FLIPPER_VID and desc.pid == FLIPPER_PID:
            return dev
    raise DeviceNotFoundError(
        "Flipper Zero не найден. "
        "Подключи устройство по USB и убедись, что U2F активирован."
    )


def _create_client(device: CtapHidDevice) -> Fido2Client:
    """Создаёт FIDO2 клиент для работы с Flipper Zero.

    Args:
        device: CTAP HID устройство.

    Returns:
        Настроенный Fido2Client.
    """
    return Fido2Client(
        device,
        client_data_collector=DefaultClientDataCollector(ORIGIN),
        user_interaction=CliInteraction(),
    )


def _create_server() -> Fido2Server:
    """Создаёт FIDO2 сервер с параметрами проекта.

    Returns:
        Настроенный Fido2Server.
    """
    rp = {"id": RP_ID, "name": RP_NAME}
    return Fido2Server(rp)


def _derive_vault_key(
    credential_id: bytes,
    salt: bytes,
    pin: str | None = None,
) -> bytes:
    """Деривирует 32-байтный ключ шифрования хранилища.

    Использует HKDF-SHA256:
      IKM = credential_id [|| PIN.encode()]
      salt = случайная соль (16 байт)
      info = "cryptousb-u2f-vault-v1"

    Args:
        credential_id: Идентификатор FIDO2 credential.
        salt: Случайная соль (16 байт).
        pin: Опциональный PIN пользователя (второй фактор).

    Returns:
        32 байта — ключ для AES-256-GCM.
    """
    ikm = credential_id
    if pin:
        ikm += pin.encode("utf-8")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=VAULT_INFO,
    )
    return hkdf.derive(ikm)


def _encrypt_master_key(master_key_hex: str, vault_key: bytes) -> tuple[bytes, bytes]:
    """Шифрует мастер-ключ AES-256-GCM.

    Args:
        master_key_hex: Мастер-ключ в hex формате.
        vault_key: 32-байтный ключ шифрования.

    Returns:
        Кортеж (nonce_12_bytes, ciphertext_with_tag).
    """
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(vault_key)
    ciphertext = aesgcm.encrypt(nonce, master_key_hex.encode("utf-8"), VAULT_AAD)
    return nonce, ciphertext


def _decrypt_master_key(
    ciphertext: bytes,
    nonce: bytes,
    vault_key: bytes,
) -> str:
    """Расшифровывает мастер-ключ из хранилища.

    Args:
        ciphertext: Зашифрованные данные (включая GCM-тег, 16 байт).
        nonce: 12-байтный nonce.
        vault_key: 32-байтный ключ шифрования.

    Returns:
        Мастер-ключ в hex формате.

    Raises:
        AuthenticationError: Неверный PIN или повреждённое хранилище.
    """
    aesgcm = AESGCM(vault_key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, VAULT_AAD)
        return plaintext.decode("utf-8")
    except Exception as e:
        raise AuthenticationError(
            "Расшифровка не удалась. Неверный PIN или данные повреждены."
        ) from e


# --- Base64 хелперы ---

def _b64e(data: bytes) -> str:
    """Base64-кодирование байтов → строка."""
    return base64.b64encode(data).decode("ascii")


def _b64d(s: str) -> bytes:
    """Base64-декодирование строки → байты."""
    return base64.b64decode(s)


# --- Хранилище (vault.json) ---

def _save_vault(vault_data: dict) -> None:
    """Сохраняет хранилище в JSON файл с ограниченными правами.

    Args:
        vault_data: Словарь с данными хранилища.
    """
    VAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(VAULT_PATH, "w", encoding="utf-8") as f:
        json.dump(vault_data, f, indent=2, ensure_ascii=False)
    # Права 600: только владелец может читать/писать
    VAULT_PATH.chmod(0o600)
    log.info("  💾 Хранилище сохранено: %s", VAULT_PATH)


def _load_vault() -> dict:
    """Загружает хранилище из JSON файла.

    Returns:
        Словарь с данными хранилища.

    Raises:
        VaultNotFoundError: Файл не найден.
    """
    if not VAULT_PATH.exists():
        raise VaultNotFoundError(
            f"Хранилище не найдено: {VAULT_PATH}\n"
            "Сначала выполни регистрацию: python -m u2f_auth_flipper.main enroll"
        )
    with open(VAULT_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


# ==================== Публичный API ====================


def u2f_enroll(
    master_key_hex: str | None = None,
    pin: str | None = None,
) -> dict:
    """Регистрирует Flipper Zero и шифрует мастер-ключ в хранилище.

    Процесс:
      1. Читает мастер-ключ из key.txt (или принимает явно)
      2. FIDO2 make_credential на Flipper Zero
      3. Деривирует vault_key = HKDF(credential_id || PIN, salt)
      4. Шифрует мастер-ключ AES-256-GCM → vault.json

    Args:
        master_key_hex: Мастер-ключ в hex. None → читает из key.txt.
        pin: Опциональный PIN (рекомендуется для 2FA).

    Returns:
        Метаданные хранилища (без секретов).

    Raises:
        DeviceNotFoundError: Flipper Zero не подключён.
        FileNotFoundError: key.txt не найден.
    """
    # 1. Получаем мастер-ключ
    if master_key_hex is None:
        if not KEY_PATH.exists():
            raise FileNotFoundError(
                f"Файл ключа не найден: {KEY_PATH}\n"
                "Сгенерируй ключ через daemon.py (пункт 3) или вручную."
            )
        master_key_hex = KEY_PATH.read_text(encoding="utf-8").strip()

    # 2. Находим Flipper Zero
    print("  🔍 Поиск Flipper Zero...")
    device = _find_flipper()
    print("  ✅ Flipper Zero найден!")

    # 3. FIDO2 регистрация
    client = _create_client(device)
    server = _create_server()

    user = {
        "id": USER_ID,
        "name": USER_NAME,
        "display_name": "CryptoUSB Master",
    }

    create_options, state = server.register_begin(
        user,
        user_verification="discouraged",
        authenticator_attachment="cross-platform",
    )

    print("  📝 Регистрация FIDO2 credential...")
    print("  👆 Подтверди на Flipper Zero...")

    result = client.make_credential(create_options["publicKey"])
    auth_data = server.register_complete(state, result)

    cred_data = auth_data.credential_data
    if cred_data is None:
        raise U2FError("Flipper не вернул credential data. Попробуй снова.")

    credential_id = cred_data.credential_id
    print(f"  ✅ Credential создан: {credential_id.hex()[:16]}...")

    # 4. Шифруем мастер-ключ
    salt = secrets.token_bytes(16)
    vault_key = _derive_vault_key(credential_id, salt, pin)
    nonce, encrypted_key = _encrypt_master_key(master_key_hex, vault_key)

    # 5. Формируем и сохраняем хранилище
    vault_data = {
        "version": VAULT_VERSION,
        "rp_id": RP_ID,
        "credential_data": _b64e(bytes(cred_data)),
        "credential_id": _b64e(credential_id),
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "encrypted_key": _b64e(encrypted_key),
        "pin_required": pin is not None,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _save_vault(vault_data)

    # Зачистка чувствительных данных из памяти
    vault_key = b"\x00" * 32  # noqa: F841

    print("  🔐 Мастер-ключ зашифрован и сохранён в хранилище.")
    if pin:
        print("  🔑 PIN установлен — потребуется при каждой аутентификации.")
    else:
        print("  ⚠️  PIN не установлен. Рекомендуется для максимальной безопасности!")

    print("\n  💡 Рекомендация: удали key.txt после успешной проверки (auth).")

    return {
        "version": VAULT_VERSION,
        "rp_id": RP_ID,
        "pin_required": pin is not None,
        "credential_id_short": credential_id.hex()[:16] + "...",
        "created_at": vault_data["created_at"],
    }


def u2f_authenticate(pin: str | None = None) -> str:
    """Аутентифицирует через Flipper Zero и возвращает мастер-ключ.

    Процесс:
      1. Загружает vault.json → credential_data, salt, nonce, ciphertext
      2. FIDO2 get_assertion → подпись проверяется public_key
      3. vault_key = HKDF(credential_id || PIN, salt)
      4. AES-256-GCM decrypt → мастер-ключ

    Args:
        pin: PIN (если был задан при enroll).

    Returns:
        Мастер-ключ в hex формате (64+ символа).

    Raises:
        VaultNotFoundError: Хранилище не найдено.
        DeviceNotFoundError: Flipper Zero не подключён.
        AuthenticationError: Assertion не пройден / неверный PIN.
    """
    # 1. Загружаем хранилище
    vault = _load_vault()

    if vault.get("pin_required") and not pin:
        raise AuthenticationError(
            "Требуется PIN (был задан при регистрации). "
            "Передай pin= при вызове."
        )

    credential_id = _b64d(vault["credential_id"])
    cred_data_raw = _b64d(vault["credential_data"])
    salt = _b64d(vault["salt"])
    nonce = _b64d(vault["nonce"])
    encrypted_key = _b64d(vault["encrypted_key"])

    # Восстанавливаем AttestedCredentialData из байтов
    cred_data = AttestedCredentialData(cred_data_raw)

    # 2. Находим Flipper Zero
    print("  🔍 Поиск Flipper Zero...")
    device = _find_flipper()
    print("  ✅ Flipper Zero найден!")

    # 3. FIDO2 аутентификация (assertion)
    client = _create_client(device)
    server = _create_server()

    credentials = [cred_data]

    request_options, state = server.authenticate_begin(
        credentials,
        user_verification="discouraged",
    )

    print("  🔐 FIDO2 аутентификация...")
    print("  👆 Подтверди на Flipper Zero...")

    assertion_selection = client.get_assertion(request_options["publicKey"])
    response = assertion_selection.get_response(0)

    # Верификация подписи (криптографическое доказательство Flipper'а)
    try:
        server.authenticate_complete(state, credentials, response)
    except Exception as e:
        raise AuthenticationError(
            f"FIDO2 assertion провалился: {e}\n"
            "Убедись, что используешь тот же Flipper Zero, что при регистрации."
        ) from e

    print("  ✅ Flipper Zero аутентифицирован!")

    # 4. Расшифровываем мастер-ключ
    vault_key = _derive_vault_key(credential_id, salt, pin)
    master_key_hex = _decrypt_master_key(encrypted_key, nonce, vault_key)

    # Зачистка
    vault_key = b"\x00" * 32  # noqa: F841

    print("  🔓 Мастер-ключ успешно расшифрован.")
    return master_key_hex


def vault_exists() -> bool:
    """Проверяет, существует ли хранилище U2F.

    Returns:
        True если vault.json существует.
    """
    return VAULT_PATH.exists()


def vault_info() -> dict | None:
    """Возвращает метаинформацию о хранилище (без секретных данных).

    Returns:
        Словарь с метаданными или None если хранилище не найдено.
    """
    if not vault_exists():
        return None
    vault = _load_vault()
    cred_id_hex = _b64d(vault["credential_id"]).hex()
    return {
        "version": vault.get("version"),
        "rp_id": vault.get("rp_id"),
        "pin_required": vault.get("pin_required"),
        "created_at": vault.get("created_at"),
        "credential_id_short": cred_id_hex[:16] + "...",
    }


def delete_vault() -> bool:
    """Безопасно удаляет хранилище (перезаписывает нулями перед удалением).

    Returns:
        True если файл удалён, False если не существовал.
    """
    if not VAULT_PATH.exists():
        return False

    # Перезаписываем содержимое нулями перед удалением
    size = VAULT_PATH.stat().st_size
    with open(VAULT_PATH, "wb") as f:
        f.write(b"\x00" * size)
        f.flush()

    VAULT_PATH.unlink()
    log.info("  🗑️  Хранилище удалено: %s", VAULT_PATH)
    return True
