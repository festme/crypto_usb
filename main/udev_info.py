"""
udev_info.py — обработчик USB-устройств: получение информации и валидация
"""
import logging
from pathlib import Path
from dataclasses import dataclass
import sys
import pyudev

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from key_utils import get_key
from db_config.db_cfg import get_check_usb_valid, get_password_setting, get_setting_pass

def get_connected_usb_devices() -> list[tuple[str, str]]:
    """Возвращает список подключённых USB-дисков с их fingerprint.

    Returns:
        Список кортежей (fingerprint, описание) для каждого USB-диска.
    """
    context = pyudev.Context()
    devices = []
    for device in context.list_devices(subsystem='block', DEVTYPE='disk'):
        if device.get('ID_BUS') != 'usb':
            continue
        fingerprint = build_usb_fingerprint(device)
        model = device.get('ID_MODEL', 'Unknown')
        node = device.device_node or ''
        devices.append((fingerprint, f"{model} ({node})"))
    return devices


def get_device_by_fingerprint(fingerprint: str) -> "pyudev.Device | None":
    """Ищет подключённое USB-устройство по его fingerprint.

    Args:
        fingerprint: Строка вида 'VID:PID:SERIAL'.

    Returns:
        Объект pyudev.Device если найдено, иначе None.
    """
    context = pyudev.Context()
    for device in context.list_devices(subsystem='block', DEVTYPE='disk'):
        if device.get('ID_BUS') != 'usb':
            continue
        if build_usb_fingerprint(device) == fingerprint:
            return device
    return None


def build_usb_fingerprint(device: pyudev.Device) -> str:
    """Строит уникальный отпечаток USB-устройства из нескольких полей.

    Args:
        device: Объект устройства pyudev.

    Returns:
        Строка-отпечаток вида 'VID:PID:SERIAL' или fallback на device_node.
    """
    vendor_id  = device.get('ID_VENDOR_ID', '')   # например: 058f
    model_id   = device.get('ID_MODEL_ID', '')    # например: 6387
    serial     = device.get('ID_SERIAL_SHORT', '') # серийник без имени модели

    if vendor_id and model_id:
        # Формат: VID:PID:SERIAL — максимально уникален
        return f"{vendor_id}:{model_id}:{serial}"

    # Fallback если udev не отдал VID/PID
    return device.get('ID_SERIAL') or device.device_node

def validate_usb_device(device: pyudev.Device) -> bool:
    """Валидирует подключённое USB-устройство по сохранённому USB_ID.

    Args:
        device: Объект устройства pyudev, полученный из монитора.

    Returns:
        True если устройство валидно, False иначе.
    """
    # Используем build_usb_fingerprint для получения уникального идентификатора
    usb_id = build_usb_fingerprint(device)
    is_valid = get_check_usb_valid(usb_id)

    if is_valid:
        logging.info(f"\n✓ Вставленно валидное USB-устройство: {usb_id}")
    else:
        logging.warning(f"✗ Невалидное USB-устройство: {usb_id}")
        logging.info(f"  → ID_MODEL        : {device.get('ID_MODEL')}")
        logging.info(f"  → USB_FINGERPRINT : {usb_id}")
        logging.info("  → Используй пункт меню '3' чтобы зарегистрировать это устройство")

    if device.action == 'remove':
        logging.info(f"  → Устройство {usb_id} было АВАРИЙНО ОТКЛЮЧЕННО")
        logging.info("  → USB-флешка НЕ ЗАШИФРОВАННА")

    return is_valid
## class payload
@dataclass
class UsbCryptoPayload:
    device_node: str        # /dev/sdb — путь к блочному устройству
    fingerprint: str        # VID:PID:SERIAL — для верификации
    key_hex: str            # 64 hex символа — ключ AES-256
    method: int             # 0 или 1 — метод шифрования
    action: str             # "encrypt" / "decrypt

def encrypted_valid_usb(device: pyudev.Device, key_hex: str) -> UsbCryptoPayload:
    """Функция для обработки зашифрованного USB-устройства."""
    logging.info("  → Процесс зашифровки USB-устройства начат.")
    

    finger_print = build_usb_fingerprint(device)
    method = get_setting_pass() or 0

    payload = UsbCryptoPayload(
        device_node=device.device_node,
        fingerprint=finger_print,
        key_hex=key_hex,
        method=method,
        action="encrypt"
    )

    logging.info(f"  → USB-устройство {finger_print} готово к шифрованию")
    password_setting = get_password_setting()
    if password_setting == 1:
        logging.info(f"  → ВАШ ПАРОЛЬ: {get_key()}\n")
    else:
        logging.info("  → ПАРОЛЬ СКРЫТ ИСХОДЯ ИЗ НАСТРОЕК (default, введите цифру '5' в меню для изменения)\n")
    logging.info(f"  → device_node : {payload.device_node}")
    logging.info(f"  → fingerprint : {payload.fingerprint}")
    logging.info(f"  → method      : {payload.method}")
    logging.info(f"  → action      : {payload.action}")

    return payload

def decrypt_usb(device: pyudev.Device, key_hex: str) -> UsbCryptoPayload:
    logging.info("  → Процесс расшифровки USB-устройства начат.")
    

    finger_print = build_usb_fingerprint(device)
    method = get_setting_pass() or 0

    payload = UsbCryptoPayload(
        device_node=device.device_node,
        fingerprint=finger_print,
        key_hex=key_hex,
        method=method,
        action="decrypt"
    )

    logging.info(f"  → USB-устройство {finger_print} готово к расшифровке")
    password_setting = get_password_setting()
    if password_setting == 1:
        logging.info(f"  → ВАШ ПАРОЛЬ: {get_key()}\n")
    else:
        logging.info("  → ПАРОЛЬ СКРЫТ ИСХОДЯ ИЗ НАСТРОЕК (default, введите цифру '5' в меню для изменения)\n")
    logging.info(f"  → device_node : {payload.device_node}")
    logging.info(f"  → fingerprint : {payload.fingerprint}")
    logging.info(f"  → method      : {payload.method}")
    logging.info(f"  → action      : {payload.action}")

    return payload

def status_valid_usb() -> bool:
    """Проверяет, вставлено ли хотя бы одно зарегистрированное USB-устройство.

    Returns:
        True если среди подключённых есть валидное устройство, False иначе.
    """
    for fingerprint, _ in get_connected_usb_devices():
        if get_check_usb_valid(fingerprint):
            return True
    return False