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
from crypto_wrapper import (
    process_directory,
    count_encrypted,
    count_plain,
    get_or_mount_usb,
    unmount_partition,
    has_aes_ni,
    CryptoError,
    CryptoAuthError,
    _get_last_error,
)
from journal import (
    OperationJournal,
    cleanup_cusb_tmp,
    report_interrupted_session,
)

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
    """Шифрует все файлы на USB-устройстве.

    1. Строит payload с метаданными операции.
    2. Проверяет и очищает мусор от прерванных сессий.
    3. Монтирует USB (или использует существующую точку монтирования).
    4. Шифрует все незашифрованные файлы через C++ криптомодуль.
    5. Ведёт журнал операции для восстановления при аварийном отключении.
    6. Размонтирует если монтировали сами.

    Args:
        device: Объект устройства pyudev.
        key_hex: Мастер-ключ в hex-формате.

    Returns:
        UsbCryptoPayload с метаданными выполненной операции.
    """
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
    logging.info(f"  → method      : {payload.method} ({'AES-256-GCM' if method == 0 else 'ChaCha20-Poly1305'})")
    logging.info(f"  → action      : {payload.action}")

    # === Реальное шифрование ===
    mount_point, we_mounted = get_or_mount_usb(payload.device_node)
    if not mount_point:
        logging.error("  ✗ Не удалось смонтировать USB. Шифрование отменено.")
        return payload

    # Журнал операции
    journal = OperationJournal(
        fingerprint=finger_print,
        action="encrypt",
        mount_point=mount_point,
    )

    try:
        # Очистка мусора от прошлых прерванных сессий
        cleaned = cleanup_cusb_tmp(mount_point)
        if cleaned:
            logging.info(f"  → Очищено {cleaned} временных файлов от прошлых сессий")

        plain_count = count_plain(mount_point)
        journal.total = plain_count
        journal.save()
        logging.info(f"  → Файлов для шифрования: {plain_count}")

        if plain_count == 0:
            logging.info("  → Нет файлов для шифрования (все уже зашифрованы).")
            journal.finish()
            return payload

        def _progress(path: str, current: int, total: int, status: int) -> None:
            if status == 0:
                journal.mark_file_done(path)
                logging.info(f"  ✓ [{current}/{total}] {path}")
            else:
                err_msg = _get_last_error()
                journal.mark_file_started(path)  # Пометить как незавершённый
                logging.info(f"  ✗ [{current}/{total}] {path}")
                logging.error(f"      └─ код {status}: {err_msg}")

        processed = process_directory(
            mount_point, key_hex,
            action=0, method=method,
            recursive=True, on_progress=_progress,
        )
        logging.info(f"  ✓ Зашифровано файлов: {processed}/{plain_count}")
        journal.finish()

    except CryptoError as e:
        logging.error(f"  ✗ Ошибка шифрования: {e}")
        journal.abort(str(e))
    finally:
        if we_mounted:
            unmount_partition(mount_point)

    return payload


def decrypt_usb(device: pyudev.Device, key_hex: str) -> UsbCryptoPayload:
    """Расшифровывает все файлы на USB-устройстве на лету.

    Метод шифрования определяется АВТОМАТИЧЕСКИ из заголовка каждого файла.
    Не нужно знать, был ли файл зашифрован AES-256-GCM или ChaCha20-Poly1305.

    1. Строит payload с метаданными операции.
    2. Проверяет и очищает мусор от прерванных сессий.
    3. Монтирует USB (или использует существующую точку монтирования).
    4. Расшифровывает все зашифрованные (.cusb) файлы через C++ криптомодуль.
    5. Ведёт журнал операции для восстановления.
    6. Размонтирует если монтировали сами.

    Args:
        device: Объект устройства pyudev.
        key_hex: Мастер-ключ в hex-формате.

    Returns:
        UsbCryptoPayload с метаданными выполненной операции.
    """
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
    logging.info(f"  → method      : авто-детект из заголовка каждого файла")
    logging.info(f"  → action      : {payload.action}")

    # === Реальная расшифровка на лету ===
    mount_point, we_mounted = get_or_mount_usb(payload.device_node)
    if not mount_point:
        logging.error("  ✗ Не удалось смонтировать USB. Расшифровка отменена.")
        return payload

    # Журнал операции
    journal = OperationJournal(
        fingerprint=finger_print,
        action="decrypt",
        mount_point=mount_point,
    )

    try:
        # Очистка мусора от прошлых прерванных сессий
        cleaned = cleanup_cusb_tmp(mount_point)
        if cleaned:
            logging.info(f"  → Очищено {cleaned} временных файлов от прошлых сессий")

        enc_count = count_encrypted(mount_point)
        journal.total = enc_count
        journal.save()
        logging.info(f"  → Зашифрованных файлов: {enc_count}")

        if enc_count == 0:
            logging.info("  → Нет зашифрованных файлов на устройстве.")
            journal.finish()
            return payload

        def _progress(path: str, current: int, total: int, status: int) -> None:
            if status == 0:
                journal.mark_file_done(path)
                logging.info(f"  ✓ [{current}/{total}] {path}")
            else:
                err_msg = _get_last_error()
                journal.mark_file_started(path)
                logging.info(f"  ✗ [{current}/{total}] {path}")
                logging.error(f"      └─ код {status}: {err_msg}")

        processed = process_directory(
            mount_point, key_hex,
            action=1,  # расшифровка — метод из заголовка, method игнорируется
            recursive=True, on_progress=_progress,
        )
        logging.info(f"  ✓ Расшифровано файлов: {processed}/{enc_count}")
        journal.finish()

    except CryptoAuthError as e:
        logging.error(f"  ✗ НЕВЕРНЫЙ КЛЮЧ или данные повреждены: {e}")
        journal.abort(str(e))
    except CryptoError as e:
        logging.error(f"  ✗ Ошибка расшифровки: {e}")
        journal.abort(str(e))
    finally:
        if we_mounted:
            unmount_partition(mount_point)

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