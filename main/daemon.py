"""
daemon.py — демон для автоматической расшифровки USB-накопителя при подключении
"""
import logging
import threading
import sys
import getpass
from pathlib import Path

import pyudev

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from db_config.db_cfg import get_password_setting, update_password_setting
from udev_info import (
    encrypted_valid_usb,
    status_valid_usb,
    validate_usb_device,
    decrypt_usb,
    get_device_by_fingerprint,
    build_usb_fingerprint,
)
from key_utils import get_key, key_exists, derive_combined_key
from journal import (
    OperationJournal,
    cleanup_cusb_tmp,
    report_interrupted_session,
)


try:
    from db_config.db_cfg import (
        init_db,
        close_db,
        get_setting_usb,
        get_setting_pass,
        update_setting_usb,
        update_setting_pass,
        get_auto_decrypt_mode,
        update_auto_decrypt_mode,
    )
    from key_gen import key_gen_hex
except Exception as e:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    logging.error(f"Failed to import db_config.db_cfg: {e}")
    raise SystemExit(1)
logging.basicConfig(
    level=logging.INFO,  # Уровень логирования
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),  # Вывод в консоль
        #logging.FileHandler("crypto_usb.log", encoding="utf-8")  # Лог в файл
    ]
)

# Имена режимов авто-расшифровки
AUTO_DECRYPT_NAMES: dict[int, str] = {
    0: "АВТО (key.txt)",
    1: "ПО ПАРОЛЮ (key.txt + пароль)",
    2: "ВЫКЛЮЧЕНА (только вручную)",
}

# --- Глобальное состояние для межпоточного взаимодействия ---
# Когда режим = 1 (по паролю) и USB вставлена, монитор ставит событие,
# а input-поток запрашивает пароль у пользователя.
_pending_password_event = threading.Event()
_pending_device_lock = threading.Lock()
_pending_device: pyudev.Device | None = None
_pending_password: str = ""
_pending_password_ready = threading.Event()


def _get_effective_key(password: str | None = None) -> str:
    """Возвращает эффективный ключ шифрования.

    Args:
        password: Пароль пользователя (если режим 1).
                  None = использовать только key.txt.

    Returns:
        Hex-строка ключа для передачи в C++ криптомодуль.
    """
    file_key = get_key()
    if password:
        return derive_combined_key(file_key, password)
    return file_key


def _show_menu() -> None:
    """Выводит интерактивное меню."""
    print(
        "\n=== Меню ===\n"
        "  0 — завершить программу\n"
        "  1 — показать текущие настройки\n"
        "  2 — изменить метод шифрования\n"
        "  3 — создать ключ шифрования\n"
        "  4 — изменить USB_ID\n"
        "  5 — изменить настройку показа пароля\n"
        "  6 — зашифровать USB-накопитель\n"
        "  7 — расшифровать USB-накопитель\n"
        "  8 — режим авто-расшифровки\n"
        "  9 — проверить прерванные сессии\n"
        "  ? — показать меню снова\n"
    )


def _prompt_password(action: str = "расшифровки") -> str | None:
    """Запрашивает пароль у пользователя.

    Args:
        action: Название операции для промпта.

    Returns:
        Пароль или None при отмене.
    """
    try:
        pwd = getpass.getpass(f"  🔑 Введите пароль для {action} (ENTER = отмена): ")
        if not pwd:
            logging.info("  → Операция отменена (пустой пароль).")
            return None
        return pwd
    except (EOFError, KeyboardInterrupt):
        return None


def user_input(stop_event: threading.Event):
    """Отслеживает ввод пользователя для завершения программы."""
    global _pending_device, _pending_password

    _show_menu()

    while not stop_event.is_set():
        # Проверяем, не ждёт ли монитор пароль от пользователя
        if _pending_password_event.is_set():
            _pending_password_event.clear()
            with _pending_device_lock:
                dev = _pending_device
            if dev:
                fp = build_usb_fingerprint(dev)
                logging.info(f"  🔐 USB {fp} требует пароль для расшифровки.")
                pwd = _prompt_password()
                if pwd:
                    _pending_password = pwd
                    _pending_password_ready.set()
                else:
                    _pending_password = ""
                    _pending_password_ready.set()
            continue

        state_valid_usb_pluuged = status_valid_usb()
        if state_valid_usb_pluuged:
            user_command = input("[✓ STATUS: valid_USB detected] > ").strip()
        else:
            user_command = input("[✗ STATUS: valid_USB not detected] > ").strip()
        if user_command == "?":
            _show_menu()
        elif user_command == "0":
            stop_event.set()
            logging.info("→ Завершение работы...")

        elif user_command == "1":
            logging.info("ваши настройки:")
            usb_id = get_setting_usb()
            password = get_setting_pass()
            password_setting = get_password_setting()
            auto_mode = get_auto_decrypt_mode()
            logging.info(f"  VALID USB_ID          : {usb_id}")
            logging.info(f"  CRYPTO METHOD         : {password} ({'AES-256-GCM' if password == 0 else 'ChaCha20-Poly1305'})")
            logging.info(f"  PASSWORD VIEW         : {password_setting}")
            logging.info(f"  AUTO DECRYPT MODE     : {auto_mode} ({AUTO_DECRYPT_NAMES.get(auto_mode, '?')})")

        elif user_command == "2":
            # Показываем текущие настройки
            current_pass = get_setting_pass()
            if current_pass == 1:
                logging.info(f"→ Текущий метод шифрования: ПРОСТОЙ (0 - сложный, 1 - простой)\n")
            else:
                logging.info(f"→ Текущий метод шифрования: СЛОЖНЫЙ (0 - сложный, 1 - простой)\n")
            
            # Запрашиваем новый метод
            pass_method = input("Введите новый метод (0/1): ").strip()
            
            if pass_method in ("0", "1"):
                update_setting_pass(int(pass_method))  # Преобразуем в int!
                logging.info(f"✓ Метод шифрования изменён на: {pass_method}\n\n")
            else:
                logging.info("✗ Некорректный ввод. Попробуй снова.\n\n")
        elif user_command == "3":
            new_key = key_gen_hex()
            result = key_exists()
            key_readed = get_key()
            if result:
                logging.info("→ Ключ уже существует. Создание нового ключа перезапишет существующий.\n")
                confirm = input("Вы уверены, что хотите создать новый ключ? (y/Enter): \n")
                if confirm.lower() not in ('y', ''):
                    logging.info(" Операция создания ключа отменена.\n\n")
                    continue
                else:
                    logging.info("→ Создание нового ключа...\n")
                    key_path = PROJECT_ROOT / "key.txt"
                    if result:
                        with open(key_path, "w", encoding="utf-8") as key_file:
                            new_key = key_gen_hex()
                            key_file.write(new_key)
                    logging.info(f" ПАРОЛЬ {mask_secret(key_readed)} был СКОМПРОМЕТИРОВАН.")
                    logging.info("✓ Новый ключ создан и сохранён в key.txt\n\n")
            else:
                logging.info("→ Создание нового ключа...\n")
                key_path = PROJECT_ROOT / "key.txt"
                with open(key_path, "w+", encoding="utf-8") as key_file:
                    new_key = key_gen_hex()
                    key_file.write(new_key)
                logging.info("✓ Новый ключ создан и сохранён в key.txt\n\n")
        elif user_command == "4":
            # FIX: вся логика смены USB_ID перенесена в правильный блок
            from udev_info import get_connected_usb_devices
            current_id = get_setting_usb()
            logging.info(f"→ Текущий USB_ID: {current_id or 'НЕ УСТАНОВЛЕН'}")

            # Показываем подключённые USB для удобного выбора
            connected = get_connected_usb_devices()
            if connected:
                logging.info("→ Подключённые USB-устройства:")
                for i, (fp, desc) in enumerate(connected, start=1):
                    logging.info(f"  {i}. {desc}")
                    logging.info(f"     fingerprint: {fp}")
                choice = input(
                    "Введите номер устройства для регистрации,\n"
                    "свой USB_ID вручную, или ENTER для сброса: "
                ).strip()
                if choice.isdigit() and 1 <= int(choice) <= len(connected):
                    new_usb_id = connected[int(choice) - 1][0]
                else:
                    new_usb_id = choice  # ручной ввод или пустая строка
            else:
                logging.info("→ Нет подключённых USB-устройств. Подключи флешку и попробуй снова.")
                new_usb_id = input("Или введи USB_ID вручную (ENTER для сброса): ").strip()

            if new_usb_id:
                update_setting_usb(new_usb_id)
                logging.info(f"✓ USB_ID изменён на: {new_usb_id}")
            else:
                update_setting_usb(None)
                logging.info("✓ USB_ID сброшен")
        elif user_command == "5":
            # FIX: логика настройки показа пароля перенесена в правильный блок
            password_setting = get_password_setting()
            if password_setting == 1:
                logging.info(f"→ Текущая настройка показа пароля: ПОКАЗЫВАТЬ ПАРОЛЬ (1)")
            else:
                logging.info("→ Текущая настройка показа пароля: НЕ ПОКАЗЫВАТЬ ПАРОЛЬ (0)")
            current_setting = input("Введите новую настройку показа пароля (0/1): ").strip()
            if current_setting in ("0", "1"):
                approved = input("Подтвердите изменение настройки показа пароля. Это снизит вашу безопасность (y/n): ").strip().lower()
                if approved == "y" or approved == "":
                    update_password_setting(int(current_setting))
                    logging.info(f"✓ Настройка показа пароля изменена на: {current_setting}")
                else:
                    logging.info("✗ Изменение настройки показа пароля отменено.\n\n")
            else:
                logging.info("✗ Некорректный ввод. Попробуй снова.\n\n")
        elif user_command == "6":
            usb_id = get_setting_usb()
            if not usb_id:
                logging.info("✗ USB_ID не установлен. Сначала установите USB_ID.\n\n")
                continue
            device = get_device_by_fingerprint(usb_id)
            if not device:
                logging.info("✗ USB-устройство не найдено. Подключи флешку и попробуй снова.\n\n")
                continue
            # Шифрование: запрашиваем пароль если режим = 1
            auto_mode = get_auto_decrypt_mode()
            if auto_mode == 1:
                pwd = _prompt_password("шифрования")
                if not pwd:
                    continue
                key = _get_effective_key(pwd)
            else:
                key = _get_effective_key()
            encrypted_valid_usb(device, key)
        elif user_command == "7":
            usb_id = get_setting_usb()
            if not usb_id:
                logging.info("✗ USB_ID не установлен. Сначала установите USB_ID.\n\n")
                continue
            device = get_device_by_fingerprint(usb_id)
            if not device:
                logging.info("✗ USB-устройство не найдено. Подключи флешку и попробуй снова.\n\n")
                continue
            # Расшифровка: запрашиваем пароль если режим = 1
            auto_mode = get_auto_decrypt_mode()
            if auto_mode == 1:
                pwd = _prompt_password()
                if not pwd:
                    continue
                key = _get_effective_key(pwd)
            else:
                key = _get_effective_key()
            decrypt_usb(device, key)

        elif user_command == "8":
            # Режим авто-расшифровки
            current = get_auto_decrypt_mode()
            logging.info(f"→ Текущий режим: {current} ({AUTO_DECRYPT_NAMES.get(current, '?')})")
            print(
                "\n  Режимы авто-расшифровки:\n"
                "    0 — АВТО: при подключении USB расшифровка запускается автоматически (key.txt)\n"
                "    1 — ПО ПАРОЛЮ: при подключении USB запрашивается пароль (key.txt + пароль)\n"
                "    2 — ВЫКЛЮЧЕНА: только ручная расшифровка через меню (пункт 7)\n"
            )
            choice = input("Выбери режим (0/1/2): ").strip()
            if choice in ("0", "1", "2"):
                new_mode = int(choice)
                if new_mode == 1:
                    logging.info(
                        "  ⚠ ВАЖНО: файлы, зашифрованные в режиме «по паролю»,\n"
                        "     можно расшифровать ТОЛЬКО с тем же паролем + key.txt.\n"
                        "     Если забудешь пароль — данные НЕ восстановить!"
                    )
                    confirm = input("  Подтвердить? (y/n): ").strip().lower()
                    if confirm != "y":
                        logging.info("  → Отменено.")
                        continue
                update_auto_decrypt_mode(new_mode)
                logging.info(f"✓ Режим изменён на: {new_mode} ({AUTO_DECRYPT_NAMES[new_mode]})")
            else:
                logging.info("✗ Некорректный ввод.\n")

        elif user_command == "9":
            # Проверка прерванных сессий
            usb_id = get_setting_usb()
            if not usb_id:
                logging.info("✗ USB_ID не установлен.")
                continue
            journal = OperationJournal.load(usb_id)
            if journal and journal.is_interrupted:
                report_interrupted_session(journal)
                choice = input("  Удалить журнал прерванной сессии? (y/n): ").strip().lower()
                if choice == "y":
                    journal.finish()
                    logging.info("  ✓ Журнал удалён. При следующей операции обработка начнётся заново.")
            else:
                logging.info("  → Прерванных сессий не обнаружено.")


def monitor_usb(stop_event: threading.Event):
    """Мониторинг USB-устройств."""
    global _pending_device

    context = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem='block')
    monitor.start()

    while not stop_event.is_set():
        device = monitor.poll(timeout=1)
        if device is None:
            continue
        action = device.action
        if action in ("add", "remove") and device.device_type == 'disk':
            if device.get('ID_BUS') == 'usb':
                if device.get('ID_USB_DRIVER'):
                    is_valid = validate_usb_device(device)
                    fingerprint = build_usb_fingerprint(device)

                    if action == 'add' and is_valid:
                        # Проверяем прерванную сессию
                        old_journal = OperationJournal.load(fingerprint)
                        if old_journal and old_journal.is_interrupted:
                            report_interrupted_session(old_journal)

                        auto_mode = get_auto_decrypt_mode()

                        if auto_mode == 0:
                            # Режим 0: авто-расшифровка без пароля
                            logging.info("  → Авто-расшифровка USB на лету...")
                            decrypt_usb(device, _get_effective_key())

                        elif auto_mode == 1:
                            # Режим 1: требуется пароль — сигналим input-потоку
                            logging.info("  → USB обнаружена. Для расшифровки введите пароль...")
                            with _pending_device_lock:
                                _pending_device = device
                            _pending_password_ready.clear()
                            _pending_password_event.set()

                            # Ждём пароль от input-потока (таймаут 120с)
                            if _pending_password_ready.wait(timeout=120):
                                pwd = _pending_password
                                if pwd:
                                    logging.info("  → Расшифровка с паролем...")
                                    decrypt_usb(device, _get_effective_key(pwd))
                                else:
                                    logging.info("  → Расшифровка отменена пользователем.")
                            else:
                                logging.warning("  → Таймаут ожидания пароля (120с).")

                        elif auto_mode == 2:
                            # Режим 2: авто-расшифровка выключена
                            logging.info("  → Авто-расшифровка ВЫКЛЮЧЕНА. Используй меню (пункт 7).")

                    elif action == 'remove' and is_valid:
                        # Аварийное отключение — проверяем журнал
                        journal = OperationJournal.load(fingerprint)
                        if journal and journal.is_interrupted:
                            journal.abort("USB аварийно отключена")
                            logging.warning(
                                f"  ⚠ АВАРИЙНОЕ ОТКЛЮЧЕНИЕ во время "
                                f"{'шифрования' if journal.action == 'encrypt' else 'расшифровки'}!"
                            )
                            logging.warning(
                                f"    → Обработано: {journal.completed_count}/{journal.total} файлов"
                            )
                            if journal.in_progress:
                                logging.warning(
                                    f"    → Прервано на: {journal.in_progress}"
                                )
                            logging.info(
                                "    → При повторном подключении: временные файлы (.cusb_tmp) "
                                "будут очищены, операция продолжится с необработанных файлов."
                            )

def mask_secret(value: str, n: int = 6) -> str:
    """Маскирует секрет, показывая только первые и последние n символов.

    Args:
        value: Исходная строка (ключ, пароль).
        n: Кол-во открытых символов с каждого края.

    Returns:
        Строка вида 'abc123...xyz789', либо '***' если строка слишком короткая.
    """
    if len(value) <= n * 2:
        return "***"
    return f"{value[:n]}...{value[-n:]}"

def main():
    try:
        init_db()  # БД должна быть готова до старта потоков

        stop_event = threading.Event()

        input_thread = threading.Thread(target=user_input, args=(stop_event,), daemon=True)
        input_thread.start()

        # monitor тоже в отдельном потоке, чтобы не блокировать main
        monitor_thread = threading.Thread(target=monitor_usb, args=(stop_event,), daemon=True)
        monitor_thread.start()

        logging.info(" Демон запущен. Ожидание USB устройств...")
        logging.info("ваши настройки:")
        usb_id = get_setting_usb()
        password = get_setting_pass()
        password_setting = get_password_setting()
        auto_mode = get_auto_decrypt_mode()
        logging.info(f"  VALID USB_ID          : {usb_id}")
        logging.info(f"  CRYPTO METHOD         : {password} ({'AES-256-GCM' if password == 0 else 'ChaCha20-Poly1305'})")
        logging.info(f"  PASSWORD VIEW         : {password_setting}")
        logging.info(f"  AUTO DECRYPT MODE     : {auto_mode} ({AUTO_DECRYPT_NAMES.get(auto_mode, '?')})")

        # Проверяем прерванные сессии при старте
        if usb_id and OperationJournal.exists(usb_id):
            journal = OperationJournal.load(usb_id)
            if journal and journal.is_interrupted:
                report_interrupted_session(journal)
                logging.info("  → Подключи USB для автоматического продолжения операции.")

        # просто ждём сигнала завершения
        stop_event.wait()

    except KeyboardInterrupt:
        logging.info("Завершение работы по сигналу прерывания")
        stop_event.set()
    finally:
        logging.info(" Демон остановлен.\n\n")
        close_db()

if __name__ == "__main__":
    main()