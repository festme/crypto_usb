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
    level=logging.INFO,  # Logging level
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),  # Output to console
        #logging.FileHandler("crypto_usb.log", encoding="utf-8")  # Log to file
    ]
)

# Имена режимов авто-расшифровки
AUTO_DECRYPT_NAMES: dict[int, str] = {
    0: "AUTO",
    1: "PASSWORD | KEY.txt + PASSWORD",
    2: "OFF",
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
        "\n=== Menu ===\n"
        "  0 — exit\n"
        "  1 — show current settings\n"
        "  2 — change encryption method\n"
        "  3 — generate encryption key\n"
        "  4 — change USB_ID\n"
        "  5 — toggle password visibility\n"
        "  6 — encrypt USB drive\n"
        "  7 — decrypt USB drive\n"
        "  8 — auto-decrypt mode\n"
        "  9 — check interrupted sessions\n"
        "  ? — show this menu\n"
    )


def _prompt_password(action: str = "decryption") -> str | None:
    """Запрашивает пароль у пользователя.

    Args:
        action: Название операции для промпта.

    Returns:
        Пароль или None при отмене.
    """
    try:
        pwd = getpass.getpass(f"  🔑 Enter password for {action} (ENTER = cancel): ")
        if not pwd:
            logging.info("  → Cancelled (empty password).")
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
                logging.info(f"  🔐 USB {fp} requires a password to decrypt.")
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
            logging.info("→ Shutting down...")

        elif user_command == "1":
            logging.info("your settings:")
            usb_id = get_setting_usb()
            password = get_setting_pass()
            password_setting = get_password_setting()
            auto_mode = get_auto_decrypt_mode()
            logging.info(f"  VALID USB_ID          : {usb_id}")
            logging.info(f"  CRYPTO METHOD         : {password} ({'AES-256-GCM' if password == 0 else 'ChaCha20-Poly1305'})")
            logging.info(f"  PASSWORD VIEW         : {password_setting}")
            logging.info(f"  AUTO DECRYPT MODE     : {auto_mode} ({AUTO_DECRYPT_NAMES.get(auto_mode, '?')})")

        elif user_command == "2":
            # Show current method
            current_pass = get_setting_pass()
            if current_pass == 1:
                logging.info(f"→ Current encryption method: ChaCha20-Poly1305 (0 = AES-256-GCM, 1 = ChaCha20-Poly1305)\n")
            else:
                logging.info(f"→ Current encryption method: AES-256-GCM (0 = AES-256-GCM, 1 = ChaCha20-Poly1305)\n")
            
            # Ask for new method
            pass_method = input("Enter new method (0/1): ").strip()
            
            if pass_method in ("0", "1"):
                update_setting_pass(int(pass_method))  # Преобразуем в int!
                logging.info(f"✓ Encryption method changed to: {pass_method}\n\n")
            else:
                logging.info("✗ Invalid input. Try again.\n\n")
        elif user_command == "3":
            new_key = key_gen_hex()
            result = key_exists()
            key_readed = get_key()
            if result:
                logging.info("→ Key already exists. Generating a new one will overwrite it.\n")
                confirm = input("Are you sure you want to generate a new key? (y/Enter): \n")
                if confirm.lower() not in ('y', ''):
                    logging.info(" Key generation cancelled.\n\n")
                    continue
                else:
                    logging.info("→ Generating new key...\n")
                    key_path = PROJECT_ROOT / "key.txt"
                    if result:
                        with open(key_path, "w", encoding="utf-8") as key_file:
                            new_key = key_gen_hex()
                            key_file.write(new_key)
                    logging.info(f" KEY {mask_secret(key_readed)} has been COMPROMISED.")
                    logging.info("✓ New key generated and saved to key.txt\n\n")
            else:
                logging.info("→ Generating new key...\n")
                key_path = PROJECT_ROOT / "key.txt"
                with open(key_path, "w+", encoding="utf-8") as key_file:
                    new_key = key_gen_hex()
                    key_file.write(new_key)
                logging.info("✓ New key generated and saved to key.txt\n\n")
        elif user_command == "4":
            from udev_info import get_connected_usb_devices
            current_id = get_setting_usb()
            logging.info(f"→ Current USB_ID: {current_id or 'NOT SET'}")

            # Show connected USB devices
            connected = get_connected_usb_devices()
            if connected:
                logging.info("→ Connected USB devices:")
                for i, (fp, desc) in enumerate(connected, start=1):
                    logging.info(f"  {i}. {desc}")
                    logging.info(f"     fingerprint: {fp}")
                choice = input(
                    "Enter device number to register,\n"
                    "a custom USB_ID, or ENTER to reset: "
                ).strip()
                if choice.isdigit() and 1 <= int(choice) <= len(connected):
                    new_usb_id = connected[int(choice) - 1][0]
                else:
                    new_usb_id = choice
            else:
                logging.info("→ No USB devices connected. Plug in a drive and try again.")
                new_usb_id = input("Or enter USB_ID manually (ENTER to reset): ").strip()

            if new_usb_id:
                update_setting_usb(new_usb_id)
                logging.info(f"✓ USB_ID changed to: {new_usb_id}")
            else:
                update_setting_usb(None)
                logging.info("✓ USB_ID has been reset")
        elif user_command == "5":
            password_setting = get_password_setting()
            if password_setting == 1:
                logging.info(f"→ Password visibility: VISIBLE (1)")
            else:
                logging.info("→ Password visibility: HIDDEN (0)")
            current_setting = input("Set password visibility (0/1): ").strip()
            if current_setting in ("0", "1"):
                if current_setting == "1":
                    approved = input("This will reduce your security. Confirm? (y/n): ").strip().lower()
                else:
                    approved = input("Confirm change? (y/n): ").strip().lower()
                if approved == "y" or approved == "":
                    update_password_setting(int(current_setting))
                    logging.info(f"✓ Password visibility set to: {current_setting}")
                else:
                    logging.info("✗ Change cancelled.\n\n")
            else:
                logging.info("✗ Invalid input. Try again.\n\n")
        elif user_command == "6":
            usb_id = get_setting_usb()
            if not usb_id:
                logging.info("✗ USB_ID is not set. Set it first.\n\n")
                continue
            device = get_device_by_fingerprint(usb_id)
            if not device:
                logging.info("✗ USB device not found. Plug in the drive and try again.\n\n")
                continue
            # Encrypt: ask for password if mode = 1
            auto_mode = get_auto_decrypt_mode()
            if auto_mode == 1:
                pwd = _prompt_password("encryption")
                if not pwd:
                    continue
                key = _get_effective_key(pwd)
            else:
                key = _get_effective_key()
            encrypted_valid_usb(device, key)
        elif user_command == "7":
            usb_id = get_setting_usb()
            if not usb_id:
                logging.info("✗ USB_ID is not set. Set it first.\n\n")
                continue
            device = get_device_by_fingerprint(usb_id)
            if not device:
                logging.info("✗ USB device not found. Plug in the drive and try again.\n\n")
                continue
            # Decrypt: ask for password if mode = 1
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
            # Auto-decrypt mode
            current = get_auto_decrypt_mode()
            logging.info(f"→ Current mode: {current} ({AUTO_DECRYPT_NAMES.get(current, '?')})")
            print(
                "\n  Auto-decrypt modes:\n"
                "    0 — AUTO: decrypt on USB plug-in automatically (key.txt)\n"
                "    1 — PASSWORD: prompt for password on USB plug-in (key.txt + password)\n"
                "    2 — OFF: manual decryption only (menu option 7)\n"
            )
            choice = input("Choose mode (0/1/2): ").strip()
            if choice in ("0", "1", "2"):
                new_mode = int(choice)
                if new_mode == 1:
                    logging.info(
                        "  ⚠ WARNING: files encrypted in PASSWORD mode\n"
                        "     can ONLY be decrypted with the same password + key.txt.\n"
                        "     If you forget the password — data is UNRECOVERABLE!"
                    )
                    confirm = input("  Confirm? (y/n): ").strip().lower()
                    if confirm != "y":
                        logging.info("  → Cancelled.")
                        continue
                update_auto_decrypt_mode(new_mode)
                logging.info(f"✓ Mode changed to: {new_mode} ({AUTO_DECRYPT_NAMES[new_mode]})")
            else:
                logging.info("✗ Invalid input.\n")

        elif user_command == "9":
            # Check interrupted sessions
            usb_id = get_setting_usb()
            if not usb_id:
                logging.info("✗ USB_ID is not set.")
                continue
            journal = OperationJournal.load(usb_id)
            if journal and journal.is_interrupted:
                report_interrupted_session(journal)
                choice = input("  Delete interrupted session journal? (y/n): ").strip().lower()
                if choice == "y":
                    journal.finish()
                    logging.info("  ✓ Journal deleted. Next operation will start from scratch.")
            else:
                logging.info("  → No interrupted sessions found.")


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
                            # Mode 0: auto-decrypt without password
                            logging.info("  → Auto-decrypting USB on the fly...")
                            decrypt_usb(device, _get_effective_key())

                        elif auto_mode == 1:
                            # Mode 1: password required — signal input thread
                            logging.info("  → USB detected. Enter password to decrypt...")
                            with _pending_device_lock:
                                _pending_device = device
                            _pending_password_ready.clear()
                            _pending_password_event.set()

                            # Wait for password from input thread (120s timeout)
                            if _pending_password_ready.wait(timeout=120):
                                pwd = _pending_password
                                if pwd:
                                    logging.info("  → Decrypting with password...")
                                    decrypt_usb(device, _get_effective_key(pwd))
                                else:
                                    logging.info("  → Decryption cancelled by user.")
                            else:
                                logging.warning("  → Password wait timed out (120s).")

                        elif auto_mode == 2:
                            # Mode 2: auto-decrypt disabled
                            logging.info("  → Auto-decrypt is OFF. Use menu option 7.")

                    elif action == 'remove' and is_valid:
                        # Emergency disconnect — check journal
                        journal = OperationJournal.load(fingerprint)
                        if journal and journal.is_interrupted:
                            journal.abort("USB disconnected unexpectedly")
                            logging.warning(
                                f"  ⚠ UNEXPECTED DISCONNECT during "
                                f"{'encryption' if journal.action == 'encrypt' else 'decryption'}!"
                            )
                            logging.warning(
                                f"    → Processed: {journal.completed_count}/{journal.total} files"
                            )
                            if journal.in_progress:
                                logging.warning(
                                    f"    → Interrupted at: {journal.in_progress}"
                                )
                            logging.info(
                                "    → On reconnect: temp files (.cusb_tmp) "
                                "will be cleaned up, operation will resume from unprocessed files."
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

        logging.info(" Daemon started. Waiting for USB devices...")
        logging.info("your settings:")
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
                logging.info("  → Plug in the USB to resume the operation automatically.")

        # просто ждём сигнала завершения
        stop_event.wait()

    except KeyboardInterrupt:
        logging.info("Shutting down (interrupt signal)")
        stop_event.set()
    finally:
        logging.info(" Daemon stopped.\n\n")
        close_db()

if __name__ == "__main__":
    main()