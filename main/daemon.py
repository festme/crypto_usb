"""
daemon.py — background daemon for automatic USB drive encryption/decryption on connect.
"""
import logging
import threading
import time
import sys
import getpass
import pyudev
import pyfiglet
from pathlib import Path
from rich import print  # For better console output formatting
from rich.console import Console 


PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from db_config.db_cfg import get_password_setting, update_password_setting
from udev_info import (
    get_connected_usb_devices,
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

# --- U2F авторизация через Flipper Zero ---
try:
    from u2f_auth_flipper.u2f_auth import (
        u2f_enroll,
        u2f_authenticate,
        vault_exists,
        vault_info,
        delete_vault,
        DeviceNotFoundError as U2FDeviceNotFound,
        AuthenticationError as U2FAuthError,
        U2FError,
    )
    _U2F_AVAILABLE = True
except ImportError:
    _U2F_AVAILABLE = False
    logging.warning("  ⚠ U2F модуль недоступен (pip install fido2 cryptography)")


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
        get_paranoic_mode,
        update_paranoic_mode,
        mask_usb_id,
    )
    from key_gen import key_gen_hex
except Exception as e:
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
    )
    logging.error(f"Failed to import db_config.db_cfg: {e}")
    raise SystemExit(1)
logging.basicConfig(
    level=logging.INFO,  # Logging level
    format="%(message)s",
    handlers=[
        logging.StreamHandler(),  # Output to console
        #logging.FileHandler("crypto_usb.log", encoding="utf-8")  # Log to file
    ]
)

# Auto-decrypt mode display names
AUTO_DECRYPT_NAMES: dict[int, str] = {
    0: "AUTO",
    1: "PASSWORD | KEY.txt + PASSWORD",
    2: "OFF",
    3: "FLIPPER U2F | аутентификация через Flipper Zero",
}

# rich console for better formatting
console = Console()
# --- Global state for inter-thread communication ---
# When mode = 1 (password) and USB is plugged in, the monitor sets an event,
# and the input thread prompts the user for a password.
_pending_password_event = threading.Event()
_pending_device_lock = threading.Lock()
_pending_device: pyudev.Device | None = None
_pending_password: str = "" 
_pending_password_ready = threading.Event()

# RICH BEAUTIFUL art
def print_welcome():
    console.print(
        "[bold cyan]Crypto-USB Daemon[/bold cyan]\n"
        "Automatic encryption/decryption of USB drives on connect\n"
        "Secure, flexible, with optional Flipper Zero U2F authentication\n"
        "Created by [bold green]Fest[/bold green]\n"
        "GitHub: [underline blue]https://github.com/nomoretears115/crypto-usb[/underline blue]\n"
    )
def print_logo():
    logo = pyfiglet.figlet_format("CRYPTO-USB", font="slant")
    console.print(f"[bold red]{logo}[/bold red]")
def _get_key_via_u2f(pin: str | None = None) -> str | None:
    """Получает мастер-ключ через U2F авторизацию Flipper Zero.

    Args:
        pin: PIN (если установлен при enroll).

    Returns:
        Hex-строка мастер-ключа или None при ошибке.
    """
    if not _U2F_AVAILABLE:
        logging.error("  ❌ U2F модуль недоступен.")
        return None
    if not vault_exists():
        logging.error("  ❌ U2F хранилище не найдено. Сначала: пункт 11 (enroll).")
        return None
    try:
        return u2f_authenticate(pin=pin)
    except U2FDeviceNotFound as e:
        logging.error(f"  ❌ {e}")
    except U2FAuthError as e:
        logging.error(f"  ❌ {e}")
    except U2FError as e:
        logging.error(f"  ❌ {e}")
    except Exception as e:
        logging.error(f"  ❌ Ошибка U2F: {e}")
    return None


def _get_effective_key(password: str | None = None) -> str:
    """Returns the effective encryption key.

    Args:
        password: User password (for mode 1).
                  None = use key.txt only.

    Returns:
        Hex string of the key for the C++ crypto module.
    """
    file_key = get_key()
    if password:
        return derive_combined_key(file_key, password)
    return file_key


def _is_paranoic_locked(action: str = "изменение настроек") -> bool:
    """Проверяет, заблокировано ли действие параноидальным режимом.

    Args:
        action: Название действия для вывода в лог.

    Returns:
        True если режим включён.
    """
    if get_paranoic_mode() == 1:
        logging.warning(f"  🔒 PARANOIC MODE: {action} заблокировано.")
        return True
    return False


def _show_menu() -> None:
    """Displays the interactive menu."""
    """
    "banner": "bold #d70000",      # Твой красный (hex можно подогнать)
    "num": "bold #ff5f5f",         # Номера пунктов (чуть светлее баннера)
    "text": "#9e9e9e",             # Основной текст (серый, чтобы не отвлекал)
    "danger": "bold white on #d70000", # PARANOIC MODE (выделяем фоном)
    "status": "bold #8a8a8a",      # Статус бар снизу
    "accent": "bold #ffffff"       # Белый для важных слов
    """
    print_logo()
    console.print(
        "  [blink red]Welcome to Crypto-USB Daemon![/blink red]\n"
        "  [dim]──────────────────────────[/dim]\n"
        "  [#ff5f5]1[/#ff5f5] ─  [#9e9e9e]show current settings[/#9e9e9e]\n"
        "  [#ff5f5]2[/#ff5f5] ─  [#9e9e9e]change encryption method[/#9e9e9e]\n"
        "  [#ff5f5]3[/#ff5f5] ─  [#9e9e9e]generate encryption key[/#9e9e9e]\n"
        "  [#ff5f5]4[/#ff5f5] ─  [#9e9e9e]change USB_ID[/#9e9e9e]\n"
        "  [#ff5f5]5[/#ff5f5] ─  [#9e9e9e]toggle password visibility[/#9e9e9e]\n"
        "  [#ff5f5]6[/#ff5f5] ─  [#9e9e9e]encrypt USB drive[/#9e9e9e]\n"
        "  [#ff5f5]7[/#ff5f5] ─  [#9e9e9e]decrypt USB drive[/#9e9e9e]\n"
        "  [#ff5f5]8[/#ff5f5] ─  [#9e9e9e]⚡ auto-decrypt mode ⚡[/#9e9e9e]\n"
        "  [#ff5f5]9[/#ff5f5] ─  [#9e9e9e]check interrupted sessions[/#9e9e9e]\n"
        "  [#ff5f5]10[/#ff5f5] ─ [#9e9e9e]backup encryption key[/#9e9e9e]\n"
        "  [dim]──[/dim] [bold #ff8700]Flipper U2F[/bold #ff8700] [dim]─────────────[/dim]\n"
        "  [#ff5f5]11[/#ff5f5] ─  [#9e9e9e]U2F enroll / setup[/#9e9e9e]\n"
        "  [#ff5f5]12[/#ff5f5] ─  [#9e9e9e]U2F info[/#9e9e9e]\n"
        "  [#ff5f5]13[/#ff5f5] ─  [#9e9e9e]U2F delete / unlink[/#9e9e9e]\n"
         " [dim]──[/dim] [bold #d70000]Security[/bold #d70000] [dim]─────────────[/dim]\n"
        "  [red]14[/red] ─ [bold underline red]☠️  PARANOIC SECURITY MODE[/bold underline red]\n"
        "  [dim]──────────────────────────[/dim]\n"
        "  [dim]0[/dim] ─ exit\n"        
        "  [dim]?  ─ show this menu[/dim]\n"
    )


def _prompt_password(action: str = "decryption") -> str | None:
    """Prompts the user for a password.

    Args:
        action: Operation name for the prompt.

    Returns:
        Password string or None if cancelled.
    """
    try:
        pwd = getpass.getpass(f"  🔑 Enter password for {action} (ENTER = cancel): ")
        if not pwd:
            logging.info("  → Cancelled (empty password).")
            return None
        return pwd
    except (EOFError, KeyboardInterrupt):
        return None


def _show_usb_id(usb_id: str | None) -> str:
    """Returns USB_ID for display: masked if paranoic mode is on.

    Args:
        usb_id: Raw USB_ID string or None.

    Returns:
        Masked or plain USB_ID, or 'NOT SET' if empty.
    """
    if not usb_id:
        return "NOT SET"
    return mask_usb_id(usb_id) if get_paranoic_mode() else usb_id


def user_input(stop_event: threading.Event):
    """Handles user input and menu commands."""
    global _pending_device, _pending_password

    _show_menu()

    while not stop_event.is_set():
        # Check if the monitor is waiting for a password from the user
        if _pending_password_event.is_set():
            _pending_password_event.clear()
            with _pending_device_lock:
                dev = _pending_device
            if dev:
                fp = build_usb_fingerprint(dev)
                logging.info(f"  🔐 USB {_show_usb_id(fp)} requires a password to decrypt.")
                pwd = _prompt_password()
                if pwd:
                    _pending_password = pwd
                    _pending_password_ready.set()
                else:
                    _pending_password = ""
                    _pending_password_ready.set()
            continue

        state_valid_usb_plugged = status_valid_usb()
        if state_valid_usb_plugged:
            user_command = console.input("[bold green]✓ STATUS: valid flash drive plugged[/bold green] > ").strip()
        else:   
            user_command = console.input("[bold red]✗ STATUS: no valid flash drive plugged[/bold red] > ").strip()
        if user_command == "?":
            _show_menu()
        elif user_command == "0":
            stop_event.set()
            logging.info("→ Shutting down...")

        elif user_command == "1":
            usb_id = get_setting_usb()
            password = get_setting_pass()
            password_setting = get_password_setting()
            auto_mode = get_auto_decrypt_mode()
            paranoic_setting = get_paranoic_mode()
            console.print("\n  [dim]Current settings:[/dim]\n")
            if paranoic_setting == 1:
                console.print("  [bold red]☠ PARANOIC MODE is ON[/bold red] — sensitive settings are hidden")
                console.print(f"  [dim]VALID USB_ID      [/dim] : {mask_usb_id(usb_id) if usb_id else '[red]NOT SET[/red]'}")
                console.print("  [dim]CRYPTO METHOD     [/dim] : [bold red]HIDDEN[/bold red]")
                console.print("  [dim]PASSWORD VIEW     [/dim] : [bold red]HIDDEN[/bold red]")
                console.print("  [dim]AUTO DECRYPT MODE [/dim] : [bold red]HIDDEN[/bold red]")

            else:
                console.print(f"  [dim]VALID USB_ID      [/dim] : {_show_usb_id(usb_id)}")
                console.print(f"  [dim]CRYPTO METHOD     [/dim] : {password} ({'AES-256-GCM' if password == 0 else 'ChaCha20-Poly1305'})")
                console.print(f"  [dim]PASSWORD VIEW     [/dim] : {password_setting}")
                console.print(f"  [dim]AUTO DECRYPT MODE [/dim] : {auto_mode} ({AUTO_DECRYPT_NAMES.get(auto_mode, '?')})")
                console.print(f"  [dim]PARANOIC MODE     [/dim] : OFF")

            # U2F статус
            if _U2F_AVAILABLE:
                if vault_exists():
                    if paranoic_setting == 1:
                        console.print("  [dim]U2F FLIPPER[/dim]           : [bold red]HIDDEN[/bold red]")
                    else:
                        u2f_info = vault_info()
                        pin_str = '✅ Да' if u2f_info and u2f_info.get('pin_required') else '❌ Нет'
                        cred_str = u2f_info.get('credential_id_short', '?') if u2f_info else '?'
                        console.print(f"  [dim]U2F FLIPPER[/dim]           : ✅ vault зарегистрирован")
                        console.print(f"  [dim]U2F CREDENTIAL[/dim]        : {cred_str}")
                        console.print(f"  [dim]U2F PIN[/dim]               : {pin_str}")
                else:
                    console.print(f"  [dim]U2F FLIPPER[/dim]           : ❌ не зарегистрирован (пункт 11)")
            else:
                console.print(f"  [dim]U2F FLIPPER[/dim]           : ⚠ модуль недоступен")

        elif user_command == "2":
            if _is_paranoic_locked("смена метода шифрования"):
                continue
            # Show current method
            current_pass = get_setting_pass()
            if current_pass == 1:
                logging.info(f"→ Current encryption method: ChaCha20-Poly1305 (0 = AES-256-GCM, 1 = ChaCha20-Poly1305)\n")
            else:
                logging.info(f"→ Current encryption method: AES-256-GCM (0 = AES-256-GCM, 1 = ChaCha20-Poly1305)\n")
            
            # Ask for new method
            pass_method = input("Enter new method (0/1): ").strip()
            
            if pass_method in ("0", "1"):
                update_setting_pass(int(pass_method))  # Convert to int
                logging.info(f"✓ Encryption method changed to: {pass_method}\n\n")
            else:
                logging.info("✗ Invalid input. Try again.\n\n")
        elif user_command == "3":
            if _is_paranoic_locked("генерация нового ключа"):
                continue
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
            current_id = get_setting_usb()
            logging.info(f"→ Current USB_ID: {_show_usb_id(current_id)}")

            # Show connected USB devices
            connected = get_connected_usb_devices()
            if connected:
                logging.info("→ Connected USB devices:")
                for i, (fp, desc) in enumerate(connected, start=1):
                    logging.info(f"  {i}. {desc}")
                    logging.info(f"     fingerprint: {_show_usb_id(fp)}")
                choice = input(
                    "Enter device number to register,\n"
                    "a custom USB_ID, or enter 'n' to cancel, ENTER to reset: "
                ).strip()
                if choice.isdigit() and 1 <= int(choice) <= len(connected):
                    new_usb_id = connected[int(choice) - 1][0]
                else:
                    new_usb_id = choice
            else:
                logging.info("→ No USB devices connected. Plug in a drive and try again.")
                new_usb_id = input("Or enter USB_ID manually (ENTER to reset): ").strip()

            if new_usb_id.lower() == "n":
                logging.info("✗ USB_ID change cancelled.\n\n")
            elif new_usb_id:
                update_setting_usb(new_usb_id)
                logging.info(f"✓ USB_ID changed to: {_show_usb_id(new_usb_id)}")
            else:
                update_setting_usb(None)
                logging.info("✓ USB_ID has been reset")
        elif user_command == "5":
            if _is_paranoic_locked("изменение видимости пароля"):
                continue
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
            # Получение ключа в зависимости от режима
            auto_mode = get_auto_decrypt_mode()
            if auto_mode == 3:
                # Mode 3: U2F Flipper
                info = vault_info() if _U2F_AVAILABLE else None
                pin = None
                if info and info.get("pin_required"):
                    pin = getpass.getpass("  🔑 Введи U2F PIN: ")
                    if not pin:
                        continue
                key = _get_key_via_u2f(pin)
                if not key:
                    continue
            elif auto_mode == 1:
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
            # Получение ключа в зависимости от режима
            auto_mode = get_auto_decrypt_mode()
            if auto_mode == 3:
                # Mode 3: U2F Flipper
                info = vault_info() if _U2F_AVAILABLE else None
                pin = None
                if info and info.get("pin_required"):
                    pin = getpass.getpass("  🔑 Введи U2F PIN: ")
                    if not pin:
                        continue
                key = _get_key_via_u2f(pin)
                if not key:
                    continue
            elif auto_mode == 1:
                pwd = _prompt_password()
                if not pwd:
                    continue
                key = _get_effective_key(pwd)
            else:
                key = _get_effective_key()
            decrypt_usb(device, key)

        elif user_command == "8":
            if _is_paranoic_locked("смена режима авто-расшифровки"):
                continue
            # Auto-decrypt mode
            current = get_auto_decrypt_mode()
            logging.info(f"→ Current mode: {current} ({AUTO_DECRYPT_NAMES.get(current, '?')})")
            print(
                "\n  Auto-decrypt modes:\n"
                "    0 — AUTO: decrypt on USB plug-in automatically (key.txt)\n"
                "    1 — PASSWORD: prompt for password on USB plug-in (key.txt + password)\n"
                "    2 — OFF: manual decryption only (menu option 7)\n"
                "    3 — FLIPPER U2F: decrypt via Flipper Zero authentication\n"
            )
            choice = input("Choose mode (0/1/2/3): ").strip()
            if choice in ("0", "1", "2", "3"):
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
                elif new_mode == 3:
                    if not _U2F_AVAILABLE:
                        logging.error("  ❌ U2F модуль не установлен (pip install fido2 cryptography).")
                        continue
                    if not vault_exists():
                        logging.error("  ❌ U2F хранилище не найдено. Сначала: пункт 11 (enroll).")
                        continue
                    logging.info(
                        "  🔐 Режим FLIPPER U2F:\n"
                        "     При подключении USB → Flipper Zero запросит подтверждение.\n"
                        "     Без Flipper расшифровка невозможна."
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
        elif user_command == "10":
            # Backup encryption key
            from backup_send_bot.backup import main as backup_main
            backup_main()

        elif user_command == "11":
            if _is_paranoic_locked("регистрация U2F"):
                continue
            # U2F enroll — регистрация Flipper Zero
            if not _U2F_AVAILABLE:
                logging.error("  ❌ U2F модуль недоступен (pip install fido2 cryptography).")
                continue
            if vault_exists():
                answer = input("  ⚠️  U2F хранилище уже существует. Перезаписать? [y/N]: ").strip()
                if answer.lower() != "y":
                    logging.info("  → Отменено.")
                    continue
            pin = getpass.getpass("  🔑 Введи PIN для U2F (ENTER = без PIN): ")
            pin = pin if pin else None
            if pin:
                pin2 = getpass.getpass("  🔑 Подтверди PIN: ")
                if pin != pin2:
                    logging.error("  ❌ PIN не совпадают!")
                    continue
            try:
                result = u2f_enroll(pin=pin)
                logging.info(f"  ✅ Flipper зарегистрирован!")
                logging.info(f"     Credential: {result['credential_id_short']}")
                logging.info(f"     PIN: {'Да' if result['pin_required'] else 'Нет'}")
                logging.info(f"     Создано: {result['created_at']}")
                logging.info("  💡 Теперь выбери режим 3 в пункте 8 (auto-decrypt mode).")
            except Exception as e:
                logging.error(f"  ❌ Ошибка enroll: {e}")

        elif user_command == "12":
            # U2F info — статус хранилища
            if not _U2F_AVAILABLE:
                logging.error("  ❌ U2F модуль недоступен.")
                continue
            info = vault_info()
            if not info:
                logging.info("  U2F хранилище не найдено. Используй пункт 11 (enroll).")
            else:
                logging.info("  ── U2F хранилище ──")
                logging.info(f"  Версия:       {info['version']}")
                logging.info(f"  RP ID:        {info['rp_id']}")
                logging.info(f"  PIN:          {'✅ Да' if info['pin_required'] else '❌ Нет'}")
                logging.info(f"  Credential:   {info['credential_id_short']}")
                logging.info(f"  Создано:      {info['created_at']}")

        elif user_command == "13":
            if _is_paranoic_locked("удаление U2F хранилища"):
                continue
            # U2F delete — удаление хранилища
            if not _U2F_AVAILABLE:
                logging.error("  ❌ U2F модуль недоступен.")
                continue
            if not vault_exists():
                logging.info("  U2F хранилище не найдено.")
                continue
            logging.warning("  ⚠️  ВНИМАНИЕ: после удаления расшифровка через Flipper станет невозможна!")
            logging.warning("  Убедись, что key.txt на месте или есть бэкап.")
            answer = input("  Удалить U2F хранилище? [y/N]: ").strip()
            if answer.lower() != "y":
                logging.info("  → Отменено.")
                continue
            if delete_vault():
                logging.info("  ✅ U2F хранилище безопасно удалено.")
                # Если текущий режим = 3, сбрасываем на 0
                if get_auto_decrypt_mode() == 3:
                    update_auto_decrypt_mode(0)
                    logging.info("  → Режим авто-расшифровки сброшен на 0 (AUTO).")
            else:
                logging.error("  ❌ Не удалось удалить хранилище.")
        elif user_command == "14":
            if get_paranoic_mode() == 1:
                console.print("[#9e9e9e]  → PARANOIC SECURITY MODE is already enabled.[/#9e9e9e]")
                continue
            console.print("\n  [bold #9e9e9e]☠ PARANOIC SECURITY MODE ☠[/bold #9e9e9e]")
            console.print("  [dim]──────────────────────────[/dim]")
            console.print("  [red]  ✗  Auto-decrypt [bold]disabled[/bold] [dim](mode 2)[/dim][/red]")
            console.print("  [red]  ✗  Password visibility forced to [bold]HIDDEN (0)[/bold][/red]")
            console.print("  [red]  ✗  USB_ID [bold]hidden[/bold] [dim](no valid USB shown)[/dim][/red]")
            console.print("  [dim]──────────────────────────[/dim]")
            confirm = console.input("[#9e9e9e]Enable PARANOIC SECURITY MODE? (y/n): [/#9e9e9e]").strip().lower()
            if confirm == "y" or confirm == "":
                pre_choice = console.input("  [red]⚠ WARNING: This action cannot be undone. It will hide all sensitive data. Confirm? (y/n): [/red]").strip().lower()
                if pre_choice != "y":
                    console.print("  [#9e9e9e]→ Cancelled.[/#9e9e9e]")
                    continue
                elif pre_choice == "y" or pre_choice == "":
                    update_auto_decrypt_mode(2)
                    update_password_setting(0)
                    #update_setting_usb(None)
                    console.print("[bold green]✓ PARANOIC SECURITY MODE ENABLED[/bold green]")
                    console.print("[bold green]    → Auto-decrypt OFF, password hidden, USB_ID hidden.[/bold green]")
                    update_paranoic_mode(1)
            else:
                console.print("  [#9e9e9e]→ Cancelled.[/#9e9e9e]")

def monitor_usb(stop_event: threading.Event):
    """Monitors USB device connections and triggers auto-decrypt."""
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
                        # Check for interrupted session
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

                        elif auto_mode == 3:
                            # Mode 3: U2F Flipper Zero — авторизация при подключении
                            logging.info("  → USB обнаружена. Авторизация через Flipper Zero...")
                            if not _U2F_AVAILABLE:
                                logging.error("  ❌ U2F модуль недоступен.")
                            elif not vault_exists():
                                logging.error("  ❌ U2F хранилище не найдено. Пункт 11.")
                            else:
                                # Проверяем нужен ли PIN
                                info = vault_info()
                                pin = None
                                if info and info.get("pin_required"):
                                    # Сигналим input-потоку для запроса PIN
                                    with _pending_device_lock:
                                        _pending_device = device
                                    _pending_password_ready.clear()
                                    _pending_password_event.set()
                                    if _pending_password_ready.wait(timeout=120):
                                        pin = _pending_password if _pending_password else None
                                    else:
                                        logging.warning("  → Таймаут ожидания PIN (120с).")
                                        continue
                                    if not pin:
                                        logging.info("  → Отменено пользователем.")
                                        continue

                                key = _get_key_via_u2f(pin)
                                if key:
                                    logging.info("  → Расшифровка USB через Flipper U2F...")
                                    decrypt_usb(device, key)
                                else:
                                    logging.error("  ❌ Не удалось получить ключ через U2F.")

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
    """Masks a secret, showing only the first and last n characters.

    Args:
        value: Original string (key, password).
        n: Number of visible characters on each side.

    Returns:
        String like 'abc123...xyz789', or '***' if too short.
    """
    if len(value) <= n * 2:
        return "***"
    return f"{value[:n]}...{value[-n:]}"

def main():
    try:
        init_db()  # DB must be ready before threads start

        stop_event = threading.Event()

        input_thread = threading.Thread(target=user_input, args=(stop_event,), daemon=True)
        input_thread.start()

        # Monitor runs in a separate thread to avoid blocking main
        monitor_thread = threading.Thread(target=monitor_usb, args=(stop_event,), daemon=True)
        monitor_thread.start()

        
       #logging.info(" Daemon started. Waiting for USB devices...")
        #logging.info(f" Welcome to [bold cyan]Crypto-USB Daemon[/bold cyan]!\n")
        # Check for interrupted sessions at startup
        usb_id = get_setting_usb()
        if usb_id and OperationJournal.exists(usb_id):
            journal = OperationJournal.load(usb_id)
            if journal and journal.is_interrupted:
                report_interrupted_session(journal)
                logging.info("  → Plug in the USB to resume the operation automatically.")

        # Wait for shutdown signal
        stop_event.wait()

    except KeyboardInterrupt:
        logging.info("Shutting down (interrupt signal)")
        stop_event.set()
    finally:
        logging.info(" Daemon stopped.\n\n")
        close_db()

if __name__ == "__main__":
    main()