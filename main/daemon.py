"""
daemon.py — демон для автоматической расшифровки USB-накопителя при подключении
"""
import logging
import threading
import pyudev
import sys
from pathlib import Path
from udev_info import get_check_usb_valid
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from db_config.db_cfg import (
        init_db,
        close_db,
        get_setting_usb,
        get_setting_pass,
        update_setting_usb,
        update_setting_pass,
    )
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

def decrypt_usb(action: str, device: pyudev.Device):
    logging.info(f"[CryptoUSB] Расшифровка устройства {device.device_node}")
    if action == 'add':
        logging.info(f"[CryptoUSB] Устройство {device.device_node} расшифровывается...\n\n")
    elif action == 'remove':
        logging.info(f"[CryptoUSB] Устройство {device.device_node} АВАРИЙНО ОТКЛЮЧЕНО!\n\n")

def user_input(stop_event: threading.Event):
    """Отслеживает ввод пользователя для завершения программы."""
    while not stop_event.is_set():
        user_command = input("Введите 0 для завершения программы: \n"
                             "Введите 1 для изменения метода шифрования: \n"
                             "Введите 2 для создания ключа шифрования: \n"
                             "Введите 3 для изменения USB_ID: \n"
                            )
        if user_command.strip() == "0":
            stop_event.set()
            logging.info(" \nЗавершение работы...\n\n")
        elif user_command.strip() == "1":
            # Показываем текущие настройки
            current_pass = get_setting_pass()
            if current_pass == "1":
                logging.info(f"Текущий метод шифрования: ПРОСТОЙ (0 - сложный, 1 - простой)\n")
            else:
                logging.info(f"Текущий метод шифрования: СЛОЖНЫЙ (0 - сложный, 1 - простой)\n")
            
            # Запрашиваем новый метод
            pass_method = input("Введите новый метод (0/1): ").strip()
            
            if pass_method in ("0", "1"):
                update_setting_pass(int(pass_method))  # Преобразуем в int!
                logging.info(f"✓ Метод шифрования изменён на: {pass_method}\n\n")
            else:
                logging.info("✗ Некорректный ввод. Попробуй снова.\n\n")
        elif user_command.strip() == "2":
            from main.key_gen import key_gen_hex
            new_key = key_gen_hex()
            result = key_exists()
            if result:
                logging.info(" Ключ уже существует. Создание нового ключа перезапишет существующий.\n")
                confirm = input("Вы уверены, что хотите создать новый ключ? (y/Enter): \n")
                if confirm.lower() not in ('y', ''):
                    logging.info(" Операция создания ключа отменена.\n\n")
                    continue
                else:
                    logging.info(" Создание нового ключа...\n")
                    key_path = PROJECT_ROOT / "key.txt"
                    if result:
                        with open(key_path, "w", encoding="utf-8") as key_file:
                            new_key = key_gen_hex()
                            key_file.write(new_key)
                    logging.info(" Новый ключ создан и сохранён в key.txt\n\n")
            else:
                logging.info(" Создание нового ключа...\n")
                key_path = PROJECT_ROOT / "key.txt"
                with open(key_path, "w+", encoding="utf-8") as key_file:
                    new_key = key_gen_hex()
                    key_file.write(new_key)
                logging.info(" Новый ключ создан и сохранён в key.txt\n\n")
        elif user_command.strip() == "3":
            udbs_id = get_setting_usb()
            if udbs_id:
                logging.info(f"Текущий USB_ID: {udbs_id}\n")
                new_usb_id = input("Введите новый USB_ID или нажмите ENTER для сброса: ").strip()
            else:
                logging.info("Текущий USB_ID: НЕ УСТАНОВЛЕН\n")
                new_usb_id = input("Введите новый USB_ID (или нажмите ENTER для сброса): ").strip()
            if new_usb_id:
                update_setting_usb(new_usb_id)
                logging.info(f"✓ USB_ID изменён на: {new_usb_id}\n\n")
            else:
                update_setting_usb(None)  # Сброс USB_ID
                logging.info("✓ USB_ID сброшен (устройство будет распознано по другим параметрам)\n\n")

        


def monitor_usb(stop_event: threading.Event):
    """Мониторинг USB-устройств с таймаутом для быстрого завершения."""
    context = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem='block')
    monitor.start()

    while not stop_event.is_set():
        # таймаут 1 сек — если нет события, проверяем stop_event
        device = monitor.poll(timeout=1)
        if device is None:
            continue
        action = device.action
        if action in ("add", "remove") and device.device_type == 'disk':
            if device.get('ID_BUS') == 'usb':
                if device.get('ID_USB_DRIVER'):
                    get_check_usb_valid()

def key_exists():
    """Проверяет наличие ключа шифрования в корне проекта."""
    key_path = PROJECT_ROOT / "key.txt"
    return key_path.exists()

def main():
    try:
        stop_event = threading.Event()

        input_thread = threading.Thread(target=user_input, args=(stop_event,), daemon=True)
        input_thread.start()

        # monitor тоже в отдельном потоке, чтобы не блокировать main
        monitor_thread = threading.Thread(target=monitor_usb, args=(stop_event,), daemon=True)
        monitor_thread.start()

        logging.info(" Демон запущен. Ожидание USB устройств...\n")
        logging.info("ваши настройки:\n")
        init_db()
        usb_id = get_setting_usb()
        password = get_setting_pass()
        logging.info(f"USB_ID: {usb_id}\n")
        logging.info(f"PASSWORD METHOD: {password}\n\n")

        # просто ждём сигнала завершения
        stop_event.wait()

    except KeyboardInterrupt:
        logging.info("Завершение работы по сигналу прерывания\n\n")
        stop_event.set()
    finally:
        logging.info(" Демон остановлен.\n\n")
        close_db()
if __name__ == "__main__":
    main()