# этот файл служит обработчиком юсб девайсов - инфа о юсб девайсе и позже передача данных в с++ код
import logging
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pyudev
from db_config.db_cfg import get_check_usb_valid

def valibale_usb() -> None:
    context = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem='block')
    monitor.start()
    usb_device = monitor.poll()
    # check usb
    new_usb = usb_device.device_node
    true_usb = get_check_usb_valid(new_usb)
    if true_usb:
        logging.info(f"Valid USB device detected: {new_usb}")
    else:
        logging.warning(f"Invalid USB device detected: {new_usb}")
        logging.info(f"ID: {usb_device.id}")
        logging.info(f"Model: {usb_device.model}")
        logging.info(f"Serial: {usb_device.serial}")