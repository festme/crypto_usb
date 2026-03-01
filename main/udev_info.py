# этот файл служит обработчиком юсб девайсов - инфа о юсб девайсе и позже передача данных в с++ код
import pyudev
from db_config.db_cfg import get_check_usb_valid

def valibale_usb() -> None:
    context = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem='block')
    monitor.start()
    device = monitor.poll()
    # check usb
    action = device.action
    if action in ("add", "remove") and device.device_type == 'disk':
            if device.get('ID_BUS') == 'usb':
                if device.get('ID_USB_DRIVER'):
                     
                    

    true_usb = get_check_usb_valid
    new_usb =  