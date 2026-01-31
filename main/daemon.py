"""
daemon.py — демон для автоматической расшифровки USB-накопителя при подключении
"""

import time

def main():
    print("[CryptoUSB] Демон запущен. Ожидание USB-устройств...")
    while True:
        # TODO: Реализовать обнаружение и расшифровку
        time.sleep(5)

if __name__ == "__main__":
    main()
