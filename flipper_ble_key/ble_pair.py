import asyncio
from bleak import BleakClient

MAC = "80:E1:26:F3:64:5C"

# Те самые порты из лога
RX_UUID = "19ed82ae-ed21-4c9d-4145-228e62fe0000" # Пишем сюда
TX_UUID = "19ed82ae-ed21-4c9d-4145-228e61fe0000" # Читаем отсюда

# Колбэк: срабатывает, когда Флиппер что-то присылает в ответ
def handle_response(sender, data: bytearray):
    # Данные прилетают в байтах, пробуем декодировать
    print(f"\n[+] Получено от Флиппера: {data}")

async def run():
    print(f"[*] Подключаемся к {MAC}...")
    try:
        async with BleakClient(MAC, timeout=10.0) as client:
            print("[+] Соединение установлено!")
            
            # 1. Включаем прослушку TX-канала
            await client.start_notify(TX_UUID, handle_response)
            print("[*] Слушаем эфир...")
            
            # 2. Отправляем тестовую команду (потом тут будет шифрованный AES пакет)
            payload = b"PING_CRYPTOUSB"
            print(f"[*] Отправляем: {payload}")
            await client.write_gatt_char(RX_UUID, payload)
            
            # 3. Висим 5 секунд, ждем ответа
            await asyncio.sleep(5.0)
            
            # 4. Отключаем прослушку
            await client.stop_notify(TX_UUID)
            print("\n[*] Сеанс завершен.")
            
    except Exception as e:
        print(f"[-] Ошибка: {e}")

asyncio.run(run())