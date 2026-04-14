"""
main.py — CLI интерфейс U2F авторизации через Flipper Zero.

Команды:
  enroll  — Регистрация Flipper Zero + шифрование мастер-ключа в vault
  auth    — Аутентификация через Flipper + расшифровка мастер-ключа
  send    — Аутентификация + отправка ключа на Flipper по BLE
  info    — Информация о хранилище
  delete  — Безопасное удаление хранилища

Примеры:
  python -m u2f_auth_flipper.main enroll
  python -m u2f_auth_flipper.main auth
  python -m u2f_auth_flipper.main send
"""

import asyncio
import logging
import sys
from getpass import getpass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from u2f_auth_flipper.u2f_auth import (
    u2f_enroll,
    u2f_authenticate,
    vault_exists,
    vault_info,
    delete_vault,
    DeviceNotFoundError,
    VaultNotFoundError,
    AuthenticationError,
    U2FError,
)

logging.basicConfig(level=logging.INFO, format="%(message)s")


# ==================== BLE-передача ключа ====================

# Flipper Zero BLE Serial (настрой MAC под свой Flipper)
BLE_MAC = "80:E1:26:F3:64:5C"
BLE_RX_UUID = "19ed82ae-ed21-4c9d-4145-228e62fe0000"  # Пишем сюда
BLE_TX_UUID = "19ed82ae-ed21-4c9d-4145-228e61fe0000"  # Читаем отсюда


async def _send_key_ble(key_hex: str, mac: str = BLE_MAC) -> bool:
    """Отправляет мастер-ключ на Flipper Zero через BLE Serial.

    Протокол:
      1. Подключение к Flipper по BLE
      2. Подписка на TX-канал (ответы от Flipper)
      3. Отправка ключа пакетами по 20 байт (MTU ограничение BLE)
      4. Ожидание подтверждения ACK от Flipper

    Args:
        key_hex: Мастер-ключ в hex формате.
        mac: MAC-адрес Flipper Zero BLE.

    Returns:
        True если передача успешна.
    """
    try:
        from bleak import BleakClient
    except ImportError:
        print("  ❌ Библиотека bleak не установлена: pip install bleak")
        return False

    ack_received = asyncio.Event()
    response_data = bytearray()

    def _on_notify(_sender, data: bytearray) -> None:
        """Колбэк: ответ от Flipper."""
        response_data.extend(data)
        if b"ACK" in response_data or b"OK" in response_data:
            ack_received.set()

    print(f"  📡 Подключение к Flipper BLE ({mac})...")

    try:
        async with BleakClient(mac, timeout=15.0) as client:
            print("  ✅ BLE соединение установлено!")

            # Подписка на TX-канал
            await client.start_notify(BLE_TX_UUID, _on_notify)

            # Отправка ключа пакетами (BLE MTU ~20 байт)
            key_bytes = key_hex.encode("utf-8")
            chunk_size = 20

            # Префикс — тип пакета
            header = b"KEY:"
            payload = header + key_bytes

            print(f"  📤 Отправка ключа ({len(key_bytes)} байт)...")

            for i in range(0, len(payload), chunk_size):
                chunk = payload[i:i + chunk_size]
                await client.write_gatt_char(BLE_RX_UUID, chunk)
                await asyncio.sleep(0.05)  # Пауза между пакетами

            # Финальный маркер
            await client.write_gatt_char(BLE_RX_UUID, b"END")

            # Ожидание подтверждения (5 секунд)
            print("  ⏳ Ожидание подтверждения от Flipper...")
            try:
                await asyncio.wait_for(ack_received.wait(), timeout=5.0)
                print("  ✅ Flipper подтвердил получение ключа!")
            except asyncio.TimeoutError:
                print("  ⚠️  Таймаут ожидания ACK (ключ мог быть получен).")

            await client.stop_notify(BLE_TX_UUID)
            return True

    except Exception as e:
        print(f"  ❌ Ошибка BLE: {e}")
        return False


# ==================== CLI команды ====================


def _ask_pin(confirm: bool = False) -> str | None:
    """Запрашивает PIN у пользователя.

    Args:
        confirm: True → запросить подтверждение (при регистрации).

    Returns:
        PIN строка или None если пропущен.
    """
    pin = getpass("  🔑 Введи PIN (ENTER = без PIN): ")
    if not pin:
        return None
    if confirm:
        pin2 = getpass("  🔑 Подтверди PIN: ")
        if pin != pin2:
            print("  ❌ PIN не совпадают!")
            return None
    return pin


def cmd_enroll() -> None:
    """Регистрация Flipper Zero + шифрование мастер-ключа."""
    print("\n╔══════════════════════════════════════════╗")
    print("║  📝 Регистрация Flipper Zero (U2F)       ║")
    print("╚══════════════════════════════════════════╝\n")

    if vault_exists():
        answer = input("  ⚠️  Хранилище уже существует. Перезаписать? [y/N]: ")
        if answer.lower() != "y":
            print("  → Отменено.")
            return

    pin = _ask_pin(confirm=True)

    try:
        info = u2f_enroll(pin=pin)
        print("\n  ── Результат ──")
        print(f"  Credential:  {info['credential_id_short']}")
        print(f"  PIN:         {'Да' if info['pin_required'] else 'Нет'}")
        print(f"  Создано:     {info['created_at']}")
    except DeviceNotFoundError as e:
        print(f"\n  ❌ {e}")
    except FileNotFoundError as e:
        print(f"\n  ❌ {e}")
    except U2FError as e:
        print(f"\n  ❌ {e}")
    except Exception as e:
        print(f"\n  ❌ Неожиданная ошибка: {e}")


def cmd_auth() -> str | None:
    """Аутентификация через Flipper + расшифровка мастер-ключа."""
    print("\n╔══════════════════════════════════════════╗")
    print("║  🔐 Аутентификация через Flipper Zero     ║")
    print("╚══════════════════════════════════════════╝\n")

    if not vault_exists():
        print("  ❌ Хранилище не найдено. Сначала: enroll")
        return None

    info = vault_info()
    pin = None
    if info and info.get("pin_required"):
        pin = getpass("  🔑 Введи PIN: ")
        if not pin:
            print("  → Отменено.")
            return None

    try:
        master_key = u2f_authenticate(pin=pin)
        print(f"\n  ── Мастер-ключ ──")
        print(f"  Ключ:   {master_key[:16]}...{master_key[-8:]}")
        print(f"  Длина:  {len(master_key)} hex ({len(master_key) // 2} байт)")
        return master_key
    except DeviceNotFoundError as e:
        print(f"\n  ❌ {e}")
    except AuthenticationError as e:
        print(f"\n  ❌ {e}")
    except U2FError as e:
        print(f"\n  ❌ {e}")
    except Exception as e:
        print(f"\n  ❌ Неожиданная ошибка: {e}")
    return None


def cmd_send() -> None:
    """Аутентификация + отправка ключа на Flipper через BLE."""
    print("\n╔══════════════════════════════════════════╗")
    print("║  📡 U2F Auth → BLE Transfer to Flipper    ║")
    print("╚══════════════════════════════════════════╝\n")

    # Шаг 1: Аутентификация
    master_key = cmd_auth()
    if not master_key:
        return

    # Шаг 2: Отправка по BLE
    print("\n  ── Передача по BLE ──")
    mac = input(f"  MAC Flipper BLE [{BLE_MAC}]: ").strip()
    if not mac:
        mac = BLE_MAC

    success = asyncio.run(_send_key_ble(master_key, mac))
    if success:
        print("\n  ✅ Ключ передан на Flipper Zero!")
    else:
        print("\n  ❌ Передача не удалась.")


def cmd_info() -> None:
    """Информация о хранилище."""
    print("\n╔══════════════════════════════════════════╗")
    print("║  ℹ️  Информация о хранилище               ║")
    print("╚══════════════════════════════════════════╝\n")

    info = vault_info()
    if not info:
        print("  Хранилище не найдено.")
        return

    print(f"  Версия:       {info['version']}")
    print(f"  RP ID:        {info['rp_id']}")
    print(f"  PIN:          {'✅ Да' if info['pin_required'] else '❌ Нет'}")
    print(f"  Credential:   {info['credential_id_short']}")
    print(f"  Создано:      {info['created_at']}")


def cmd_delete() -> None:
    """Безопасное удаление хранилища."""
    print("\n╔══════════════════════════════════════════╗")
    print("║  🗑️  Удаление хранилища                   ║")
    print("╚══════════════════════════════════════════╝\n")

    if not vault_exists():
        print("  Хранилище не найдено.")
        return

    print("  ⚠️  ВНИМАНИЕ: После удаления мастер-ключ будет потерян!")
    print("  Убедись, что у тебя есть резервная копия key.txt.")
    answer = input("\n  Удалить хранилище? [y/N]: ")
    if answer.lower() != "y":
        print("  → Отменено.")
        return

    if delete_vault():
        print("  ✅ Хранилище безопасно удалено.")
    else:
        print("  ❌ Не удалось удалить.")


def _print_usage() -> None:
    """Выводит справку по использованию."""
    print(
        "\n  ╔══════════════════════════════════════════════════╗\n"
        "  ║  CryptoUSB — U2F авторизация (Flipper Zero)     ║\n"
        "  ╠══════════════════════════════════════════════════╣\n"
        "  ║                                                  ║\n"
        "  ║  Использование:                                  ║\n"
        "  ║    python -m u2f_auth_flipper.main <команда>     ║\n"
        "  ║                                                  ║\n"
        "  ║  Команды:                                        ║\n"
        "  ║    enroll  — Регистрация Flipper + создание vault║\n"
        "  ║    auth    — Аутентификация + расшифровка ключа  ║\n"
        "  ║    send    — Auth + отправка ключа по BLE        ║\n"
        "  ║    info    — Информация о хранилище              ║\n"
        "  ║    delete  — Удаление хранилища                  ║\n"
        "  ║                                                  ║\n"
        "  ╚══════════════════════════════════════════════════╝\n"
    )


def main() -> None:
    """Точка входа CLI."""
    commands: dict[str, callable] = {
        "enroll": cmd_enroll,
        "auth": cmd_auth,
        "send": cmd_send,
        "info": cmd_info,
        "delete": cmd_delete,
    }

    if len(sys.argv) < 2 or sys.argv[1] not in commands:
        _print_usage()
        return

    commands[sys.argv[1]]()


if __name__ == "__main__":
    main()
