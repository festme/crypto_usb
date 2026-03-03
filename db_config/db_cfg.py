"""
db_cfg.py — работа с базой данных конфигурации
"""
import sqlite3
from pathlib import Path
from typing import Optional

# Путь к БД в корне проекта
DB_PATH = Path(__file__).parent.parent / 'config.db'

# Глобальное подключение (создается один раз при импорте)
db: sqlite3.Connection = sqlite3.connect(str(DB_PATH), check_same_thread=False)
db.row_factory = sqlite3.Row  # Доступ к полям по имени
cur: sqlite3.Cursor = db.cursor()


def init_db() -> None:
    """Инициализация БД и создание дефолтной записи, если её нет."""
    cur.execute('''
    CREATE TABLE IF NOT EXISTS settings (
        USB_ID TEXT,
        PASSWORD INTEGER DEFAULT 0,
        PASSWORD_SETTING INTEGER DEFAULT 0,
        AUTO_DECRYPT_MODE INTEGER DEFAULT 0
    )
    ''')

    # Миграция: добавляем колонку если её нет (обновление с предыдущей версии)
    try:
        cur.execute("SELECT AUTO_DECRYPT_MODE FROM settings LIMIT 1")
    except sqlite3.OperationalError:
        cur.execute("ALTER TABLE settings ADD COLUMN AUTO_DECRYPT_MODE INTEGER DEFAULT 0")

    # Проверяем, есть ли хотя бы одна запись
    cur.execute("SELECT COUNT(*) FROM settings")
    count = cur.fetchone()[0]
    
    # Если записей нет, создаём дефолтную
    if count == 0:
        cur.execute("INSERT INTO settings (USB_ID, PASSWORD, AUTO_DECRYPT_MODE) VALUES (NULL, 0, 0)")
    
    db.commit()

# password
def get_setting_usb() -> Optional[str]:
    """Получает USB_ID из настроек."""
    cur.execute("SELECT USB_ID FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else None
# valid
def get_check_usb_valid(usb_id: str) -> bool:
    """Проверяет, совпадает ли usb_id с сохранённым в БД.

    Args:
        usb_id: Идентификатор проверяемого USB-устройства.

    Returns:
        True если usb_id совпадает с сохранённым, иначе False.
    """
    valid_usb = get_setting_usb()
    return valid_usb == usb_id

#password
def get_setting_pass() -> Optional[int]:
    """Получает метод пароля из настроек."""
    cur.execute("SELECT PASSWORD FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else None

def get_password_setting() -> Optional[int]:
    """Получает настройку пароля из настроек."""
    cur.execute("SELECT PASSWORD_SETTING FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else None
# update
def update_setting_usb(usb_id: Optional[str]) -> None:
    """Обновляет USB_ID в настройках."""
    cur.execute("UPDATE settings SET USB_ID = ?", (usb_id,))
    db.commit()


def update_setting_pass(password: int) -> None:
    """Обновляет метод пароля в настройках."""
    cur.execute("UPDATE settings SET PASSWORD = ?", (password,))
    db.commit()

def update_password_setting(password_setting: int) -> None:
    """Обновляет настройку показа пароля в настройках."""
    cur.execute("UPDATE settings SET PASSWORD_SETTING = ?", (password_setting,))
    db.commit()


def get_auto_decrypt_mode() -> int:
    """Получает режим авто-расшифровки.

    Returns:
        0 = авто (key.txt), 1 = по паролю, 2 = выключена.
    """
    cur.execute("SELECT AUTO_DECRYPT_MODE FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else 0


def update_auto_decrypt_mode(mode: int) -> None:
    """Обновляет режим авто-расшифровки.

    Args:
        mode: 0 = авто (key.txt), 1 = по паролю, 2 = выключена.
    """
    cur.execute("UPDATE settings SET AUTO_DECRYPT_MODE = ?", (mode,))
    db.commit()

# close
def close_db() -> None:
    """Закрывает подключение к БД."""
    db.commit()  # Сохраняем изменения перед закрытием
    db.close()




