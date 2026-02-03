import sqlite3

db = sqlite3.connect('config.db')
cur = db.cursor()

def init_db():
    """Инициализация БД и создание дефолтной записи, если её нет."""
    cur.execute('''
    CREATE TABLE IF NOT EXISTS settings (
        USB_ID INTEGER,
        PASSWORD INTEGER DEFAULT 0
    )
    ''')
    
    # Проверяем, есть ли хотя бы одна запись
    cur.execute("SELECT COUNT(*) FROM settings")
    count = cur.fetchone()[0]
    
    # Если записей нет, создаём дефолтную
    if count == 0:
        cur.execute("INSERT INTO settings (USB_ID, PASSWORD) VALUES (NULL, 0)")
    
    db.commit()

def get_setting_usb():
    cur.execute("SELECT USB_ID FROM settings")
    result = cur.fetchone()
    return result[0] if result else None

def set_setting_pass():
    cur.execute("SELECT PASSWORD FROM settings")
    result = cur.fetchone()
    return result[0] if result else None

def update_setting_usb(usb_id):
    cur.execute("UPDATE settings SET USB_ID = ?", (usb_id,))
    db.commit()
def update_setting_pass(password):
    cur.execute("UPDATE settings SET PASSWORD = ?", (password,))
    db.commit()

def close_db():
    db.close()




