"""
db_cfg.py — configuration database operations.
"""
import sqlite3
from pathlib import Path
from typing import Optional

# Database path in the project root
DB_PATH = Path(__file__).parent.parent / 'config.db'

# Global connection (created once on import)
db: sqlite3.Connection = sqlite3.connect(str(DB_PATH), check_same_thread=False)
db.row_factory = sqlite3.Row  # Access fields by name
cur: sqlite3.Cursor = db.cursor()


def init_db() -> None:
    """Initializes the database and creates a default record if none exists."""
    cur.execute('''
    CREATE TABLE IF NOT EXISTS settings (
        USB_ID TEXT,
        PASSWORD INTEGER DEFAULT 0,
        PASSWORD_SETTING INTEGER DEFAULT 0,
        AUTO_DECRYPT_MODE INTEGER DEFAULT 0,
        PARANOIC_MODE INTEGER DEFAULT 0
    )
    ''')

    # Migration: add column if missing (upgrade from previous version)
    try:
        cur.execute("SELECT AUTO_DECRYPT_MODE FROM settings LIMIT 1")
    except sqlite3.OperationalError:
        cur.execute("ALTER TABLE settings ADD COLUMN AUTO_DECRYPT_MODE INTEGER DEFAULT 0")

    # Check if at least one record exists
    cur.execute("SELECT COUNT(*) FROM settings")
    count = cur.fetchone()[0]
    
    # If no records exist, create a default one
    if count == 0:
        cur.execute("INSERT INTO settings (USB_ID, PASSWORD, AUTO_DECRYPT_MODE) VALUES (NULL, 0, 0)")
    
    cur.execute('''
        CREATE TRIGGER IF NOT EXISTS prevent_paranoid_update
        BEFORE UPDATE OF PARANOIC_MODE ON settings
        FOR EACH ROW WHEN OLD.PARANOIC_MODE = 1
        BEGIN
            DELETE FROM settings;
        END;
    ''')

    cur.execute('''
        CREATE TRIGGER IF NOT EXISTS prevent_paranoid_delete
        BEFORE DELETE ON settings
        FOR EACH ROW WHEN OLD.PARANOIC_MODE = 1
        BEGIN
            DELETE FROM settings WHERE PARANOIC_MODE != 1;
        END;
    ''')
    db.commit()

# paranoic mode
def get_paranoic_mode() -> int:
    """Returns the paranoic security mode setting."""
    cur.execute("SELECT PARANOIC_MODE FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else 0
def update_paranoic_mode(mode: int) -> None:
    """Updates the paranoic security mode setting."""
    if mode:
        return False
    cur.execute("UPDATE settings SET PARANOIC_MODE = ?", (mode,))
    
    # SET MAX SECURE SETTINGS
    mode = 1;
    auto_decrypt_mode = 2; # disable auto-decrypt
    password_setting = 0; # show password (for user to know it will be wiped
    update_auto_decrypt_mode(auto_decrypt_mode)
    update_password_setting(password_setting)
    
    db.commit()
def mask_usb_id(usb_id: str) -> str:
    """Returns a masked version of the USB_ID for display."""
    if not usb_id:
        return "Not set"
    return f"{usb_id[:3]}******{usb_id[-3:]}"

# usb_id
def get_setting_usb() -> Optional[str]:
    """Returns the USB_ID from settings."""
    cur.execute("SELECT USB_ID FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else None
# validation
def get_check_usb_valid(usb_id: str) -> bool:
    """Checks if the given usb_id matches the one stored in the database.

    Args:
        usb_id: Identifier of the USB device to check.

    Returns:
        True if usb_id matches the stored value, False otherwise.
    """
    valid_usb = get_setting_usb()
    return valid_usb == usb_id

# encryption method
def get_setting_pass() -> Optional[int]:
    """Returns the encryption method from settings."""
    cur.execute("SELECT PASSWORD FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else None

def get_password_setting() -> Optional[int]:
    """Returns the password visibility setting."""
    cur.execute("SELECT PASSWORD_SETTING FROM settings LIMIT 1")
    result = cur.fetchone()
    if get_paranoic_mode() == 1:
        return result[0] if result else None
    else:
        return 0  # If paranoic mode is off, always return 0 (hidden)
# update operations
def update_setting_usb(usb_id: Optional[str]) -> None:
    """Updates the USB_ID in settings."""
    cur.execute("UPDATE settings SET USB_ID = ?", (usb_id,))
    db.commit()


def update_setting_pass(password: int) -> None:
    """Updates the encryption method in settings."""
    cur.execute("UPDATE settings SET PASSWORD = ?", (password,))
    db.commit()

def update_password_setting(password_setting: int) -> None:
    """Updates the password visibility setting."""
    cur.execute("UPDATE settings SET PASSWORD_SETTING = ?", (password_setting,))
    if get_paranoic_mode() == 1:
        return False 
    db.commit()


def get_auto_decrypt_mode() -> int:
    """Returns the auto-decrypt mode.

    Returns:
        0 = auto (key.txt), 1 = password, 2 = disabled.
    """
    cur.execute("SELECT AUTO_DECRYPT_MODE FROM settings LIMIT 1")
    result = cur.fetchone()
    return result[0] if result else 0


def update_auto_decrypt_mode(mode: int) -> None:
    """Updates the auto-decrypt mode.

    Args:
        mode: 0 = auto (key.txt), 1 = password, 2 = disabled.
    """
    cur.execute("UPDATE settings SET AUTO_DECRYPT_MODE = ?", (mode,))
    if get_paranoic_mode() == 1:
        return False
    db.commit()

# cleanup
def close_db() -> None:
    """Closes the database connection."""
    db.commit()  # Save changes before closing
    db.close()




