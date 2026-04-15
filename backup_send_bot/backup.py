# подготовка бэкапа и отправка его в телеграм
import sys
from pathlib import Path
import zipfile

# Добавляем корень проекта в sys.path для импорта key_utils
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backup_send_bot.bot import send_backup
from main.key_utils import get_key

def main():
    token = input("Введите токен Telegram бота: ")
    user_id = int(input("Введите ID пользователя для отправки бэкапа: "))
    backup_dir = Path("backups")
    make_backup(backup_dir, token, user_id)

def make_backup(backup_dir: Path, token: str, user_id: int) -> None:
    """Создаёт zip-архив с ключом шифрования и отправляет его в Telegram.

    Args:
        backup_dir: Директория, куда сохраняется архив.
        token: Токен Telegram бота.
        user_id: ID пользователя-получателя.

    Raises:
        FileNotFoundError: Если key.txt не найден.
    """
    # Читаем ключ через утилиту — путь вычисляется автоматически от корня проекта
    key: str = get_key()

    # Сохраняем ключ во временный .txt файл внутри архива
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)

    archive_path = backup_dir / "backup_key.zip"
    key_filename = "encryption_key.txt"

    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(key_filename, key)
        # Комментарий к zip-архиву — должен быть bytes, макс. 65535 байт
        zf.comment = "Резервная копия ключа шифрования. Не передавать третьим лицам.".encode("utf-8")

    # Отправляем архив в Telegram
    if send_backup(token, user_id, str(archive_path)):
        print("Бэкап успешно отправлен.")
    else:
        print("Ошибка при отправке бэкапа.")
    
    # Удаляем архив после отправки
    archive_path.unlink()