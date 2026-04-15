from pathlib import Path
import http.client
import mimetypes

def send_backup(token: str, user_id: int, file_path: str) -> None:
    """
    Отправляет бэкап файла через Telegram бота.

    Args:
        token (str): Токен Telegram бота.
        user_id (int): ID пользователя, которому отправляется файл.
        file_path (str): Путь к файлу для отправки.
    """
    file = Path(file_path)
    if not file.exists():
        raise FileNotFoundError(f"Файл {file_path} не найден.")

    conn = http.client.HTTPSConnection("api.telegram.org")
    boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
    headers = {
        "Content-type": f"multipart/form-data; boundary={boundary}"
    }

    # Формируем тело запроса
    body = (
        f"--{boundary}\r\n"
        f"Content-Disposition: form-data; name=\"chat_id\"\r\n\r\n"
        f"{user_id}\r\n"
        f"--{boundary}\r\n"
        f"Content-Disposition: form-data; name=\"document\"; filename=\"{file.name}\"\r\n"
        f"Content-Type: {mimetypes.guess_type(file_path)[0] or 'application/octet-stream'}\r\n\r\n"
        f"{file.read_bytes().decode('latin1')}\r\n"
        f"--{boundary}--\r\n"
    )

    # Отправляем запрос
    try:
        conn.request(
            "POST",
            f"/bot{token}/sendDocument",
            body,
            headers
        )
    except Exception as e:
        print(f"Ошибка при отправке запроса: {e}")
        conn.close()
        return False

    response = conn.getresponse()
    try:
        if response.status != 200:
            raise Exception(f"Ошибка при отправке файла: {response.status} {response.reason}")
            archive_path.unlink()
            return False
        else:
            print("Файл успешно отправлен.")
            return True
        conn.close()
    except Exception as e:
        print(f"Ошибка при обработке ответа: {e}")
        conn.close()
        return False   
    