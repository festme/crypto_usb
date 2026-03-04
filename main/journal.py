"""
journal.py — журнал операций шифрования/расшифровки.

Отслеживает текущую операцию, позволяет обнаружить прерванные сессии
при аварийном отключении USB и возобновить обработку.

Формат журнала (~/.crypto-usb/journal/<fingerprint>.json):
    {
        "fingerprint": "058f:6387:A4015115",
        "action": "decrypt",
        "mount_point": "/tmp/cusb_mount_xxx",
        "total": 10,
        "completed": ["file1.txt", "file2.txt"],
        "in_progress": "file3.txt",
        "started_at": "2026-03-03T19:30:00"
    }

Безопасность:
    • Журнал хранится ЛОКАЛЬНО, а не на USB.
    • Не содержит ключей — только пути и статус.
    • При успешном завершении журнал удаляется.
"""

import json
import logging
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# Директория журналов — в домашней папке пользователя
JOURNAL_DIR = Path.home() / ".crypto-usb" / "journal"


@dataclass
class OperationJournal:
    """Журнал текущей крипто-операции."""

    fingerprint: str            # VID:PID:SERIAL
    action: str                 # "encrypt" / "decrypt"
    mount_point: str            # Точка монтирования
    total: int = 0              # Общее количество файлов
    completed: list[str] = field(default_factory=list)  # Обработанные файлы
    in_progress: Optional[str] = None    # Текущий файл (в процессе)
    started_at: str = ""        # ISO время начала

    def __post_init__(self) -> None:
        if not self.started_at:
            self.started_at = datetime.now(timezone.utc).isoformat()

    @property
    def journal_path(self) -> Path:
        """Путь к файлу журнала для данного устройства."""
        # Заменяем ':' на '_' для имени файла
        safe_name = self.fingerprint.replace(":", "_")
        return JOURNAL_DIR / f"{safe_name}.json"

    @property
    def completed_count(self) -> int:
        """Количество успешно обработанных файлов."""
        return len(self.completed)

    @property
    def is_interrupted(self) -> bool:
        """Проверяет, была ли операция прервана."""
        return self.completed_count < self.total

    def save(self) -> None:
        """Сохраняет журнал на диск (атомарная запись)."""
        JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
        tmp_path = self.journal_path.with_suffix(".tmp")
        try:
            tmp_path.write_text(
                json.dumps(asdict(self), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            tmp_path.rename(self.journal_path)
        except OSError as e:
            logging.warning(f"  → Failed to save journal: {e}")

    def mark_file_started(self, file_path: str) -> None:
        """Отмечает начало обработки файла."""
        self.in_progress = file_path
        self.save()

    def mark_file_done(self, file_path: str) -> None:
        """Отмечает успешное завершение обработки файла."""
        self.completed.append(file_path)
        self.in_progress = None
        # Сохраняем не чаще раз в 5 файлов для скорости
        # (последнее состояние всегда сохраняется при finish/abort)
        if len(self.completed) % 5 == 0:
            self.save()

    def finish(self) -> None:
        """Операция завершена успешно — удаляем журнал."""
        try:
            self.journal_path.unlink(missing_ok=True)
        except OSError:
            pass

    def abort(self, reason: str = "") -> None:
        """Операция прервана — сохраняем текущее состояние."""
        if reason:
            logging.warning(f"  → Operation interrupted: {reason}")
        self.save()

    @staticmethod
    def load(fingerprint: str) -> Optional["OperationJournal"]:
        """Загружает незавершённый журнал для устройства.

        Args:
            fingerprint: VID:PID:SERIAL устройства.

        Returns:
            OperationJournal если есть незавершённая сессия, иначе None.
        """
        safe_name = fingerprint.replace(":", "_")
        path = JOURNAL_DIR / f"{safe_name}.json"
        if not path.exists():
            return None

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            journal = OperationJournal(
                fingerprint=data.get("fingerprint", fingerprint),
                action=data.get("action", "unknown"),
                mount_point=data.get("mount_point", ""),
                total=data.get("total", 0),
                completed=data.get("completed", []),
                in_progress=data.get("in_progress"),
                started_at=data.get("started_at", ""),
            )
            return journal
        except (json.JSONDecodeError, OSError, KeyError) as e:
            logging.warning(f"  → Corrupted journal {path}: {e}")
            return None

    @staticmethod
    def exists(fingerprint: str) -> bool:
        """Проверяет наличие незавершённой сессии."""
        safe_name = fingerprint.replace(":", "_")
        return (JOURNAL_DIR / f"{safe_name}.json").exists()


def cleanup_cusb_tmp(mount_point: str) -> int:
    """Удаляет временные файлы .cusb_tmp с USB-накопителя.

    Эти файлы остаются при аварийном отключении во время
    шифрования/расшифровки. Оригинальные файлы при этом
    всегда остаются целыми (атомарная замена через rename).

    Args:
        mount_point: Точка монтирования USB.

    Returns:
        Количество удалённых .cusb_tmp файлов.
    """
    cleaned = 0
    mp = Path(mount_point)
    if not mp.is_dir():
        return 0

    for tmp_file in mp.rglob("*.cusb_tmp"):
        try:
            tmp_file.unlink()
            cleaned += 1
            logging.info(f"  → Removed temp file: {tmp_file}")
        except OSError:
            pass

    return cleaned


def report_interrupted_session(journal: OperationJournal) -> None:
    """Выводит отчёт о прерванной сессии.

    Args:
        journal: Загруженный журнал прерванной операции.
    """
    action_name = "Encryption" if journal.action == "encrypt" else "Decryption"
    logging.warning(f"  ⚠ Interrupted operation detected:")
    logging.warning(f"    → Operation:  {action_name}")
    logging.warning(f"    → Started at: {journal.started_at}")
    logging.warning(
        f"    → Progress:   {journal.completed_count}/{journal.total} files"
    )
    if journal.in_progress:
        logging.warning(f"    → Interrupted at: {journal.in_progress}")
