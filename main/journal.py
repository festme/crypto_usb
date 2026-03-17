"""
journal.py — encryption/decryption operation journal.

Tracks the current operation, detects interrupted sessions
after unexpected USB disconnection, and resumes processing.

Journal format (~/.crypto-usb/journal/<fingerprint>.json):
    {
        "fingerprint": "058f:6387:A4015115",
        "action": "decrypt",
        "mount_point": "/tmp/cusb_mount_xxx",
        "total": 10,
        "completed": ["file1.txt", "file2.txt"],
        "in_progress": "file3.txt",
        "started_at": "2026-03-03T19:30:00"
    }

Security:
    • The journal is stored LOCALLY, not on the USB drive.
    • Contains no keys — only file paths and status.
    • Deleted on successful completion.
"""

import json
import logging
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# Journal directory — in the user's home folder
JOURNAL_DIR = Path.home() / ".crypto-usb" / "journal"


@dataclass
class OperationJournal:
    """Current crypto operation journal."""

    fingerprint: str            # VID:PID:SERIAL
    action: str                 # "encrypt" / "decrypt"
    mount_point: str            # Mount point
    total: int = 0              # Total number of files
    completed: list[str] = field(default_factory=list)  # Processed files
    in_progress: Optional[str] = None    # File currently being processed
    started_at: str = ""        # ISO timestamp of operation start

    def __post_init__(self) -> None:
        if not self.started_at:
            self.started_at = datetime.now(timezone.utc).isoformat()

    @property
    def journal_path(self) -> Path:
        """Path to the journal file for this device."""
        # Replace ':' with '_' for the filename
        safe_name = self.fingerprint.replace(":", "_")
        return JOURNAL_DIR / f"{safe_name}.json"

    @property
    def completed_count(self) -> int:
        """Number of successfully processed files."""
        return len(self.completed)

    @property
    def is_interrupted(self) -> bool:
        """Checks whether the operation was interrupted."""
        return self.completed_count < self.total

    def save(self) -> None:
        """Saves the journal to disk (atomic write)."""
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
        """Marks a file as being processed."""
        self.in_progress = file_path
        self.save()

    def mark_file_done(self, file_path: str) -> None:
        """Marks a file as successfully processed."""
        self.completed.append(file_path)
        self.in_progress = None
        # Save no more than every 5 files for performance
        # (final state is always saved on finish/abort)
        if len(self.completed) % 5 == 0:
            self.save()

    def finish(self) -> None:
        """Operation completed successfully — remove the journal."""
        try:
            self.journal_path.unlink(missing_ok=True)
        except OSError:
            pass

    def abort(self, reason: str = "") -> None:
        """Operation interrupted — save current state."""
        if reason:
            logging.warning(f"  → Operation interrupted: {reason}")
        self.save()

    @staticmethod
    def load(fingerprint: str) -> Optional["OperationJournal"]:
        """Loads an unfinished journal for the given device.

        Args:
            fingerprint: VID:PID:SERIAL of the device.

        Returns:
            OperationJournal if an interrupted session exists, else None.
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
        """Checks if an interrupted session exists for this device."""
        safe_name = fingerprint.replace(":", "_")
        return (JOURNAL_DIR / f"{safe_name}.json").exists()


def cleanup_cusb_tmp(mount_point: str) -> int:
    """Removes temporary .cusb_tmp files from the USB drive.

    These files remain after an unexpected disconnect during
    encryption/decryption. Original files are always intact
    (atomic replacement via rename).

    Args:
        mount_point: USB mount point.

    Returns:
        Number of deleted .cusb_tmp files.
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
    """Prints a report about an interrupted session.

    Args:
        journal: Loaded journal of the interrupted operation.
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
