"""
udev_info.py — USB device handler: information retrieval and validation.
"""
import logging
from pathlib import Path
from dataclasses import dataclass
import sys
import pyudev

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from key_utils import get_key
from db_config.db_cfg import get_check_usb_valid, get_password_setting, get_setting_pass
from crypto_wrapper import (
    process_directory,
    count_encrypted,
    count_plain,
    get_or_mount_usb,
    unmount_partition,
    has_aes_ni,
    CryptoError,
    CryptoAuthError,
    _get_last_error,
)
from journal import (
    OperationJournal,
    cleanup_cusb_tmp,
    report_interrupted_session,
)

def get_connected_usb_devices() -> list[tuple[str, str]]:
    """Returns a list of connected USB disks with their fingerprints.

    Returns:
        List of tuples (fingerprint, description) for each USB disk.
    """
    context = pyudev.Context()
    devices = []
    for device in context.list_devices(subsystem='block', DEVTYPE='disk'):
        if device.get('ID_BUS') != 'usb':
            continue
        fingerprint = build_usb_fingerprint(device)
        model = device.get('ID_MODEL', 'Unknown')
        node = device.device_node or ''
        devices.append((fingerprint, f"{model} ({node})"))
    return devices


def get_device_by_fingerprint(fingerprint: str) -> "pyudev.Device | None":
    """Finds a connected USB device by its fingerprint.

    Args:
        fingerprint: String in 'VID:PID:SERIAL' format.

    Returns:
        pyudev.Device object if found, else None.
    """
    context = pyudev.Context()
    for device in context.list_devices(subsystem='block', DEVTYPE='disk'):
        if device.get('ID_BUS') != 'usb':
            continue
        if build_usb_fingerprint(device) == fingerprint:
            return device
    return None


def build_usb_fingerprint(device: pyudev.Device) -> str:
    """Builds a unique USB device fingerprint from several fields.

    Args:
        device: pyudev device object.

    Returns:
        Fingerprint string in 'VID:PID:SERIAL' format or fallback to device_node.
    """
    vendor_id  = device.get('ID_VENDOR_ID', '')   # e.g.: 058f
    model_id   = device.get('ID_MODEL_ID', '')    # e.g.: 6387
    serial     = device.get('ID_SERIAL_SHORT', '') # serial number without model name

    if vendor_id and model_id:
        # Format: VID:PID:SERIAL — maximally unique
        return f"{vendor_id}:{model_id}:{serial}"

    # Fallback if udev did not provide VID/PID
    return device.get('ID_SERIAL') or device.device_node

def validate_usb_device(device: pyudev.Device) -> bool:
    """Validates a connected USB device against the stored USB_ID.

    Args:
        device: pyudev device object from the monitor.

    Returns:
        True if the device is valid, False otherwise.
    """
    # Use build_usb_fingerprint for unique identification
    usb_id = build_usb_fingerprint(device)
    is_valid = get_check_usb_valid(usb_id)

    if is_valid:
        logging.info(f"\n✓ Valid USB device connected: {usb_id}")
    else:
        logging.warning(f"✗ Unregistered USB device: {usb_id}")
        logging.info(f"  → ID_MODEL        : {device.get('ID_MODEL')}")
        logging.info(f"  → USB_FINGERPRINT : {usb_id}")
        logging.info("  → Use menu option '4' to register this device")

    if device.action == 'remove':
        logging.info(f"  → Device {usb_id} was UNEXPECTEDLY DISCONNECTED")
        logging.info("  → USB drive is NOT ENCRYPTED")

    return is_valid
## class payload
@dataclass
class UsbCryptoPayload:
    device_node: str        # /dev/sdb — block device path
    fingerprint: str        # VID:PID:SERIAL — for verification
    key_hex: str            # 64 hex chars — AES-256 key
    method: int             # 0 or 1 — encryption method
    action: str             # "encrypt" / "decrypt"

def encrypted_valid_usb(device: pyudev.Device, key_hex: str) -> UsbCryptoPayload:
    """Encrypts all files on the USB device.

    1. Builds a payload with operation metadata.
    2. Checks and cleans up debris from interrupted sessions.
    3. Mounts the USB (or uses an existing mount point).
    4. Encrypts all unencrypted files via the C++ crypto module.
    5. Maintains an operation journal for crash recovery.
    6. Unmounts if we mounted it ourselves.

    Args:
        device: pyudev device object.
        key_hex: Master key in hex format.

    Returns:
        UsbCryptoPayload with the executed operation metadata.
    """
    logging.info("  → USB encryption started.")

    finger_print = build_usb_fingerprint(device)
    method = get_setting_pass() or 0

    payload = UsbCryptoPayload(
        device_node=device.device_node,
        fingerprint=finger_print,
        key_hex=key_hex,
        method=method,
        action="encrypt"
    )

    logging.info(f"  → USB device {finger_print} ready for encryption")
    password_setting = get_password_setting()
    if password_setting == 1:
        logging.info(f"  → YOUR KEY: {get_key()}\n")
    else:
        logging.info("  → KEY HIDDEN (default — use menu option '5' to change)\n")
    logging.info(f"  → device_node : {payload.device_node}")
    logging.info(f"  → fingerprint : {payload.fingerprint}")
    logging.info(f"  → method      : {payload.method} ({'AES-256-GCM' if method == 0 else 'ChaCha20-Poly1305'})")
    logging.info(f"  → action      : {payload.action}")

    # === Actual encryption ===
    mount_point, we_mounted = get_or_mount_usb(payload.device_node)
    if not mount_point:
        logging.error("  ✗ Failed to mount USB. Encryption cancelled.")
        return payload

    # Operation journal
    journal = OperationJournal(
        fingerprint=finger_print,
        action="encrypt",
        mount_point=mount_point,
    )

    try:
        # Clean up debris from previous interrupted sessions
        cleaned = cleanup_cusb_tmp(mount_point)
        if cleaned:
            logging.info(f"  → Cleaned up {cleaned} temp files from previous sessions")

        plain_count = count_plain(mount_point)
        journal.total = plain_count
        journal.save()
        logging.info(f"  → Files to encrypt: {plain_count}")

        if plain_count == 0:
            logging.info("  → Nothing to encrypt (all files already encrypted).")
            journal.finish()
            return payload

        def _progress(path: str, current: int, total: int, status: int) -> None:
            if status == 0:
                journal.mark_file_done(path)
                logging.info(f"  ✓ [{current}/{total}] {path}")
            else:
                err_msg = _get_last_error()
                journal.mark_file_started(path)  # Mark as incomplete
                logging.info(f"  ✗ [{current}/{total}] {path}")
                logging.error(f"      └─ code {status}: {err_msg}")

        processed = process_directory(
            mount_point, key_hex,
            action=0, method=method,
            recursive=True, on_progress=_progress,
        )
        logging.info(f"  ✓ Files encrypted: {processed}/{plain_count}")
        journal.finish()

    except CryptoError as e:
        logging.error(f"  ✗ Encryption error: {e}")
        journal.abort(str(e))
    finally:
        if we_mounted:
            unmount_partition(mount_point)

    return payload


def decrypt_usb(device: pyudev.Device, key_hex: str) -> UsbCryptoPayload:
    """Decrypts all files on the USB device in-place.

    The encryption method is detected AUTOMATICALLY from each file's header.
    No need to know whether a file was encrypted with AES-256-GCM or ChaCha20-Poly1305.

    1. Builds a payload with operation metadata.
    2. Checks and cleans up debris from interrupted sessions.
    3. Mounts the USB (or uses an existing mount point).
    4. Decrypts all encrypted (.cusb) files via the C++ crypto module.
    5. Maintains an operation journal for crash recovery.
    6. Unmounts if we mounted it ourselves.

    Args:
        device: pyudev device object.
        key_hex: Master key in hex format.

    Returns:
        UsbCryptoPayload with the executed operation metadata.
    """
    logging.info("  → USB decryption started.")

    finger_print = build_usb_fingerprint(device)
    method = get_setting_pass() or 0

    payload = UsbCryptoPayload(
        device_node=device.device_node,
        fingerprint=finger_print,
        key_hex=key_hex,
        method=method,
        action="decrypt"
    )

    logging.info(f"  → USB device {finger_print} ready for decryption")
    password_setting = get_password_setting()
    if password_setting == 1:
        logging.info(f"  → YOUR KEY: {get_key()}\n")
    else:
        logging.info("  → KEY HIDDEN (default — use menu option '5' to change)\n")
    logging.info(f"  → device_node : {payload.device_node}")
    logging.info(f"  → fingerprint : {payload.fingerprint}")
    logging.info(f"  → method      : auto-detect from file header")
    logging.info(f"  → action      : {payload.action}")

    # === Actual in-place decryption ===
    mount_point, we_mounted = get_or_mount_usb(payload.device_node)
    if not mount_point:
        logging.error("  ✗ Failed to mount USB. Decryption cancelled.")
        return payload

    # Operation journal
    journal = OperationJournal(
        fingerprint=finger_print,
        action="decrypt",
        mount_point=mount_point,
    )

    try:
        # Clean up debris from previous interrupted sessions
        cleaned = cleanup_cusb_tmp(mount_point)
        if cleaned:
            logging.info(f"  → Cleaned up {cleaned} temp files from previous sessions")

        enc_count = count_encrypted(mount_point)
        journal.total = enc_count
        journal.save()
        logging.info(f"  → Encrypted files found: {enc_count}")

        if enc_count == 0:
            logging.info("  → No encrypted files on this device.")
            journal.finish()
            return payload

        def _progress(path: str, current: int, total: int, status: int) -> None:
            if status == 0:
                journal.mark_file_done(path)
                logging.info(f"  ✓ [{current}/{total}] {path}")
            else:
                err_msg = _get_last_error()
                journal.mark_file_started(path)
                logging.info(f"  ✗ [{current}/{total}] {path}")
                logging.error(f"      └─ code {status}: {err_msg}")

        processed = process_directory(
            mount_point, key_hex,
            action=1,  # decrypt — method from header, method param ignored
            recursive=True, on_progress=_progress,
        )
        logging.info(f"  ✓ Files decrypted: {processed}/{enc_count}")
        journal.finish()

    except CryptoAuthError as e:
        logging.error(f"  ✗ WRONG KEY or data corrupted: {e}")
        journal.abort(str(e))
    except CryptoError as e:
        logging.error(f"  ✗ Decryption error: {e}")
        journal.abort(str(e))
    finally:
        if we_mounted:
            unmount_partition(mount_point)

    return payload

def status_valid_usb() -> bool:
    """Checks if at least one registered USB device is currently connected.

    Returns:
        True if a valid device is among the connected ones, False otherwise.
    """
    for fingerprint, _ in get_connected_usb_devices():
        if get_check_usb_valid(fingerprint):
            return True
    return False