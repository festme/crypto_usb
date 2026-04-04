<div align="center">

# 🔐 Crypto USB

**Automatic USB drive encryption daemon for Linux**

AES-256-GCM · ChaCha20-Poly1305 · HKDF-SHA256 · Hardware fingerprinting · Password protection · Crash recovery

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat&logo=python&logoColor=white)
![C++](https://img.shields.io/badge/C++-17-00599C?style=flat&logo=cplusplus&logoColor=white)
![OpenSSL](https://img.shields.io/badge/OpenSSL-3.x-721412?style=flat)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)
![Platform](https://img.shields.io/badge/Platform-Linux-FCC624?style=flat&logo=linux&logoColor=black)

</div>

---

## Overview

Crypto USB is a background daemon that monitors USB device connections via udev and automatically encrypts/decrypts all files using authenticated encryption (AEAD). The crypto engine is written in C++ with direct OpenSSL calls, exposed to Python via ctypes for zero-copy performance.

## Features

| Feature | Description |
|---|---|
| **AEAD Encryption** | AES-256-GCM and ChaCha20-Poly1305 with per-file unique keys (HKDF-SHA256 + random salt) |
| **Hardware Fingerprinting** | Device identification via `VID:PID:SERIAL` — independent of `/dev/sdX` assignment |
| **Password Protection** | Key derivation: `HMAC-SHA256(key.txt, password)` — files cannot be decrypted without the password |
| **Auto-Decryption** | Three modes: automatic, password-prompted, or disabled |
| **Crash Recovery** | Operation journal tracks progress; `.cusb_tmp` cleanup on reconnect; atomic `write → rename` prevents data loss |
| **SQLite Configuration** | USB ID, encryption method, decryption mode — stored in a local database |
| **Interactive Menu** | Runtime configuration without restarting the daemon |
| **C++ Crypto Core** | `libcrypto_usb.so` — direct OpenSSL calls via ctypes, zero-copy I/O |

---

## Quick Start

### 1. Clone and Build

```bash
git clone https://github.com/nomoretears115/crypto_usb.git
cd crypto_usb

# Create virtual environment
python3 -m venv .venv && source .venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt

# Build C++ crypto library
make
```

### 2. Configure sudo (one-time)

The daemon runs as a regular user but requires elevated privileges for mounting. Grant passwordless access to specific commands only:

```bash
echo "$USER ALL=(root) NOPASSWD: /usr/bin/mount, /usr/bin/umount, /usr/bin/sync, /usr/sbin/blkid" \
  | sudo tee /etc/sudoers.d/crypto-usb
sudo chmod 440 /etc/sudoers.d/crypto-usb
```

> This permits **only** `mount`, `umount`, `sync`, and `blkid` without a password. No root access to Python is required.

<details>
<summary>Verify the rule</summary>

```bash
sudo mount --version
sudo umount --version
```

Both commands should execute without a password prompt.
</details>

<details>
<summary>Remove the rule</summary>

```bash
sudo rm /etc/sudoers.d/crypto-usb
```
</details>

### 3. Run

```bash
./run.sh
```

> **Note:** Do not use `sudo python main/daemon.py` — `sudo` resets `$PATH` and uses the system Python without `.venv` packages. The `run.sh` script handles this correctly.

---

## Flipper Zero Automated Setup (BadUSB)

The script [`badusb/flipperzero_setup.txt`](badusb/flipperzero_setup.txt) emulates a keyboard and performs a complete installation from scratch.

### What the script does

| Step | Action |
|---|---|
| 1 | Opens terminal (`Ctrl+Alt+T`) |
| 2 | Clones the repository |
| 3 | Creates virtual environment and installs dependencies |
| 4 | Builds the C++ crypto library (`make`) |
| 5 | Configures `sudo` rules for `mount`/`umount` |
| 6 | Starts the daemon (`./run.sh`) |

### Usage

1. Copy [`badusb/flipperzero_setup.txt`](badusb/flipperzero_setup.txt) to the Flipper Zero SD card under `badusb/`
2. On Flipper: **BadUSB → select file → Run**
3. When the script pauses for sudo password input — **enter the password manually** (10-second window)

> **Warning:** Use only on your own device. The sudo rule permits **only** `mount`, `umount`, `sync`, and `blkid`.

---

## systemd Service

To start the daemon automatically on boot:

### Install

```bash
cd setup_daemon
chmod +x install_service.sh
./install_service.sh
```

The script automatically:
- Creates `/etc/systemd/system/crypto-usb.service`
- Resolves correct paths and current user
- Enables autostart (`systemctl enable`)
- Starts the daemon immediately

### Management

| Command | Description |
|---|---|
| `sudo systemctl status crypto-usb` | Current status |
| `sudo systemctl stop crypto-usb` | Stop the daemon |
| `sudo systemctl start crypto-usb` | Start the daemon |
| `sudo systemctl restart crypto-usb` | Restart the daemon |
| `journalctl -u crypto-usb -f` | Live logs |

### Uninstall

```bash
sudo systemctl stop crypto-usb
sudo systemctl disable crypto-usb
sudo rm /etc/systemd/system/crypto-usb.service
sudo systemctl daemon-reload
```

> The daemon restarts automatically on failure (`Restart=on-failure`). Logs are stored in journald.

---

## Dependencies

| Package | Purpose |
|---|---|
| `pyudev` | USB monitoring via udev subsystem |
| `cryptography` | Key generation (Fernet) |
| `libssl-dev` | OpenSSL 3.x headers for C++ build |
| `g++` | C++17 compiler |

---

## Project Structure

```
crypto-usb/
├── main/
│   ├── daemon.py          # Entry point — daemon with menu and USB monitor
│   ├── udev_info.py       # Fingerprint, validation, encrypt/decrypt orchestration
│   ├── crypto_wrapper.py  # ctypes wrapper for libcrypto_usb.so + mounting
│   ├── encrypt_usb.cpp    # C++ AES-256-GCM / ChaCha20-Poly1305 encryption
│   ├── decrypt_usb.cpp    # C++ decryption + directory traversal
│   ├── crypto_usb.h       # Shared C++ header
│   ├── journal.py         # Crash recovery journal
│   ├── key_gen.py         # Cryptographic key generation
│   ├── key_utils.py       # Key reading, derive_combined_key (HMAC-SHA256)
│   └── __init__.py
├── badusb/
│   └── flipperzero_setup.txt  # Flipper Zero BadUSB installer script
├── db_config/
│   └── db_cfg.py          # SQLite CRUD (USB ID, method, mode, password)
├── backup_send_bot/
│   ├── backup.py          # Создание ZIP-архива с ключом и отправка в Telegram
│   ├── bot.py             # HTTP-запрос к Telegram Bot API (sendDocument)
│   └── README.md          # Документация модуля
├── setup_daemon/
│   └── install_service.sh # systemd service installer
├── Makefile               # Build libcrypto_usb.so
├── run.sh                 # Daemon launcher via .venv
├── setup.py               # Dependency installer
├── key.txt                # Master key (generated at runtime — do NOT commit)
├── requirements.txt
└── README.md
```

---

## Daemon Menu

```
=== Menu ===
  0 — Exit
  1 — Show current settings
  2 — Change encryption method (AES-256-GCM / ChaCha20-Poly1305)
  3 — Generate encryption key
  4 — Change USB ID (device registration)
  5 — Toggle password visibility
  6 — Encrypt USB drive
  7 — Decrypt USB drive
  8 — Auto-decrypt mode (auto / password / off)
  9 — Check interrupted sessions
  ? — Show this menu
```

---

## Auto-Decryption Modes

| Mode | Behavior |
|---|---|
| **0 — Auto** | Files are decrypted automatically on USB connection using `key.txt` |
| **1 — Password** | Password is prompted on connection. Key = `HMAC-SHA256(key.txt, password)` |
| **2 — Disabled** | Auto-decryption is off. Manual decryption only (menu option 7) |

> Files encrypted in password mode can **only** be decrypted with the same password + `key.txt`. If the password is lost, **data is unrecoverable**.

---

## Crash Recovery

If a USB drive is disconnected during an encryption/decryption operation:

1. The journal saves progress to `~/.crypto-usb/journal/<fingerprint>.json`
2. On reconnection, a report of the interrupted session is displayed
3. Temporary `.cusb_tmp` files are automatically cleaned up
4. The operation resumes from unprocessed files

Data integrity is guaranteed: the C++ core uses an atomic `write(.cusb_tmp) → rename()` scheme. If the write is interrupted, the original file remains untouched.

---

## Device Identification

```
VID:PID:SERIAL  →  058f:6387:A1B2C3D4
```

| Field | udev Attribute | Example |
|---|---|---|
| VID | `ID_VENDOR_ID` | `058f` |
| PID | `ID_MODEL_ID` | `6387` |
| Serial | `ID_SERIAL_SHORT` | `A1B2C3D4` |

The fingerprint is stored in SQLite and verified on every connection.

---

## Roadmap

- [x] USB monitoring via udev
- [x] Hardware fingerprinting (`VID:PID:SERIAL`)
- [x] AES-256 key generation
- [x] AES-256-GCM + ChaCha20-Poly1305 encryption (C++ / OpenSSL)
- [x] HKDF-SHA256 — unique key per file
- [x] SQLite configuration storage
- [x] Interactive terminal menu
- [x] Automatic USB mounting (FAT32/exFAT/ext4)
- [x] Password protection (HMAC-SHA256)
- [x] Three auto-decryption modes
- [x] Crash recovery journal
- [ ] CLI interface (`cli.py`)
- [x] systemd service autostart
- [ ] Test coverage (`pytest`)
- [x] Back up a user's key to Telegram via a bot → [`backup_send_bot/`](backup_send_bot/README.md)
- [ ] Work on securing the security key
---

## License

Distributed under the [MIT License](LICENSE).
