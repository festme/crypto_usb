#!/bin/bash
set -e

USER_NAME=$(whoami)
WORK_DIR=$(pwd)
SERVICE_FILE="/etc/systemd/system/crypto-usb.service"
WIPE_SERVICE_FILE="/etc/systemd/system/crypto-usb-wipe.service"

echo "[*] Creating $SERVICE_FILE ..."

sudo tee "$SERVICE_FILE" > /dev/null <<EOF
[Unit]
Description=Crypto USB Daemon
After=network.target

[Service]
Type=simple
User=$USER_NAME
WorkingDirectory=$WORK_DIR
ExecStart=/bin/bash $WORK_DIR/run.sh
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# --- Wipe сервис ---
echo "[*] Creating $WIPE_SERVICE_FILE ..."

sudo tee "$WIPE_SERVICE_FILE" > /dev/null <<EOF
[Unit]
Description=Crypto USB - Wipe key on shutdown
# Запускаться ДО выключения
Before=shutdown.target reboot.target halt.target
DefaultDependencies=no

[Service]
Type=oneshot
User=root
ExecStart=/bin/bash $WORK_DIR/paranoic_preshutdown.sh
# Дать время на затирание
TimeoutStartSec=30

[Install]
WantedBy=shutdown.target reboot.target halt.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable crypto-usb
sudo systemctl start crypto-usb

# Wipe сервис только включаем, не запускаем вручную
sudo systemctl enable crypto-usb-wipe

echo "[+] Daemon started and enabled on boot"
echo "[+] Wipe service enabled on shutdown"
echo ""
echo "  Status:       sudo systemctl status crypto-usb"
echo "  Logs:         journalctl -u crypto-usb -f"
echo "  Stop:         sudo systemctl stop crypto-usb"
echo "  Wipe status:  sudo systemctl status crypto-usb-wipe"

INFO_FILE="/home/$USER_NAME/info_crypto_usb_systemctl.txt"
{
    echo "  Status:       sudo systemctl status crypto-usb"
    echo "  Logs:         journalctl -u crypto-usb -f"
    echo "  Stop:         sudo systemctl stop crypto-usb"
    echo "  Wipe status:  sudo systemctl status crypto-usb-wipe"
    echo "  Remove:       sudo systemctl disable crypto-usb crypto-usb-wipe && sudo rm $SERVICE_FILE $WIPE_SERVICE_FILE"
} | tee "$INFO_FILE"