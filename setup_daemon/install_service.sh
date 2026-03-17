#!/bin/bash
set -e

USER_NAME=$(whoami)
WORK_DIR=$(pwd)
SERVICE_FILE="/etc/systemd/system/crypto-usb.service"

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

sudo systemctl daemon-reload
sudo systemctl enable crypto-usb
sudo systemctl start crypto-usb

echo "[+] Daemon started and enabled on boot"
echo ""
echo "  Status:  sudo systemctl status crypto-usb"
echo "  Logs:    journalctl -u crypto-usb -f"
echo "  Stop:    sudo systemctl stop crypto-usb"
INFO_FILE="/home/$USER_NAME/info_crypto_usb_systemctl.txt"
{
    echo "  Status:  sudo systemctl status crypto-usb"
    echo "  Logs:    journalctl -u crypto-usb -f"
    echo "  Stop:    sudo systemctl stop crypto-usb"
    echo "  Remove:  sudo systemctl disable crypto-usb && sudo rm $SERVICE_FILE"
} | tee "$INFO_FILE"

