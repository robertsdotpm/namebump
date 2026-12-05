#!/bin/bash
#
# Install namebump as a systemd service (run as a sudo-capable user, from
# the repo root).
#
#   - runs as its own user "namebump" with a real home directory
#     (aionetiface keeps its install files under ~/aionetiface);
#   - secrets live in /etc/namebump/namebump.env (root:root 600), never in
#     the unit file, which every local user can read;
#   - restarts after a failure, 30 s apart, and never takes more than 2 GB.
#
# Env file keys: NB_DB_NAME, NB_DB_USER, NB_DB_PW, NB_ENC_PK, NB_ENC_SK. Optional:
# NB_PYTHON (interpreter, default /usr/bin/python3) and NB_PYTHONPATH. Add
# NB_HTTP_PORT=5301 to the env file to serve the JSON API for web clients
# (see README); install_health.sh adds the end-to-end health check.
set -e

REPO="$(cd "$(dirname "$0")/.." && pwd)"
ENV_DIR=/etc/namebump
ENV_FILE=$ENV_DIR/namebump.env
UNIT=/etc/systemd/system/namebump.service
PY="${NB_PYTHON:-/usr/bin/python3}"
PYPATH="${NB_PYTHONPATH:-$REPO/src}"

if ! id namebump >/dev/null 2>&1; then
    sudo useradd --system --create-home --home-dir /home/namebump \
        --shell /usr/sbin/nologin namebump
fi
sudo install -d -o namebump -g namebump -m 750 /home/namebump

sudo install -d -o root -g root -m 755 "$ENV_DIR"
if [ ! -f "$ENV_FILE" ]; then
    sudo install -o root -g root -m 600 /dev/null "$ENV_FILE"
    printf '%s\n' "NB_DB_NAME=pnp" "NB_DB_USER=namebump" "NB_DB_PW=" "NB_ENC_PK=" "NB_ENC_SK=" \
        | sudo tee "$ENV_FILE" >/dev/null
    echo "Fill in $ENV_FILE (keys: scripts/gen_keys.py), then:"
    echo "  sudo systemctl enable --now namebump"
fi

sudo tee "$UNIT" >/dev/null <<EOF
[Unit]
Description=namebump public server
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=namebump
Group=namebump
WorkingDirectory=$REPO
EnvironmentFile=$ENV_FILE
Environment=PYTHONPATH=$PYPATH
ExecStart=$PY -m namebump.server
Restart=on-failure
RestartSec=30
MemoryMax=2G
StandardOutput=journal
StandardError=journal

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
echo "Installed $UNIT. Start: sudo systemctl enable --now namebump"
echo "Logs: sudo journalctl -u namebump -f"
