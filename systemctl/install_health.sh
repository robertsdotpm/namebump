#!/bin/bash
#
# Install the end-to-end health check (python -m namebump.healthcheck) as a
# systemd timer. Run from the repo root as a sudo-capable user, after
# install.sh.
#
# Every NB_HEALTH_EVERY (default 5min) it runs put/get/delete/get against the
# live server on ipv4/tcp, ipv4/udp, ipv6/tcp, ipv6/udp and, if
# NB_HEALTH_HTTP_URL is set, through the JSON API, and writes the result to
# /var/lib/namebump-health/status.json (world-readable, for a status page).
# It also keeps the canary name alive -- printed below on first install.
#
# Optional env: NB_PYTHON, NB_PYTHONPATH (as install.sh), NB_HEALTH_HTTP_URL,
# NB_HEALTH_DEST (host:port), NB_HEALTH_PK (server pk hex), NB_HEALTH_EVERY.
set -e

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PY="${NB_PYTHON:-/usr/bin/python3}"
PYPATH="${NB_PYTHONPATH:-$REPO/src}"
KEY=/etc/namebump/health.key
OUT_DIR=/var/lib/namebump-health
EVERY="${NB_HEALTH_EVERY:-5min}"

ARGS="--key-file $KEY --out $OUT_DIR/status.json"
[ -n "$NB_HEALTH_HTTP_URL" ] && ARGS="$ARGS --http-url $NB_HEALTH_HTTP_URL"
[ -n "$NB_HEALTH_DEST" ] && ARGS="$ARGS --dest $NB_HEALTH_DEST"
[ -n "$NB_HEALTH_PK" ] && ARGS="$ARGS --pk $NB_HEALTH_PK"

if ! sudo test -f "$KEY"; then
    sudo -u namebump "$PY" -c 'import binascii, ecdsa; print(binascii.hexlify(ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1).to_string()).decode())' \
        | sudo install -o namebump -g namebump -m 600 /dev/stdin "$KEY"
fi
sudo chown namebump:namebump "$KEY"
sudo chmod 600 "$KEY"
echo "canary name: $(sudo -u namebump env PYTHONPATH="$PYPATH" "$PY" -c "from namebump.healthcheck import canary_name, load_keypair; print(canary_name(load_keypair('$KEY')))")"

sudo tee /etc/systemd/system/namebump-health.service >/dev/null <<EOF
[Unit]
Description=namebump end-to-end health check
After=network-online.target namebump.service
Wants=network-online.target

[Service]
Type=oneshot
User=namebump
Group=namebump
WorkingDirectory=$REPO
Environment=PYTHONPATH=$PYPATH
StateDirectory=namebump-health
StateDirectoryMode=0755
ExecStart=$PY -m namebump.healthcheck $ARGS
# A failed check exits 1; that is a result, not a crash.
SuccessExitStatus=1
TimeoutStartSec=240
MemoryMax=512M
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
EOF

sudo tee /etc/systemd/system/namebump-health.timer >/dev/null <<EOF
[Unit]
Description=Run the namebump health check every $EVERY

[Timer]
OnBootSec=1min
OnUnitActiveSec=$EVERY
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now namebump-health.timer
echo "Installed. Status: $OUT_DIR/status.json  Run now: sudo systemctl start namebump-health"
