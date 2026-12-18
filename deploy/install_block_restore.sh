#!/usr/bin/env bash
# 재부팅 뒤 차단 복원 서비스: 부팅 때 pending.json 기준으로 ipset · iptables 규칙을 다시 만든다. sudo bash install_block_restore.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요"; exit 1; }
APP=/opt/zabbix-mcp-security-agent
cat > /etc/systemd/system/soc-block-restore.service <<EOT
[Unit]
Description=SOC 차단 목록 복원 (영구 차단 · 남은 기간 차단)
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
WorkingDirectory=$APP
ExecStart=$APP/.venv/bin/python -E -s -m mcp_servers.restore_blocks

[Install]
WantedBy=multi-user.target
EOT
systemctl daemon-reload
systemctl enable -q soc-block-restore
systemctl start soc-block-restore
systemctl status soc-block-restore --no-pager -n 3 | tail -3
