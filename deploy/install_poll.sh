#!/usr/bin/env bash
# 경보 자동 수신(10초마다)을 켠다: sudo bash install_poll.sh ["2026-12-16 17:20"]  끄기: sudo systemctl stop soc-poll.timer
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요"; exit 1; }
APP=/opt/zabbix-mcp-security-agent

cat > /etc/systemd/system/soc-poll.service <<EOT
[Unit]
Description=SOC 경보 자동 수신 (새 Zabbix 경보 → 총괄 Agent)

[Service]
Type=oneshot
User=soc-agent
Group=soc-agent
WorkingDirectory=$APP
ExecStart=$APP/.venv/bin/python -E -s -m soc_agent.poll
TimeoutStartSec=1500
PrivateTmp=yes
ProtectHome=yes
EOT

cat > /etc/systemd/system/soc-poll.timer <<'EOT'
[Unit]
Description=SOC 경보 자동 수신 10초 주기

[Timer]
OnActiveSec=10s
OnUnitInactiveSec=10s
AccuracySec=1s
EOT

systemctl daemon-reload
# enable 하지 않는다: API 비용이 드니 재부팅 뒤 저절로 켜지지 않게 한다
systemctl start soc-poll.timer
if [ -n "${1:-}" ]; then
  systemctl stop soc-poll-stop.timer 2>/dev/null || true
  systemd-run --quiet --unit soc-poll-stop --on-calendar "$1 Asia/Seoul" /bin/systemctl stop soc-poll.timer
  echo "자동 중지 예약: $1 (한국 시간)"
fi
systemctl list-timers --no-pager | grep -E "soc-poll" || true
