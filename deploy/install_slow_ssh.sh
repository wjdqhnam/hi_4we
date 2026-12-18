#!/usr/bin/env bash
# 느린 SSH 대입 감시(SEC-SSH-002)의 서버 쪽: IP별 횟수 스크립트 + Zabbix agent2 UserParameter. sudo bash install_slow_ssh.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요"; exit 1; }
APP=/opt/zabbix-mcp-security-agent
install -o root -g root -m 755 "$APP/deploy/soc_ssh_ipcounts.py" /usr/local/bin/soc-ssh-ipcounts
echo 'UserParameter=soc.ssh.ipcounts,/usr/local/bin/soc-ssh-ipcounts' > /etc/zabbix/zabbix_agent2.d/soc.conf
chmod 644 /etc/zabbix/zabbix_agent2.d/soc.conf
systemctl restart zabbix-agent2
sleep 2
# zabbix 계정(adm 그룹)으로 auth.log를 읽을 수 있는지 확인
sudo -u zabbix /usr/local/bin/soc-ssh-ipcounts
