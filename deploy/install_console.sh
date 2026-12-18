#!/usr/bin/env bash
# 승인 웹 화면(SOC Console)을 서버에 설치한다. install_agent.sh 뒤에 실행: sudo bash install_console.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요"; exit 1; }
APP=/opt/zabbix-mcp-security-agent

# 웹 전용 계정: auth.log 읽기(adm)만, .env(API 키)는 못 읽는다
id soc-web >/dev/null 2>&1 || useradd -r -m -s /usr/sbin/nologin soc-web
usermod -aG adm soc-web
install -d -o soc-web -g soc-web -m 700 /var/lib/soc-web

# 승인 래퍼: root 소유, 실행안 번호 형식만 받고 정해진 폴더 코드만 실행 (sudo python -m 을 직접 허용하면 현재 폴더 코드가 root로 돈다)
cat > /usr/local/sbin/soc-approve <<'EOT'
#!/bin/sh
case "$1" in ""|*[!0-9a-f]*) echo "잘못된 실행안 번호"; exit 2;; esac
# 둘째 값은 웹에서 승인한 요원 이름 (없으면 sudo 계정 이름)
case "${2-x}" in ""|*[!A-Za-z0-9_-]*) echo "잘못된 승인자 이름"; exit 2;; esac
# 셋째 값은 승인하면서 바꾼 차단 기간(분, 0=영구)
case "${3-0}" in ""|*[!0-9]*) echo "잘못된 차단 기간"; exit 2;; esac
cd /opt/zabbix-mcp-security-agent || exit 1
exec /opt/zabbix-mcp-security-agent/.venv/bin/python -E -s -m mcp_servers.approve "$@"
EOT

# 사람이 직접 실행안 만들기: Agent 계정(soc-agent)으로 돌아 실행안 파일 소유자가 바뀌지 않는다. 검사는 Agent와 같은 prepare_block_ip
cat > /usr/local/sbin/soc-prepare <<'EOT'
#!/bin/sh
[ $# -eq 4 ] || { echo '{"error": "인자 4개 필요"}'; exit 2; }
case "$1" in *[!0-9_a-z.-]*|"") echo '{"error": "잘못된 사건 이름"}'; exit 2;; esac
case "$2" in *[!0-9a-fA-F.:]*|"") echo '{"error": "잘못된 IP"}'; exit 2;; esac
case "$3" in *[!0-9]*|"") echo '{"error": "잘못된 시간"}'; exit 2;; esac
case "$4" in *[!A-Za-z0-9_-]*|"") echo '{"error": "잘못된 이름"}'; exit 2;; esac
cd /opt/zabbix-mcp-security-agent || exit 1
exec /opt/zabbix-mcp-security-agent/.venv/bin/python -E -s -m mcp_servers.human_prepare "$@"
EOT
# 차단 즉시 해제: 실행된 차단만, 실행안 번호와 요원 이름만 받는다
cat > /usr/local/sbin/soc-release <<'EOT'
#!/bin/sh
[ $# -eq 2 ] || { echo "인자 2개 필요"; exit 2; }
case "$1" in ""|*[!0-9a-f]*) echo "잘못된 실행안 번호"; exit 2;; esac
case "$2" in ""|*[!A-Za-z0-9_-]*) echo "잘못된 이름"; exit 2;; esac
cd /opt/zabbix-mcp-security-agent || exit 1
exec /opt/zabbix-mcp-security-agent/.venv/bin/python -E -s -m mcp_servers.release "$@"
EOT
chown root:root /usr/local/sbin/soc-approve /usr/local/sbin/soc-prepare /usr/local/sbin/soc-release
chmod 755 /usr/local/sbin/soc-approve /usr/local/sbin/soc-prepare /usr/local/sbin/soc-release

# soc-web만 승인 래퍼와 차단 목록 보기를 sudo로 쓸 수 있다. soc-agent(AI)는 해당 없음
cat > /etc/sudoers.d/soc-web <<'EOT'
soc-web ALL=(root) NOPASSWD: /usr/local/sbin/soc-approve
soc-web ALL=(root) NOPASSWD: /usr/sbin/ipset list soc_block
soc-web ALL=(soc-agent) NOPASSWD: /usr/local/sbin/soc-prepare
soc-web ALL=(root) NOPASSWD: /usr/local/sbin/soc-release
EOT
chmod 440 /etc/sudoers.d/soc-web
visudo -cf /etc/sudoers.d/soc-web >/dev/null

cat > /etc/systemd/system/soc-console.service <<EOT
[Unit]
Description=SOC Console (사람 승인 웹 화면, 127.0.0.1:8090)
After=network.target

[Service]
User=soc-web
Group=soc-web
# 작업 폴더를 코드 폴더 밖에 둔다: mcp 라이브러리가 현재 폴더의 .env를 열려다 권한 오류로 죽는다
WorkingDirectory=/var/lib/soc-web
Environment=PYTHONPATH=$APP
ExecStart=$APP/.venv/bin/python -m console.app
Restart=on-failure
PrivateTmp=yes
ProtectHome=yes

[Install]
WantedBy=multi-user.target
EOT
systemctl daemon-reload
systemctl enable -q soc-console
systemctl restart soc-console
sleep 2
systemctl is-active soc-console
