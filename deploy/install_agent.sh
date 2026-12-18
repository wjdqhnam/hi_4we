#!/usr/bin/env bash
# 서버에 SOC Agent · MCP 서버를 설치한다 (mcp_servers/README.md 1·3절). 사용법: sudo bash install_agent.sh <코드.tar.gz> [.env] (.env 생략 시 코드만 갱신)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요"; exit 1; }
SRC=$1; ENVF=${2:-}; APP=/opt/zabbix-mcp-security-agent
# 절대 차단하면 안 되는 대역: 내부망 · 관리자 PC · 서버 자신
PROTECTED="127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,203.0.113.10/32,198.51.100.20/32"

apt-get install -y -q python3-venv ipset >/dev/null
id soc-agent >/dev/null 2>&1 || useradd -r -m -s /usr/sbin/nologin soc-agent
usermod -aG adm soc-agent
install -d -o soc-agent -g soc-agent /var/lib/soc-agent /var/log/soc-agent

# 코드는 root 소유: Agent 계정이 자기 코드 · 정책 · 도구 해시를 고칠 수 없다
install -d "$APP"
tar -xzf "$SRC" -C "$APP"
chown -R root:root "$APP"
# 코드만 갱신할 때도 .env(API 키)는 Agent 계정 소유로 되돌린다: 위 chown이 root로 바꿔 Agent가 키를 못 읽게 된다
[ -f "$APP/.env" ] && chown soc-agent:soc-agent "$APP/.env" && chmod 600 "$APP/.env"
install -d -o soc-agent -g soc-agent "$APP/reports"
# 보고서 폴더 안 파일도 Agent 계정 소유로: root로 손수 돌린 기록이 남으면 자동 수신이 쓰지 못해 멈춘다
chown -R soc-agent:soc-agent "$APP/reports"
[ -x "$APP/.venv/bin/python" ] || python3 -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q -r "$APP/requirements.txt"

# .env 값은 보지 않고, 서버에서 달라지는 경로 키만 바꿔 넣는다
if [ -n "$ENVF" ]; then
install -m 600 -o soc-agent -g soc-agent "$ENVF" "$APP/.env"
shred -u "$ENVF"
sed -i -E 's/\r$//; /^(\xEF\xBB\xBF)?(SECLOG_|ACTION_|SOC_AUDIT_LOG|SOC_REPORT_DIR)/d' "$APP/.env"
echo >> "$APP/.env"
cat >> "$APP/.env" <<EOT
SECLOG_AUTH_LOG=/var/log/auth.log
SECLOG_WEB_LOG=/var/log/nginx/access.log
ACTION_IPSET=soc_block
ACTION_STATE=/var/lib/soc-agent/pending.json
ACTION_PROTECTED_NETS=$PROTECTED
SOC_AUDIT_LOG=/var/log/soc-agent/audit.jsonl
EOT
fi

# 차단 장치: TTL ipset + INPUT 맨 앞 DROP 1줄 (SSH 등 호스트 포트용, Docker 포트는 DOCKER-USER 체인이라 해당 없음)
ipset create soc_block hash:ip timeout 0 -exist
iptables -C INPUT -m set --match-set soc_block src -j DROP 2>/dev/null || iptables -I INPUT -m set --match-set soc_block src -j DROP

# soc-agent는 차단 "확인"만 sudo 가능, 추가 · 삭제는 사람이 approve로만
echo 'soc-agent ALL=(root) NOPASSWD: /usr/sbin/ipset test soc_block *' > /etc/sudoers.d/soc-agent
chmod 440 /etc/sudoers.d/soc-agent
visudo -cf /etc/sudoers.d/soc-agent >/dev/null

# 재부팅해도 승인된 차단이 유지되게 부팅 때 복원
bash "$APP/deploy/install_block_restore.sh"

echo "설치 완료: $APP"
