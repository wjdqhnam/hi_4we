#!/usr/bin/env bash
# Ubuntu 24.04에 Zabbix 8.0 LTS(PostgreSQL + nginx + Agent 2)를 설치한다. 사용: sudo bash deploy/install_zabbix.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "sudo로 실행하세요"; exit 1; }
. /etc/os-release
[ "$VERSION_ID" = "24.04" ] || { echo "Ubuntu 24.04 전용입니다 (현재: $PRETTY_NAME)"; exit 1; }

# 저장소 패키지 이름은 repo.zabbix.com 목록에서 확인했다 (2026-12-15, 8.0.0)
DEB=zabbix-release_latest_8.0+ubuntu24.04_all.deb
wget -q "https://repo.zabbix.com/zabbix/8.0/release/ubuntu/pool/main/z/zabbix-release/$DEB" -O "/tmp/$DEB"
dpkg -i "/tmp/$DEB"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql php-pgsql zabbix-server-pgsql zabbix-frontend-php \
  zabbix-nginx-conf zabbix-sql-scripts zabbix-agent2 ipset openssl

# 80번은 다른 서비스(docker)가 쓰므로 nginx 기본 사이트를 끈다
rm -f /etc/nginx/sites-enabled/default
# 웹 화면은 서버 안에서만 8080으로 연다: 밖에서는 SSH 터널로 접속 (관리 화면 비노출)
sed -i -E 's/^#\s*listen\s+8080;/        listen          127.0.0.1:8080;/; s/^#\s*server_name\s+example\.com;/        server_name     _;/' /etc/zabbix/nginx.conf
grep -qE '^\s*listen\s+127\.0\.0\.1:8080;' /etc/zabbix/nginx.conf || { echo "/etc/zabbix/nginx.conf 형식이 예상과 다릅니다. listen 127.0.0.1:8080; 을 직접 넣어 주세요"; exit 1; }

if sudo -u postgres psql -tAc "select 1 from pg_roles where rolname='zabbix'" | grep -q 1; then
  echo "zabbix DB 사용자가 이미 있습니다. 이미 설치된 것으로 보고 중단합니다"; exit 1
fi
DBPASS=$(openssl rand -hex 16)
sudo -u postgres psql -qc "create user zabbix with password '$DBPASS';"
sudo -u postgres createdb -O zabbix zabbix
# 스키마 파일 경로는 버전마다 다를 수 있어 패키지 목록에서 찾는다
SQL=$(dpkg -L zabbix-sql-scripts | grep 'postgresql/server.sql.gz$' | head -1)
[ -n "$SQL" ] || { echo "server.sql.gz를 찾지 못했습니다"; exit 1; }
zcat "$SQL" | sudo -u zabbix psql -q zabbix > /dev/null

grep -q '^DBPassword=' /etc/zabbix/zabbix_server.conf || echo "DBPassword=$DBPASS" >> /etc/zabbix/zabbix_server.conf

# 웹 설치 마법사 대신 설정 파일을 바로 만든다: 실패하면 http://<서버>:8080 마법사로 진행
EX=$(dpkg -L zabbix-frontend-php | grep 'zabbix.conf.php.example$' | head -1 || true)
if [ -n "$EX" ] && [ ! -f /etc/zabbix/web/zabbix.conf.php ]; then
  install -m 640 -o www-data -g www-data "$EX" /etc/zabbix/web/zabbix.conf.php
  sed -i -E "s/^(\\\$DB\['TYPE'\]\s*=\s*).*/\1'POSTGRESQL';/; s/^(\\\$DB\['PASSWORD'\]\s*=\s*).*/\1'$DBPASS';/" /etc/zabbix/web/zabbix.conf.php
fi

# Agent 2가 auth.log를 읽도록 adm 그룹만 준다 (root로 돌리지 않음, DESIGN 2장)
usermod -aG adm zabbix

FPM=$(systemctl list-unit-files 'php*-fpm.service' --no-legend | awk '{print $1}' | head -1)
systemctl restart zabbix-server zabbix-agent2 nginx "$FPM"
systemctl enable zabbix-server zabbix-agent2 nginx "$FPM"

sleep 3
if curl -s -X POST -H 'Content-Type: application/json-rpc' \
     -d '{"jsonrpc":"2.0","method":"apiinfo.version","params":{},"id":1}' http://127.0.0.1:8080/api_jsonrpc.php | grep -q '"result"'; then
  echo "설치 완료. 내 PC에서 ssh -L 8080:127.0.0.1:8080 <서버> 후 http://localhost:8080 (첫 로그인 Admin / zabbix, 바로 비밀번호를 바꾸세요)"
else
  echo "API 응답이 없습니다. systemctl status zabbix-server nginx $FPM 와 /var/log/zabbix/zabbix_server.log 를 확인하세요"; exit 1
fi
