#!/usr/bin/python3
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

# Zabbix master item: 지난 1시간 동안 IP별 SSH 인증 실패 연결 수(JSON). 느린 대입 공격(1~2분에 1번)을 IP 단위로 잡는다
LOG = "/var/log/auth.log"
WINDOW = timedelta(hours=1)
MIN_COUNT = 3
# 사용자 이름에 공백이 들어갈 수 있어 줄 끝의 "IP port N [preauth]"에서 IP를 뽑는다
LINE_RE = re.compile(r"^(\S+) \S+ sshd\[\d+\]: (?:Connection closed by|Disconnected from) (?:authenticating|invalid) user .* (\S+) port \d+ \[preauth\]\s*$")


def count_ips(lines, now: datetime) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in lines:
        m = LINE_RE.match(line)
        if not m:
            continue
        try:
            when, addr = datetime.fromisoformat(m.group(1)), ipaddress.ip_address(m.group(2))
        except ValueError:
            continue
        # 서버 자신 · 내부망은 차단할 수 없으니 세지 않는다
        if now - when <= WINDOW and addr.is_global:
            counts[str(addr)] = counts.get(str(addr), 0) + 1
    return {ip: n for ip, n in sorted(counts.items()) if n >= MIN_COUNT}


def main() -> int:
    with open(LOG, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - 4 * 1024 * 1024))
        lines = f.read().decode("utf-8", "replace").splitlines()
    print(json.dumps(count_ips(lines, datetime.now(timezone.utc))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
