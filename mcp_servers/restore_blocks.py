import subprocess
import sys
import time

from mcp_servers.action_mcp import IPSET_NAME, check_blockable_ip, ipset_cmd, load_state
from mcp_servers.common import audit

# 부팅 때 실행: ipset은 메모리에만 있어 재부팅하면 비므로, 승인 기록(pending.json)을 기준으로 차단을 다시 건다


def restore_entries(state: dict, now: float) -> list[tuple[str, int]]:
    # 반환: (IP, timeout 초). 영구(0)는 그대로, 기간 차단은 남은 시간만, 끝났거나 해제한 것은 뺀다
    out = {}
    for a in state.values():
        if a.get("status") != "done" or a.get("type") != "block_ip":
            continue
        try:
            ip = check_blockable_ip(a["ip"])
        except ValueError:
            continue
        if a["minutes"] == 0:
            out[ip] = 0
        else:
            left = int(a.get("executed", 0) + a["minutes"] * 60 - now)
            if left > 0 and out.get(ip) != 0:
                out[ip] = max(left, out.get(ip, 0))
    return sorted(out.items())


def main() -> int:
    ipset_cmd("create", IPSET_NAME, "hash:ip", "timeout", "0", "-exist")
    rule = ["INPUT", "-m", "set", "--match-set", IPSET_NAME, "src", "-j", "DROP"]
    if subprocess.run(["iptables", "-C", *rule], capture_output=True).returncode != 0:
        subprocess.run(["iptables", "-I", *rule], check=True)
    entries = restore_entries(load_state(), time.time())
    for ip, ttl in entries:
        ipset_cmd("add", IPSET_NAME, ip, "timeout", str(ttl), "-exist")
    audit({"server": "soc-restore", "event": "restore_blocks", "count": len(entries)})
    print(f"차단 {len(entries)}건 복원")
    return 0


if __name__ == "__main__":
    sys.exit(main())
