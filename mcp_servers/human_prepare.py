import json
import re
import sys

from mcp_servers.action_mcp import load_state, make_block_plan, save_state

# 사람 검토 사건에서 요원이 직접 차단 실행안을 만든다: Agent와 같은 검사(보호 대역 · 사설 IP · auth.log 출처)를 그대로 탄다
NAME_RE = re.compile(r"^\d{8}-\d{6}_incident\.json$")
WHO_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def main(argv: list[str], reason: str) -> int:
    if len(argv) != 5 or not NAME_RE.match(argv[1]) or not argv[3].isdigit() or not WHO_RE.match(argv[4]):
        print(json.dumps({"error": "사용법: human_prepare <사건 파일> <IP> <분> <요원 이름>"}, ensure_ascii=False))
        return 2
    name, ip, minutes, who = argv[1], argv[2], int(argv[3]), argv[4]
    reason = "".join(c for c in reason if c.isprintable()).strip()[:300]
    if not reason:
        print(json.dumps({"error": "사유를 적어야 합니다"}, ensure_ascii=False))
        return 2
    try:
        res = make_block_plan(ip, minutes, f"[요원 {who} 직접 작성] {reason}", permanent_ok=True)
    except ValueError as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False))
        return 1
    state = load_state()
    state[res["action_id"]].update(incident=name, origin="human", requested_by=who)
    save_state(state)
    print(json.dumps({"action_id": res["action_id"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv, sys.stdin.read(2000)))
