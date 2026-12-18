import os
import re
import sys

from mcp_servers.action_mcp import MAX_MINUTES, execute, load_state, reject, save_state
from mcp_servers import seclog_mcp


def safe(text: str) -> str:
    # 로그 속 터미널 제어문자(ESC 등)로 승인 화면을 조작하지 못하게 한다 (DESIGN 11-4)
    return "".join(c if c.isprintable() else "?" for c in text)


def main(argv: list[str]) -> int:
    if (len(argv) not in (2, 3, 4) or (len(argv) >= 3 and not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", argv[2]))
            or (len(argv) == 4 and not (argv[3].isdigit() and 0 <= int(argv[3]) <= MAX_MINUTES))):
        print("사용법: sudo python -m mcp_servers.approve <action_id> [웹 승인자 이름] [차단 분, 0=영구]")
        return 2
    action_id = argv[1]
    action = load_state().get(action_id)
    if not action or action["status"] != "pending":
        print(f"{action_id}: 승인 대기 중인 조치가 없습니다")
        return 1
    ip = action["ip"]
    evidence = seclog_mcp.auth_lines_with_ip(ip)[-10:]
    print(f"조치: {action['type']}  대상 IP: {ip}  기간: {action['minutes'] or '영구'}{'분' if action['minutes'] else ''}")
    print(f"auth.log 원문 근거 (최근 {len(evidence)}줄):")
    for line in evidence:
        print("  " + safe(line)[:300])
    print(f"AI 작성 사유 (참고용, 그대로 믿지 말 것): {safe(action['reason'])}")
    # 웹 승인은 sudo 계정이 늘 soc-web이라 요원 이름을 따로 받는다
    approver = f"{argv[2]} (웹)" if len(argv) >= 3 else os.environ.get("SUDO_USER") or os.environ.get("USER") or "unknown"
    if input("실행하려면 정확히 yes 입력: ").strip() != "yes":
        reject(action_id, approver)
        print("거절됨")
        return 1
    # 승인하면서 기간을 바꿀 수 있다 (예: AI가 1시간을 제안했지만 사람이 영구로 승인)
    if len(argv) == 4 and int(argv[3]) != action["minutes"]:
        state = load_state()
        state[action_id].update(minutes=int(argv[3]), proposed_minutes=action["minutes"])
        save_state(state)
    result = execute(action_id, approver)
    print(f"결과: {result['status']}" + (f" ({result['error']})" if result.get("error") else ""))
    return 0 if result["status"] == "done" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
