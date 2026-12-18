import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

from mcp_servers.common import audit
from soc_agent.agent import REPORT_DIR
from soc_agent.orchestrate import save_incident

# 경보 자동 수신: systemd timer가 10초마다 실행, 새 경보만 총괄 Agent(orchestrate)로 넘긴다
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEEN_FILE = os.path.join(REPORT_DIR, ".polled.json")
# 웹 화면이 "AI 분석 중"을 바로 띄우도록 처리 중인 경보를 적어 둔다
INFLIGHT_FILE = os.path.join(REPORT_DIR, ".inflight.json")
SEVERITY_MIN = 3
PER_RUN = 2
PER_DAY = 10
KST = timezone(timedelta(hours=9))


def pick(event_ids: list[str], state: dict, today: str) -> tuple[list[str], list[str], dict]:
    # 반환: (지금 처리할 것, 하루 상한으로 버린 것, 새 상태). 처음 실행이면 이미 떠 있던 경보는 처리하지 않고 본 것으로만 둔다
    ids = sorted({str(e) for e in event_ids}, key=int)
    if not state:
        return [], [], {"seen": ids, "day": today, "count": 0}
    seen = list(state.get("seen", []))
    count = state.get("count", 0) if state.get("day") == today else 0
    take, dropped = [], []
    for e in ids:
        if e in seen:
            continue
        if count >= PER_DAY:
            dropped.append(e)
            seen.append(e)
        elif len(take) < PER_RUN:
            take.append(e)
            seen.append(e)
            count += 1
    return take, dropped, {"seen": seen[-500:], "day": today, "count": count}


def failed_incident(event_id: str, alert: str | None, out: str) -> dict:
    return {"event_id": event_id, "alert": alert, "decision": "error", "tier": None, "llm_calls": None, "steps": [],
            "message": f"자동 수신이 분석을 끝내지 못해 사람에게 넘김: {out.strip().splitlines()[-1][:300] if out.strip() else '출력 없음'}"}


def write_inflight(data: dict) -> None:
    with open(INFLIGHT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)


def main() -> int:
    from mcp_servers.zabbix_mcp import get_active_problems
    problems = get_active_problems(severity_min=SEVERITY_MIN, limit=50)["problems"]
    state = json.load(open(SEEN_FILE, encoding="utf-8")) if os.path.exists(SEEN_FILE) else {}
    take, dropped, state = pick([p["eventid"] for p in problems], state, datetime.now(KST).strftime("%Y-%m-%d"))
    # 상태를 먼저 저장: Agent가 도중에 죽어도 같은 경보를 다시 돌려 토큰을 두 번 쓰지 않게
    with open(SEEN_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)
    # 10초마다 돌므로 아무 일 없을 때는 감사 로그를 남기지 않는다
    if take or dropped:
        audit({"server": "soc-poll", "active": len(problems), "take": take, "dropped_daily_cap": dropped, "today_count": state["count"]})
    names = {p["eventid"]: p.get("name") for p in problems}
    for e in take:
        write_inflight({e: {"alert": names.get(e), "started": int(time.time())}})
        try:
            res = subprocess.run([sys.executable, "-m", "soc_agent.orchestrate", "--event-id", e], cwd=ROOT, capture_output=True, text=True, timeout=600)
            rc, out = res.returncode, res.stdout[-1500:] + res.stderr[-800:]
        except subprocess.TimeoutExpired:
            rc, out = -1, "600초 안에 끝나지 않아 중단함"
        finally:
            write_inflight({})
        print(f"[{time.strftime('%H:%M:%S')}] event {e} → rc={rc}\n{out}", flush=True)
        # 이미 "본 것"으로 저장한 경보라 다시 돌지 않는다: 흔적 없이 사라지지 않게 오류 사건으로 남긴다
        if rc != 0:
            save_incident(failed_incident(e, names.get(e), out))
    if dropped:
        print(f"하루 상한 {PER_DAY}건 초과로 처리 안 함: {dropped}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
