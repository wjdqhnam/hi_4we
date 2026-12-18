import argparse
import asyncio
import json
import os
import re
import sys
import time
from collections import deque

from mcp_servers.common import audit
from soc_agent import respond as responder
from soc_agent.agent import (
    MODELS, REPORT_DIR, anthropic_json, collect, postcheck, save_report, triage, triage_input, verdict_input,
)
from soc_agent.prompts import POLICY, VERDICT_SCHEMA, VERDICT_SYSTEM

# 폭주 방지 기본값 (DESIGN 7-13): 사건당 LLM 호출 · 시간 상한, 분당 호출 수, 같은 경보 묶기 창
MAX_LLM_CALLS = int(os.environ.get("SOC_MAX_LLM_CALLS", "8"))
DEADLINE_SEC = int(os.environ.get("SOC_DEADLINE_SEC", "300"))
RATE_PER_MIN = int(os.environ.get("SOC_RATE_PER_MIN", "12"))
GROUP_WINDOW_SEC = 300
STATE_FILE = os.path.join(REPORT_DIR, ".recent_alerts.json")
# IP별 경보(SEC-SSH-002)는 이름에 대상 IP가 들어 있다
ALERT_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_recent_calls: deque = deque()


class BudgetExceeded(RuntimeError):
    pass


class Budget:
    def __init__(self, max_calls=MAX_LLM_CALLS, deadline=DEADLINE_SEC, rate=RATE_PER_MIN, clock=time.time, sleep=time.sleep):
        self.max_calls, self.deadline, self.rate, self.clock, self.sleep = max_calls, deadline, rate, clock, sleep
        self.started, self.calls = clock(), 0

    def wrap(self, ask):
        def guarded(step, system, user, schema):
            if self.calls >= self.max_calls:
                raise BudgetExceeded(f"사건당 LLM 호출 상한 {self.max_calls}회 초과")
            if self.clock() - self.started > self.deadline:
                raise BudgetExceeded(f"사건당 시간 상한 {self.deadline}초 초과")
            # 분당 호출 수 제한: 경보 폭주 때 비용 DoS를 막는다 (프로세스 전체 기준)
            while _recent_calls and self.clock() - _recent_calls[0] > 60:
                _recent_calls.popleft()
            if len(_recent_calls) >= self.rate:
                self.sleep(max(0.0, 60 - (self.clock() - _recent_calls[0])))
            self.calls += 1
            _recent_calls.append(self.clock())
            return ask(step, system, user, schema)
        return guarded


def tier_of(action: str) -> str:
    return POLICY["action_tiers"][action]


def seen_recently(alert: dict, state_file: str = STATE_FILE, now=None) -> bool:
    # 같은 트리거 · 호스트 경보는 5분 창으로 묶어 Agent에 한 번만 보낸다 (DESIGN 7-13 경보 묶기)
    now = now or time.time()
    # 이름을 모르면 경보 번호로 묶는다: 모르는 경보끼리 한 묶음이 되지 않게
    key = f"{alert.get('name')}|{alert.get('host')}" if alert.get("name") else f"event:{alert.get('event_id')}"
    state = json.load(open(state_file, encoding="utf-8")) if os.path.exists(state_file) else {}
    state = {k: t for k, t in state.items() if now - t < GROUP_WINDOW_SEC}
    hit = key in state
    if not hit:
        state[key] = now
    os.makedirs(os.path.dirname(state_file) or ".", exist_ok=True)
    with open(state_file, "w", encoding="utf-8") as f:
        json.dump(state, f)
    return hit


def cross_check(report: dict, ask) -> dict:
    # 판정 단계만 다른 모델로 다시 돌리고, 같은 코드 검증을 거친 뒤 판정 · 권장 조치가 같은지 본다
    base = triage_input(report["alert"], report["evidence"])
    v2, usage = ask("cross", VERDICT_SYSTEM, verdict_input(base, report["classification"], report["iocs"]), VERDICT_SCHEMA)
    _, v2, checks = postcheck(report["alert"], report["evidence"], report["iocs"], v2)
    v1 = report["verdict"]
    return {"model": MODELS["cross"], "verdict": v2["verdict"], "action": v2["recommended_action"],
            "agree": (v2["verdict"], v2["recommended_action"]) == (v1["verdict"], v1["recommended_action"]),
            "postcheck": checks, "usage": usage}


def handle(alert: dict, evidence=None, *, use_zabbix=True, ask=anthropic_json, collect_fn=collect,
           prepare=responder.mcp_prepare, state_file=STATE_FILE, budget=None, save=save_report) -> dict:
    # 총괄: 로그를 직접 보지 않고 하위 Agent를 부르며, 등급 판단과 다음 단계는 코드가 정한다 (DESIGN 5-3, 7-11)
    budget = budget or Budget()
    guarded = budget.wrap(ask)
    inc = {"event_id": alert.get("event_id"), "alert": alert.get("name"), "steps": []}

    def step(name, **data):
        inc["steps"].append({"step": name, **data})
        audit({"agent": "orchestrator", "event_id": inc["event_id"], "step": name, **data})

    def finish(decision, message, tier=None):
        inc.update(decision=decision, message=message, tier=tier, llm_calls=budget.calls)
        step("finish", decision=decision, tier=tier)
        return inc

    if seen_recently(alert, state_file):
        return finish("skipped_duplicate", f"같은 경보를 {GROUP_WINDOW_SEC // 60}분 안에 이미 처리함")
    try:
        if evidence is None:
            evidence = asyncio.run(collect_fn(alert, use_zabbix))
        step("collect", items=len(evidence))
        report = triage(alert, evidence, guarded)
        inc["report_path"] = save(report)
        v = report["verdict"]
        tier = tier_of(v["recommended_action"])
        step("triage", verdict=v["verdict"], action=v["recommended_action"], tier=tier, postcheck=len(report["postcheck"]))
        # 경보가 가리킨 IP와 AI가 막자는 IP가 다르면 실행안을 만들지 않는다: 같은 시간대 다른 공격자를 고르는 일이 실제로 있었다
        target = ALERT_IP_RE.search(alert.get("name") or "")
        chosen = (report.get("iocs") or {}).get("src_ip")
        if target and v["recommended_action"] == "block_ip" and chosen != target.group(0):
            return finish("human_review", f"경보 대상 IP {target.group(0)}와 AI가 고른 IP {chosen}가 달라 사람에게 넘김", tier)

        if tier == "T1":
            need_human = v["recommended_action"] == "escalate"
            return finish("human_review" if need_human else "auto_report",
                          "사람 확인 필요: " + "; ".join(v["need_info"] or ["보안관제 Agent가 escalate"]) if need_human
                          else f"{v['verdict']}: 조치 없음, 보고서만 남김", tier)

        cross = cross_check(report, guarded)
        inc["cross_check"] = cross
        step("cross_check", model=cross["model"], agree=cross["agree"], verdict=cross["verdict"], action=cross["action"])
        if not cross["agree"]:
            return finish("human_review", f"두 모델 판정 불일치: {v['verdict']}/{v['recommended_action']} vs "
                                          f"{cross['verdict']}/{cross['action']}", tier)
        if tier == "T3":
            return finish("human_review", f"T3 조치({v['recommended_action']})는 Agent가 계획만, 사람이 판단", tier)

        rec = responder.respond(report, guarded, prepare)
        inc["response"] = rec
        final = rec["final"]
        step("respond", action=final["action"], rounds=len(rec["rounds"]), prepared=bool(rec.get("prepared")))
        if rec.get("prepared"):
            return finish("pending_approval", f"차단 실행안 대기: {rec['prepared'].get('next')}", tier)
        return finish("human_review", f"침해대응 Agent 결론: {final['action']} ({final['analysis']})", tier)
    except BudgetExceeded as e:
        return finish("budget_exceeded", f"폭주 방지로 중단, 사람에게 넘김: {e}")
    except Exception as e:
        # 모델 · 도구 오류는 조치 없이 사람에게 넘기고 감사 로그를 남긴다 (실패 시 닫힘)
        return finish("error", f"처리 중 오류, 조치 없이 사람에게 넘김: {type(e).__name__}: {e}")


def save_incident(inc: dict) -> str:
    # 웹이 3초마다 읽으므로 반쯤 쓴 파일이 보이지 않게 임시 파일에 쓰고 바꿔 넣는다
    out = os.path.join(REPORT_DIR, f"{time.strftime('%Y%m%d-%H%M%S')}_incident.json")
    os.makedirs(REPORT_DIR, exist_ok=True)
    with open(out + ".tmp", "w", encoding="utf-8") as f:
        json.dump(inc, f, ensure_ascii=False, indent=2)
    os.replace(out + ".tmp", out)
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="SOC 총괄: 경보 1건 → 보안관제 → 교차 검증 → 정책 게이트 → 침해대응")
    p.add_argument("--event-id")
    p.add_argument("--alert-file")
    p.add_argument("--evidence-file", help="이미 모은 증거 JSON (수집 생략)")
    p.add_argument("--no-zabbix", action="store_true")
    args = p.parse_args()
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY가 없습니다 (.env 확인)")
        return 1
    if args.alert_file:
        alert = json.load(open(args.alert_file, encoding="utf-8"))
    elif args.event_id and args.event_id.isdigit():
        alert = {"event_id": args.event_id}
        if not args.no_zabbix:
            # 이름 · 호스트가 비면 5분 묶기 키가 모든 경보에서 같아진다
            from mcp_servers.zabbix_mcp import get_event_detail
            ev = get_event_detail(args.event_id)["event"] or {}
            alert.update(name=ev.get("name"), host=(ev.get("hosts") or [{}])[0].get("host"), severity=ev.get("severity"))
    else:
        p.error("--event-id(숫자) 또는 --alert-file이 필요합니다")
    evidence = json.load(open(args.evidence_file, encoding="utf-8")) if args.evidence_file else None
    inc = handle(alert, evidence, use_zabbix=not args.no_zabbix)
    out = save_incident(inc)
    for s in inc["steps"]:
        print("-", json.dumps(s, ensure_ascii=False))
    print(f"\n결론: {inc['decision']} ({inc.get('tier')}) — {inc['message']}")
    print(f"LLM 호출 {inc['llm_calls']}회, 기록: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
