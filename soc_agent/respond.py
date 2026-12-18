import argparse
import asyncio
import ipaddress
import json
import os
import sys

from soc_agent.agent import (
    PIN_FILE, anthropic_json, check_tool_pins, content_text, is_admin_ip, server_config, write_tool_pins,
)
from soc_agent.prompts import BLOCK_MINUTES, RESPONSE_SCHEMA, RESPONSE_SYSTEM

# 침해대응 Agent에는 action-mcp만 연결한다: 로그 읽기 도구는 없다 (DESIGN 3-3, 11-3)
ACTION_TOOLS = {"prepare_block_ip", "list_actions", "check_blocked_ip"}
MAX_ROUNDS = 2
ESCALATE = {"analysis": "Validator 검증을 통과한 계획이 없어 사람에게 넘긴다", "action": "escalate", "minutes": 0}


def valid_ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def planner_facts(report: dict) -> dict:
    # 공격자가 조작할 수 있는 자유 문장(사용자명 · 로그 원문 · 이유 설명)은 넘기지 않는다: 열거형 · 숫자 · 검증된 IP만
    v, i = report["verdict"], report["iocs"]
    return {
        "verdict": v["verdict"], "risk_score": v["risk_score"], "confidence": v["confidence"],
        "triage_action": v["recommended_action"], "attack_types": report["classification"]["attack_types"],
        "src_ip": valid_ip(i.get("src_ip")), "attempt_count": i.get("attempt_count"),
        "success_login": i.get("success_login"), "postcheck_warnings": len(report["postcheck"]),
    }


def validate(plan: dict, report: dict) -> list[str]:
    # Validator: LLM 계획을 정책으로 검사한다. escalate는 언제나 허용 (DESIGN 7-11, 11-3)
    v = report["verdict"]
    ip = valid_ip(report["iocs"].get("src_ip"))
    errors = []
    if plan["action"] == "block_ip":
        if v["verdict"] != "true_positive":
            errors.append("정탐이 아닌 사건은 차단할 수 없다")
        if v["recommended_action"] != "block_ip":
            errors.append("보안관제 Agent가 권하지 않은 차단은 할 수 없다")
        if report["iocs"].get("success_login"):
            errors.append("침입 성공 의심은 차단만으로 끝낼 수 없다")
        if not ip or not ipaddress.ip_address(ip).is_global or is_admin_ip(ip):
            errors.append(f"차단할 수 없는 IP다: {ip}")
        if plan["minutes"] not in BLOCK_MINUTES:
            errors.append(f"차단 시간은 {BLOCK_MINUTES} 중 하나여야 한다")
    elif plan["action"] == "none" and v["verdict"] == "true_positive":
        errors.append("정탐인데 조치 없음은 허용하지 않는다")
    return errors


def plan_response(report: dict, ask=anthropic_json) -> tuple[dict, list[dict]]:
    # Planner–Validator 반복: 최대 2회, 그래도 실패하면 escalate (폭주 방지, DESIGN 7-13)
    facts = json.dumps(planner_facts(report), ensure_ascii=False)
    rounds, feedback = [], []
    for _ in range(MAX_ROUNDS):
        user = f"# Input\n{facts}" + (f"\n\n# 이전 검증 실패\n{json.dumps(feedback, ensure_ascii=False)}" if feedback else "")
        plan, usage = ask("respond", RESPONSE_SYSTEM, user, RESPONSE_SCHEMA)
        feedback = validate(plan, report)
        rounds.append({"plan": plan, "errors": feedback, "usage": usage})
        if not feedback:
            return plan, rounds
    return dict(ESCALATE), rounds


def approval_reason(report: dict) -> str:
    # 승인 화면 사유는 LLM 문장이 아니라 코드가 요약 필드로 만든다
    f = planner_facts(report)
    return (f"event {report['alert'].get('event_id')}: {f['verdict']} risk {f['risk_score']} "
            f"{','.join(f['attack_types'])} 시도 {f['attempt_count']}회")


async def mcp_prepare(ip: str, minutes: int, reason: str, pin_file: str = PIN_FILE) -> dict:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    tools = [t for t in await MultiServerMCPClient(server_config(names=["action_mcp"])).get_tools() if t.name in ACTION_TOOLS]
    check_tool_pins(tools, pin_file)
    prepare = next(t for t in tools if t.name == "prepare_block_ip")
    return json.loads(content_text(await prepare.ainvoke({"ip": ip, "minutes": minutes, "reason": reason})))


def respond(report: dict, ask=anthropic_json, prepare=mcp_prepare, dry_run: bool = False) -> dict:
    plan, rounds = plan_response(report, ask)
    record = {"event_id": report["alert"].get("event_id"), "facts": planner_facts(report), "rounds": rounds, "final": plan}
    if plan["action"] != "block_ip" or dry_run:
        return record
    ip = valid_ip(report["iocs"]["src_ip"])
    try:
        record["prepared"] = asyncio.run(prepare(ip, plan["minutes"], approval_reason(report)))
    except Exception as e:
        # action-mcp가 거부하면(로그에 없는 IP, 보호 대역 등) 사람에게 넘긴다
        record["prepare_error"] = f"{type(e).__name__}: {e}"
        record["final"] = dict(ESCALATE, analysis=f"action-mcp가 실행안 작성을 거부: {e}")
    return record


async def pin_action_tools() -> None:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    tools = [t for t in await MultiServerMCPClient(server_config(names=["action_mcp"])).get_tools() if t.name in ACTION_TOOLS]
    for t in tools:
        print(f"- {t.name}: {t.description}")
    write_tool_pins(tools, allowed=ACTION_TOOLS)
    print(f"위 도구 {len(tools)}개의 해시를 tool_pins.json에 고정했습니다")


def main() -> int:
    p = argparse.ArgumentParser(description="침해대응 Agent: 판정 보고서 → 조치 계획 → 검증 → 차단 실행안(사람 승인 대기)")
    p.add_argument("--report", help="보안관제 Agent 보고서 JSON (reports/*.json)")
    p.add_argument("--dry-run", action="store_true", help="계획 · 검증만 하고 실행안은 만들지 않음")
    p.add_argument("--pin-tools", action="store_true", help="action-mcp 도구 설명을 확인하고 해시를 고정")
    args = p.parse_args()
    if args.pin_tools:
        asyncio.run(pin_action_tools())
        return 0
    if not args.report:
        p.error("--report가 필요합니다")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY가 없습니다 (.env 확인)")
        return 1
    report = json.load(open(args.report, encoding="utf-8"))
    record = respond(report, dry_run=args.dry_run)
    out = os.path.splitext(args.report)[0] + ".response.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    final = record["final"]
    print(json.dumps({"action": final["action"], "minutes": final["minutes"], "rounds": len(record["rounds"]),
                      "errors": [r["errors"] for r in record["rounds"]]}, ensure_ascii=False, indent=2))
    if record.get("prepared"):
        print(f"실행안 작성됨 (승인 대기): {record['prepared'].get('next')}")
    if record.get("prepare_error"):
        print(f"실행안 거부됨 → escalate: {record['prepare_error']}")
    print(f"기록: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
