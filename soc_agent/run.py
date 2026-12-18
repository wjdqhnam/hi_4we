import argparse
import asyncio
import json
import os
import sys

from soc_agent.agent import READ_TOOLS, collect, save_report, server_config, triage, write_tool_pins


async def pin_tools(use_zabbix: bool) -> None:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    tools = [t for t in await MultiServerMCPClient(server_config(use_zabbix)).get_tools() if t.name in READ_TOOLS]
    for t in tools:
        print(f"- {t.name}: {t.description}")
    write_tool_pins(tools)
    print(f"위 도구 {len(tools)}개의 설명 · 인자 해시를 tool_pins.json에 고정했습니다")


def main() -> int:
    p = argparse.ArgumentParser(description="보안관제 Agent: 경보 1건 증거 수집 → 분류 → 추출 → 판정")
    p.add_argument("--event-id", help="Zabbix 이벤트 ID")
    p.add_argument("--alert-file", help="경보 JSON 파일 (Zabbix 없이 시연할 때)")
    p.add_argument("--evidence-file", help="이미 모은 증거 JSON (수집 단계 생략, 평가용)")
    p.add_argument("--no-zabbix", action="store_true", help="zabbix-mcp 없이 seclog-mcp만 사용")
    p.add_argument("--pin-tools", action="store_true", help="MCP 도구 설명을 확인하고 해시를 고정")
    args = p.parse_args()
    use_zabbix = not args.no_zabbix

    if args.pin_tools:
        asyncio.run(pin_tools(use_zabbix))
        return 0
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY가 없습니다. 프로젝트 폴더의 .env 파일에 ANTHROPIC_API_KEY=키 를 넣어 주세요")
        return 1
    if args.alert_file:
        alert = json.load(open(args.alert_file, encoding="utf-8"))
    elif args.event_id and args.event_id.isdigit():
        alert = {"event_id": args.event_id}
    else:
        p.error("--event-id(숫자) 또는 --alert-file이 필요합니다")

    if args.evidence_file:
        evidence = json.load(open(args.evidence_file, encoding="utf-8"))
    else:
        evidence = asyncio.run(collect(alert, use_zabbix))
    report = triage(alert, evidence)
    v = report["verdict"]
    print(json.dumps({"verdict": v["verdict"], "risk": v["risk_score"], "action": v["recommended_action"],
                      "tier": v["action_tier"], "types": report["classification"]["attack_types"],
                      "iocs": report["iocs"], "postcheck": report["postcheck"]}, ensure_ascii=False, indent=2))
    print(f"보고서: {save_report(report)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
