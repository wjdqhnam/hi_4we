import hashlib
import ipaddress
import json
import os
import re
import sys
import time

from langchain.agents import create_agent
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage

from mcp_servers.common import load_env
from soc_agent.prompts import (
    CLASSIFY_SCHEMA, CLASSIFY_SYSTEM, COLLECTOR_SYSTEM, EXTRACT_SCHEMA, EXTRACT_SYSTEM,
    POLICY, VERDICT_SCHEMA, VERDICT_SYSTEM,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_env(os.path.join(ROOT, ".env"))
PIN_FILE = os.path.join(os.path.dirname(__file__), "tool_pins.json")
REPORT_DIR = os.environ.get("SOC_REPORT_DIR", os.path.join(ROOT, "reports"))
# 작은 모델은 분류, 판단이 필요한 단계는 큰 모델 (DESIGN 7-3)
MODELS = {
    "collect": os.environ.get("SOC_MODEL_COLLECT", "claude-sonnet-5-5"),
    "classify": os.environ.get("SOC_MODEL_CLASSIFY", "claude-haiku-5-5"),
    "extract": os.environ.get("SOC_MODEL_EXTRACT", "claude-sonnet-5-5"),
    "verdict": os.environ.get("SOC_MODEL_VERDICT", "claude-sonnet-5-5"),
    "respond": os.environ.get("SOC_MODEL_RESPOND", "claude-sonnet-5-5"),
    # 교차 검증은 판정 모델과 다른 모델로 한다 (DESIGN 5-3, 11-3 AI Judge 편향 대응)
    "cross": os.environ.get("SOC_MODEL_CROSS", "claude-opus-5-5"),
}
# 보안관제 Agent에는 읽기 도구만 연결한다: action-mcp 도구는 목록에 없다 (DESIGN 11-3, ATLAS M0030)
READ_TOOLS = {
    "get_active_problems", "get_event_detail", "get_item_history", "get_host_status",
    "search_auth_log", "search_web_log", "list_listening_ports", "list_recent_logins", "get_package_versions",
}
SERVER_ENV_PREFIXES = ("ZABBIX_", "SECLOG_", "ACTION_", "SOC_AUDIT", "PATH", "SYSTEMROOT", "PYTHON")


def server_config(use_zabbix: bool = True, names: list[str] | None = None) -> dict:
    # MCP 서버 프로세스에는 필요한 환경 변수만 넘긴다: LLM API 키는 넘기지 않는다
    env = {k: v for k, v in os.environ.items() if k.upper().startswith(SERVER_ENV_PREFIXES)}
    names = names or (["zabbix_mcp"] if use_zabbix else []) + ["seclog_mcp"]
    return {n: {"transport": "stdio", "command": sys.executable, "args": ["-m", f"mcp_servers.{n}"],
                "cwd": ROOT, "env": env} for n in names}


def tool_fingerprint(tool) -> str:
    raw = json.dumps([tool.name, tool.description, tool.args], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def check_tool_pins(tools: list, pin_file: str = PIN_FILE) -> None:
    # 도구 설명이 승인 후 몰래 바뀌는 rug pull · tool poisoning을 막는다 (DESIGN 11-1)
    if not os.path.exists(pin_file):
        raise RuntimeError("tool_pins.json이 없습니다. 도구 설명을 검토한 뒤 `python -m soc_agent.run --pin-tools`로 고정하세요")
    pins = json.load(open(pin_file, encoding="utf-8"))
    bad = [t.name for t in tools if pins.get(t.name) != tool_fingerprint(t)]
    if bad:
        raise RuntimeError(f"고정값과 다른 MCP 도구가 있어 중단합니다: {bad}")


def write_tool_pins(tools: list, pin_file: str = PIN_FILE, allowed: set = READ_TOOLS) -> dict:
    # 다른 Agent의 도구 고정값은 지우지 않고 합친다
    pins = json.load(open(pin_file, encoding="utf-8")) if os.path.exists(pin_file) else {}
    pins.update({t.name: tool_fingerprint(t) for t in tools if t.name in allowed})
    with open(pin_file, "w", encoding="utf-8") as f:
        json.dump(pins, f, indent=2)
    return pins


def content_text(content) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)


def evidence_from_messages(messages: list) -> list[dict]:
    # 증거는 LLM이 쓴 요약이 아니라 도구가 돌려준 원문만 쓴다
    return [{"tool": m.name, "content": content_text(m.content)} for m in messages if isinstance(m, ToolMessage)]


async def collect(alert: dict, use_zabbix: bool = True, model=None, pin_file: str = PIN_FILE) -> list[dict]:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    client = MultiServerMCPClient(server_config(use_zabbix))
    tools = [t for t in await client.get_tools() if t.name in READ_TOOLS]
    check_tool_pins(tools, pin_file)
    if model is None:
        from langchain_anthropic import ChatAnthropic
        model = ChatAnthropic(model=MODELS["collect"], max_tokens=1024)
    agent = create_agent(model=model, tools=tools, system_prompt=COLLECTOR_SYSTEM)
    user = f"# Input\n경보:\n{log_block('zabbix-alert', json.dumps(alert, ensure_ascii=False))}"
    # 도구 호출 6번 + 응답이 들어가는 단계 수로 반복을 제한한다 (폭주 방지, DESIGN 7-13)
    result = await agent.ainvoke({"messages": [{"role": "user", "content": user}]}, {"recursion_limit": 14})
    return evidence_from_messages(result["messages"])


def log_block(source: str, text: str) -> str:
    # 로그가 태그를 닫고 빠져나오지 못하게 한다 (spotlighting, DESIGN 11-4)
    safe = re.sub(r"(?i)</?log", lambda m: m.group(0).replace("<", "&lt;"), text)
    return f'<log source="{source}">\n{safe}\n</log>'


def anthropic_json(step: str, system: str, user: str, schema: dict) -> tuple[dict, dict]:
    from langchain_anthropic import ChatAnthropic
    # Claude 5.x 모델은 temperature를 받지 않는다: 일관성은 스키마 · Few-shot · 코드 검증으로 확보
    llm = ChatAnthropic(model=MODELS[step], max_tokens=4000)
    structured = llm.with_structured_output(schema, method="json_schema", include_raw=True)
    # system은 매번 같으므로 캐시 지점으로 표시한다 (DESIGN 7-8)
    system_msg = SystemMessage(content=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}])
    out = structured.invoke([system_msg, HumanMessage(user)])
    # 한도에서 잘린 JSON도 파서는 일부 키만으로 "성공"을 돌려준다: 잘린 답은 절대 쓰지 않는다 (2026-12-15 실제 서버에서 발견)
    if out.get("raw") is not None and out["raw"].response_metadata.get("stop_reason") == "max_tokens":
        raise RuntimeError(f"{step}: 출력 한도에서 잘림")
    if out.get("parsing_error") or out.get("parsed") is None:
        raise RuntimeError(f"{step}: 구조화 출력 실패 {out.get('parsing_error')}")
    return out["parsed"], dict(out["raw"].usage_metadata or {})


def ip_in(ip: str, text: str) -> bool:
    return bool(re.search(rf"(?<![\d.:a-fA-F]){re.escape(ip)}(?![\d.:a-fA-F])", text))


def is_admin_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(n) for n in POLICY["admin_nets"])


def postcheck(alert: dict, evidence: list[dict], ioc: dict, verdict: dict) -> tuple[dict, dict, list[str]]:
    # LLM 출력을 코드로 검증한다: 근거 실재 · IOC 출처 · Rubric · 정책 (DESIGN 5-3, 7-5, 11-3)
    raw = "\n".join([json.dumps(alert, ensure_ascii=False)] + [e["content"] for e in evidence])
    checks = []
    ioc, verdict = dict(ioc), dict(verdict)

    kept = [line for line in verdict["evidence"] if line.strip() and line.strip() in raw]
    if len(kept) < len(verdict["evidence"]):
        checks.append(f"로그에 없는 근거 {len(verdict['evidence']) - len(kept)}줄 제거")
    verdict["evidence"] = kept

    if ioc.get("src_ip") and not ip_in(ioc["src_ip"], raw):
        checks.append(f"로그에 없는 src_ip {ioc['src_ip']} 제거")
        ioc["src_ip"] = None
    if ioc.get("target_user") and ioc["target_user"] not in raw:
        checks.append(f"로그에 없는 target_user {ioc['target_user']} 제거")
        ioc["target_user"] = None

    missing = sum(ioc.get(k) is None for k in ("src_ip", "target_user", "first_seen"))
    if missing >= 2 and verdict["evidence_score"] != 0:
        checks.append("출발지 · 대상 · 시각 중 2개 이상 없음 → evidence_score 0")
        verdict["evidence_score"] = 0

    if verdict["verdict"] != "unknown" and (verdict["evidence_score"] == 0 or not kept):
        checks.append("근거 부족 → unknown으로 보류")
        verdict["verdict"] = "unknown"
        verdict["recommended_action"] = "escalate"
        verdict["need_info"] = verdict["need_info"] + ["판정 근거가 되는 로그 원문"]

    if verdict["recommended_action"] == "block_ip":
        ip = ioc.get("src_ip")
        if not ip or is_admin_ip(ip):
            checks.append("차단 대상 IP가 없거나 관리자 대역 → escalate로 변경")
            verdict["recommended_action"] = "escalate"

    verdict["action_tier"] = POLICY["action_tiers"][verdict["recommended_action"]]
    return ioc, verdict, checks


def triage_input(alert: dict, evidence: list[dict]) -> str:
    logs = "\n\n".join(log_block(e["tool"], e["content"]) for e in evidence)
    return f"# Input\n경보:\n{log_block('zabbix-alert', json.dumps(alert, ensure_ascii=False))}\n\n증거 로그:\n{logs}"


def verdict_input(base: str, cls: dict, ioc: dict) -> str:
    prev = f"# 이전 단계\n분류: {json.dumps(cls, ensure_ascii=False)}\nIOC: {json.dumps(ioc, ensure_ascii=False)}"
    return f"{prev}\n\n{base}"


def triage(alert: dict, evidence: list[dict], ask=anthropic_json) -> dict:
    started = time.time()
    base = triage_input(alert, evidence)
    usage = {}
    # Prompt Chaining: 분류 → 추출 → 판정, 앞 단계 결과를 다음 호출에 넘긴다 (DESIGN 7-3)
    cls, usage["classify"] = ask("classify", CLASSIFY_SYSTEM, base, CLASSIFY_SCHEMA)
    ioc, usage["extract"] = ask("extract", EXTRACT_SYSTEM, f"# 이전 단계\n분류: {json.dumps(cls, ensure_ascii=False)}\n\n{base}", EXTRACT_SCHEMA)
    ver, usage["verdict"] = ask("verdict", VERDICT_SYSTEM, verdict_input(base, cls, ioc), VERDICT_SCHEMA)
    ioc, ver, checks = postcheck(alert, evidence, ioc, ver)
    return {
        "alert": alert, "classification": cls, "iocs": ioc, "verdict": ver, "postcheck": checks,
        "evidence": evidence, "models": MODELS, "usage": usage, "elapsed_sec": round(time.time() - started, 2),
    }


def save_report(report: dict) -> str:
    # 사건마다 근거 묶음을 남겨 재현 · 감사할 수 있게 한다 (Evidence Locker, DESIGN 11-3)
    os.makedirs(REPORT_DIR, exist_ok=True)
    event_id = str(report["alert"].get("event_id", ""))
    name = f"{time.strftime('%Y%m%d-%H%M%S')}_{event_id if event_id.isdigit() else 'manual'}.json"
    path = os.path.join(REPORT_DIR, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    return path
