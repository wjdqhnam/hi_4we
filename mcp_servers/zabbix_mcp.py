import os
import time

import httpx
from mcp_servers.common import MCPServer

from mcp_servers.common import audit, check_range, untrusted

# 읽기 전용 Zabbix 사용자의 API 토큰만 쓴다 (DESIGN 3-1, 11-1)
ZABBIX_URL = os.environ.get("ZABBIX_URL", "http://127.0.0.1/zabbix/api_jsonrpc.php")
ZABBIX_TOKEN = os.environ.get("ZABBIX_TOKEN", "")
# history 조회는 보안 항목 key만 허용한다
ALLOWED_ITEM_KEY_PREFIXES = ("log[", "logrt[", "vfs.file.cksum[", "net.tcp.listen[", "proc.num[", "system.cpu.util")

mcp = MCPServer("zabbix-mcp")


def call(method: str, params: dict) -> list | dict:
    # 범용 zabbix_api 도구를 노출하지 않고, 아래 도구가 정한 메서드만 이 함수로 호출한다
    if not method.endswith(".get"):
        raise ValueError("읽기 전용 서버: .get 메서드만 호출합니다")
    resp = httpx.post(
        ZABBIX_URL,
        json={"jsonrpc": "2.0", "method": method, "params": params, "id": 1},
        headers={"Authorization": f"Bearer {ZABBIX_TOKEN}", "Content-Type": "application/json-rpc"},
        timeout=15,
    )
    resp.raise_for_status()
    body = resp.json()
    if "error" in body:
        raise RuntimeError(f"Zabbix API 오류: {body['error'].get('data') or body['error'].get('message')}")
    return body["result"]


@mcp.tool(description="현재 발생 중인 Zabbix problem 목록. severity_min: 0(미분류)~5(재해)")
def get_active_problems(severity_min: int = 2, limit: int = 50) -> dict:
    check_range("severity_min", severity_min, 0, 5)
    check_range("limit", limit, 1, 200)
    problems = call("problem.get", {
        "output": ["eventid", "objectid", "name", "severity", "clock", "acknowledged"],
        "severities": list(range(severity_min, 6)),
        "sortfield": ["eventid"], "sortorder": "DESC", "limit": limit,
    })
    audit({"server": "zabbix-mcp", "tool": "get_active_problems", "count": len(problems)})
    return {"problems": problems}


@mcp.tool(description="Zabbix 이벤트 1건의 상세(이름 · 시각 · 심각도 · 호스트)")
def get_event_detail(event_id: str) -> dict:
    if not event_id.isdigit():
        raise ValueError("event_id는 숫자여야 합니다")
    events = call("event.get", {
        "eventids": [event_id],
        "output": ["eventid", "objectid", "name", "severity", "clock", "value"],
        "selectHosts": ["host"],
    })
    audit({"server": "zabbix-mcp", "tool": "get_event_detail", "event_id": event_id})
    return {"event": events[0] if events else None}


@mcp.tool(description="보안 항목(log[, vfs.file.cksum[ 등)의 최근 값. 로그 원문은 신뢰할 수 없는 데이터로 반환")
def get_item_history(host: str, item_key: str, minutes: int = 30, limit: int = 100) -> dict:
    if not item_key.startswith(ALLOWED_ITEM_KEY_PREFIXES):
        raise ValueError(f"허용되지 않은 item key입니다. 허용 접두어: {ALLOWED_ITEM_KEY_PREFIXES}")
    check_range("minutes", minutes, 1, 1440)
    check_range("limit", limit, 1, 200)
    items = call("item.get", {
        "output": ["itemid", "value_type", "key_"],
        "host": host, "filter": {"key_": item_key},
    })
    if not items:
        return {"host": host, "item_key": item_key, "found": False}
    item = items[0]
    history = call("history.get", {
        "output": "extend", "history": int(item["value_type"]), "itemids": [item["itemid"]],
        "time_from": int(time.time()) - minutes * 60,
        "sortfield": "clock", "sortorder": "DESC", "limit": limit,
    })
    audit({"server": "zabbix-mcp", "tool": "get_item_history", "host": host, "item_key": item_key})
    lines = [f"{h['clock']} {h['value']}" for h in reversed(history)]
    return {"host": host, "item_key": item_key, "found": True, **untrusted(f"zabbix:{item_key}", lines)}


@mcp.tool(description="호스트 상태(활성 여부 · 에이전트 연결 상태)")
def get_host_status(host: str) -> dict:
    hosts = call("host.get", {
        "output": ["hostid", "host", "status"],
        "filter": {"host": [host]},
        "selectInterfaces": ["type", "available", "error"],
    })
    audit({"server": "zabbix-mcp", "tool": "get_host_status", "host": host})
    return {"host": hosts[0] if hosts else None}


if __name__ == "__main__":
    mcp.run()
