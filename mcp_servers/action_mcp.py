import ipaddress
import json
import os
import subprocess
import time
import uuid

from mcp_servers.common import MCPServer

from mcp_servers.common import audit, check_range
from mcp_servers.seclog_mcp import ip_seen_in_auth_log

# 차단은 ipset timeout으로 커널이 만료시킨다: 만료 작업 없이 TTL 보장 (DESIGN 11-2)
IPSET_NAME = os.environ.get("ACTION_IPSET", "soc_block")
STATE_FILE = os.environ.get("ACTION_STATE", "/var/lib/soc-agent/pending.json")
# 관리자 공인 IP · Zabbix 서버 IP 등 절대 차단하면 안 되는 대역 (자기 차단 DoS 방지)
PROTECTED_NETS = [ipaddress.ip_network(n.strip()) for n in os.environ.get("ACTION_PROTECTED_NETS", "").split(",") if n.strip()]
MAX_MINUTES = 1440
# 승인 유효기간: 오래된 실행안은 근거가 낡았다 (공격이 끝났거나 IP 주인이 바뀌었을 수 있음)
ACTION_TTL_SEC = 2 * 3600

mcp = MCPServer("action-mcp")


def load_state() -> dict:
    if not os.path.exists(STATE_FILE):
        return {}
    with open(STATE_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_state(state: dict) -> None:
    os.makedirs(os.path.dirname(STATE_FILE) or ".", exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_FILE)


def check_blockable_ip(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if not addr.is_global:
        raise ValueError(f"{ip}: 사설 · 루프백 · 예약 주소는 차단할 수 없습니다")
    if any(addr in net for net in PROTECTED_NETS):
        raise ValueError(f"{ip}: 보호 대역(관리자 · 인프라)이라 차단할 수 없습니다")
    return str(addr)


def ipset_cmd(*args: str) -> subprocess.CompletedProcess:
    # root가 아니면(MCP 서버 계정) sudoers에 허용된 `ipset test`만 sudo -n으로 실행된다
    prefix = ["sudo", "-n"] if getattr(os, "geteuid", lambda: 0)() != 0 else []
    return subprocess.run([*prefix, "ipset", *args], capture_output=True, text=True, timeout=10, shell=False)


def is_blocked(ip: str) -> bool:
    return ipset_cmd("test", IPSET_NAME, ip).returncode == 0


@mcp.tool(description="IP 임시 차단 실행안을 만든다(실행하지 않음). 사람이 approve.py로 승인해야 실행된다. "
                      "ip는 auth.log에 실제로 나온 공인 IP여야 한다")
def prepare_block_ip(ip: str, minutes: int, reason: str) -> dict:
    return make_block_plan(ip, minutes, reason)


def make_block_plan(ip: str, minutes: int, reason: str, permanent_ok: bool = False) -> dict:
    # minutes 0 = 영구 차단(ipset timeout 0). 사람이 만드는 실행안만 허용, AI 도구는 기간을 꼭 정한다
    ip = check_blockable_ip(ip)
    if not (permanent_ok and minutes == 0):
        check_range("minutes", minutes, 1, MAX_MINUTES)
    # LLM이 지어낸 IP가 아니라 로그에 실제로 등장한 IP인지 확인한다 (출처 검증, DESIGN 11-3)
    if not ip_seen_in_auth_log(ip):
        raise ValueError(f"{ip}: auth.log 최근 기록에 없는 IP라 실행안을 만들 수 없습니다")
    state = load_state()
    action_id = uuid.uuid4().hex[:8]
    state[action_id] = {
        "type": "block_ip", "ip": ip, "minutes": minutes, "reason": reason[:500],
        "status": "pending", "created": int(time.time()),
    }
    save_state(state)
    audit({"server": "action-mcp", "tool": "prepare_block_ip", "action_id": action_id, "ip": ip, "minutes": minutes})
    return {"action_id": action_id, "status": "pending_human_approval",
            "next": f"운영자가 서버에서 `sudo python -m mcp_servers.approve {action_id}` 로 승인해야 실행됩니다"}


@mcp.tool(description="승인 대기 · 처리된 조치 목록")
def list_actions() -> dict:
    return {"actions": load_state()}


@mcp.tool(description="IP가 현재 실제로 차단되어 있는지 확인 (조치 후 검증용)")
def check_blocked_ip(ip: str) -> dict:
    ip = str(ipaddress.ip_address(ip))
    blocked = is_blocked(ip)
    audit({"server": "action-mcp", "tool": "check_blocked_ip", "ip": ip, "blocked": blocked})
    return {"ip": ip, "blocked": blocked}


def execute(action_id: str, approver: str) -> dict:
    # MCP 도구가 아니다: approve.py(사람)만 호출한다
    state = load_state()
    action = state.get(action_id)
    if not action or action["status"] != "pending":
        raise ValueError(f"{action_id}: 승인 대기 중인 조치가 아닙니다")
    if time.time() - action.get("created", 0) > ACTION_TTL_SEC:
        action.update(status="expired", approver=approver, error=f"승인 유효기간({ACTION_TTL_SEC // 3600}시간)이 지나 실행하지 않았습니다. 로그를 다시 보고 새 실행안을 만드세요.")
        save_state(state)
        audit({"server": "action-mcp", "event": "expired", "action_id": action_id, "approver": approver})
        return action
    ip = check_blockable_ip(action["ip"])
    res = ipset_cmd("add", IPSET_NAME, ip, "timeout", str(action["minutes"] * 60), "-exist")
    verified = res.returncode == 0 and is_blocked(ip)
    action.update(status="done" if verified else "failed", approver=approver,
                  executed=int(time.time()), error=res.stderr.strip() or None)
    save_state(state)
    audit({"server": "action-mcp", "event": "execute", "action_id": action_id, "ip": ip,
           "approver": approver, "verified": verified})
    return action


def release(action_id: str, who: str) -> dict:
    # 사람이 차단을 바로 푼다 (영구 차단 · 잘못된 차단 되돌리기). approve와 같이 root 래퍼로만 호출
    state = load_state()
    action = state.get(action_id)
    if not action or action["status"] != "done":
        raise ValueError(f"{action_id}: 실행된 차단이 아닙니다")
    res = ipset_cmd("del", IPSET_NAME, action["ip"], "-exist")
    gone = not is_blocked(action["ip"])
    if gone:
        # 같은 IP의 다른 실행 기록도 함께 닫는다: 남겨 두면 재부팅 복원 때 다시 막힌다
        for a in state.values():
            if a.get("ip") == action["ip"] and a.get("status") == "done":
                a.update(status="released", released_by=who, released=int(time.time()))
        save_state(state)
    audit({"server": "action-mcp", "event": "release", "action_id": action_id, "ip": action["ip"], "by": who, "verified": gone,
           "error": res.stderr.strip() or None})
    return action


def reject(action_id: str, approver: str) -> None:
    state = load_state()
    if action_id in state and state[action_id]["status"] == "pending":
        state[action_id].update(status="rejected", approver=approver)
        save_state(state)
        audit({"server": "action-mcp", "event": "reject", "action_id": action_id, "approver": approver})


if __name__ == "__main__":
    mcp.run()
