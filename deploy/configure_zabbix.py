import argparse
import getpass
import os
import secrets
import sys
import time

import httpx

# Zabbix 설치 직후 1번 실행: 보안 item · trigger, 읽기 전용 역할 · 사용자 · 토큰을 만들고 .env에 넣는다 (DESIGN 2장, 11-1)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST = "Zabbix server"
GROUP = "Zabbix servers"
# zabbix_mcp.py가 실제로 부르는 메서드만 허용한다: 8.0은 허용 목록이 비면 전부 거부, api.access 기본값이 꺼짐
READ_METHODS = ["problem.get", "event.get", "item.get", "history.get", "host.get"]
# 비밀번호 로그인을 끈 뒤에는 Failed password가 안 남는다: 인증 전에 끊긴 연결을 연결당 1줄로 센다
SSH_KEY = 'log[/var/log/auth.log,"(Connection closed by|Disconnected from) (authenticating|invalid) user"]'
FIM_KEY = "vfs.file.cksum[/etc/ssh/sshd_config,sha256]"


class Api:
    def __init__(self, url: str):
        self.url, self.token = url, None

    def __call__(self, method: str, params):
        headers = {"Content-Type": "application/json-rpc"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = httpx.post(self.url, json={"jsonrpc": "2.0", "method": method, "params": params, "id": 1},
                          headers=headers, timeout=20).json()
        if "error" in body:
            raise RuntimeError(f"{method}: {body['error'].get('data') or body['error'].get('message')}")
        return body["result"]


def first(api: Api, method: str, flt: dict, idfield: str):
    found = api(method, {"output": [idfield], "filter": flt})
    return found[0][idfield] if found else None


def ensure(api: Api, kind: str, flt: dict, params: dict, idfield: str) -> str:
    # 다시 실행해도 같은 이름이면 새로 만들지 않는다
    existing = first(api, f"{kind}.get", flt, idfield)
    if existing:
        print(f"- {kind} {flt} 이미 있음")
        return existing
    print(f"- {kind} {flt} 생성")
    return api(f"{kind}.create", params)[f"{idfield}s"][0]


def set_env(path: str, values: dict) -> None:
    # 값은 화면에 출력하지 않고 .env에만 쓴다
    lines = open(path, encoding="utf-8").read().splitlines() if os.path.exists(path) else []
    keep = [l for l in lines if l.split("=", 1)[0].strip() not in values]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(keep + [f"{k}={v}" for k, v in values.items()]) + "\n")


def main() -> int:
    p = argparse.ArgumentParser(description="Zabbix 보안 감시 설정 + 읽기 전용 토큰 발급")
    p.add_argument("--url", default="http://127.0.0.1:8080/api_jsonrpc.php", help="SSH 터널 기준 기본값")
    p.add_argument("--admin-user", default="Admin")
    p.add_argument("--days", type=int, default=30, help="토큰 유효 기간(일)")
    args = p.parse_args()
    api = Api(args.url)
    api.token = api("user.login", {"username": args.admin_user, "password": getpass.getpass("Zabbix 관리자 비밀번호: ")})

    hostid = first(api, "host.get", {"host": HOST}, "hostid")
    if not hostid:
        print(f"호스트 '{HOST}'가 없습니다")
        return 1
    iface = api("hostinterface.get", {"output": ["interfaceid"], "hostids": [hostid], "filter": {"type": 1}})
    if not iface:
        print(f"'{HOST}'에 Zabbix agent 인터페이스가 없습니다")
        return 1

    # 로그 item은 active agent만 읽을 수 있다 (type 7), 체크섬은 passive (type 0)
    ensure(api, "item", {"hostid": hostid, "key_": SSH_KEY}, {
        "hostid": hostid, "name": "SSH 인증 실패 연결 로그", "key_": SSH_KEY, "type": 7, "value_type": 2, "delay": "5s"}, "itemid")
    ensure(api, "item", {"hostid": hostid, "key_": FIM_KEY}, {
        "hostid": hostid, "name": "sshd_config 체크섬", "key_": FIM_KEY, "type": 0, "value_type": 1, "delay": "1m",
        "interfaceid": iface[0]["interfaceid"]}, "itemid")
    # Agent 중지 감시는 기본 템플릿 Linux by Zabbix agent의 "Zabbix agent is not available"이 이미 한다 (DESIGN 6-1)
    for name, expr, prio in [
        ("SEC-SSH-001 / T1110 SSH 인증 실패 연결 5분 내 10회 초과", f"count(/{HOST}/{SSH_KEY},5m)>10", 4),
        ("SEC-FIM-001 /etc/ssh/sshd_config 체크섬 변경", f"change(/{HOST}/{FIM_KEY})<>0", 4),
    ]:
        ensure(api, "trigger", {"description": name}, {"description": name, "expression": expr, "priority": prio}, "triggerid")

    roleid = ensure(api, "role", {"name": "soc-readonly"}, {
        "name": "soc-readonly", "type": 1,
        "rules": {"api.access": 1, "api.mode": 1, "api": READ_METHODS},
    }, "roleid")
    groupid = first(api, "hostgroup.get", {"name": GROUP}, "groupid")
    ugid = ensure(api, "usergroup", {"name": "soc-readonly"}, {
        "name": "soc-readonly", "hostgroup_rights": [{"id": groupid, "permission": 2}]}, "usrgrpid")
    userid = ensure(api, "user", {"username": "soc-readonly"}, {
        "username": "soc-readonly", "passwd": secrets.token_urlsafe(24), "roleid": roleid, "usrgrps": [{"usrgrpid": ugid}]}, "userid")

    old = api("token.get", {"output": ["tokenid"], "filter": {"name": "soc-agent", "userid": userid}})
    if old:
        api("token.delete", [t["tokenid"] for t in old])
    tid = api("token.create", [{"name": "soc-agent", "userid": userid, "expires_at": int(time.time()) + args.days * 86400}])["tokenids"][0]
    token = api("token.generate", [tid])[0]["token"]
    set_env(os.path.join(ROOT, ".env"), {"ZABBIX_URL": args.url, "ZABBIX_TOKEN": token})
    print(f"- 읽기 전용 토큰 발급 → .env의 ZABBIX_URL · ZABBIX_TOKEN 갱신 (유효 {args.days}일)")

    # 확인: 실제 zabbix_mcp 코드로 새 토큰을 써서 조회한다
    os.environ.update(ZABBIX_URL=args.url, ZABBIX_TOKEN=token)
    # deploy\ 안에서 실행하면 프로젝트 루트가 import 경로에 없다
    sys.path.insert(0, ROOT)
    from mcp_servers import zabbix_mcp
    status = zabbix_mcp.get_host_status(HOST)["host"]
    problems = zabbix_mcp.get_active_problems(severity_min=0)["problems"]
    print(f"- zabbix_mcp 확인: 호스트 {status and status['host']}, 현재 problem {len(problems)}건")
    try:
        zabbix_mcp.call("host.update", {})
        print("경고: 읽기 전용 토큰으로 쓰기 요청이 통과했습니다")
        return 1
    except ValueError:
        pass
    blocked = Api(args.url)
    blocked.token = token
    try:
        blocked("host.update", {"hostid": hostid})
        print("경고: 읽기 전용 토큰으로 host.update가 허용됐습니다. 역할 설정을 확인하세요")
        return 1
    except RuntimeError:
        print("- 쓰기 메서드(host.update)는 Zabbix가 거부함: 읽기 전용 확인")
    return 0


if __name__ == "__main__":
    sys.exit(main())
