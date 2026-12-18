import argparse
import getpass
import sys

from deploy.configure_zabbix import HOST, Api, ensure, first

# 느린 SSH 대입(SEC-SSH-002): IP마다 감시 항목을 자동으로 만들고, 같은 IP가 1시간에 20번 이상이면 경보. 서버에서 install_slow_ssh.sh를 먼저 실행
MASTER_KEY = "soc.ssh.ipcounts"
PROTO_KEY = "soc.ssh.ip[{#IP}]"
DISCOVER_JS = 'var o = JSON.parse(value), r = []; for (var k in o) if (o[k] >= 10) r.push({"{#IP}": k}); return JSON.stringify(r);'


def main() -> int:
    p = argparse.ArgumentParser(description="SEC-SSH-002 느린 SSH 대입 규칙 추가")
    p.add_argument("--url", default="http://127.0.0.1:8080/api_jsonrpc.php", help="SSH 터널 기준 기본값")
    p.add_argument("--admin-user", default="Admin")
    args = p.parse_args()
    api = Api(args.url)
    api.token = api("user.login", {"username": args.admin_user, "password": getpass.getpass("Zabbix 관리자 비밀번호: ")})
    hostid = first(api, "host.get", {"host": HOST}, "hostid")
    iface = api("hostinterface.get", {"output": ["interfaceid"], "hostids": [hostid], "filter": {"type": 1}})
    master = ensure(api, "item", {"hostid": hostid, "key_": MASTER_KEY}, {
        "hostid": hostid, "name": "SSH 인증 실패 IP별 횟수 (1시간)", "key_": MASTER_KEY, "type": 0, "value_type": 4,
        "delay": "1m", "history": "1d", "interfaceid": iface[0]["interfaceid"]}, "itemid")
    rule = ensure(api, "discoveryrule", {"hostid": hostid, "key_": "soc.ssh.ip.discovery"}, {
        "hostid": hostid, "name": "SSH 공격 IP 찾기 (1시간 10회 이상)", "key_": "soc.ssh.ip.discovery", "type": 18,
        "master_itemid": master, "lifetime": "1d",
        "preprocessing": [{"type": 21, "params": DISCOVER_JS, "error_handler": 0, "error_handler_params": ""}]}, "itemid")
    proto = ensure(api, "itemprototype", {"hostid": hostid, "key_": PROTO_KEY}, {
        "hostid": hostid, "ruleid": rule, "name": "SSH 인증 실패 {#IP} (1시간)", "key_": PROTO_KEY, "type": 18,
        "master_itemid": master, "value_type": 3,
        # 1시간 안에 시도가 끊긴 IP는 목록에서 빠진다: 0으로 보고 경보를 닫는다
        "preprocessing": [{"type": 12, "params": "$['{#IP}']", "error_handler": 2, "error_handler_params": "0"}]}, "itemid")
    expr = f"last(/{HOST}/{PROTO_KEY})"
    # 20회 이상이면 열고 10회 아래로 내려가야 닫는다: 경계에서 경보가 깜빡이지 않게
    ensure(api, "triggerprototype", {"description": "SEC-SSH-002 / T1110 느린 SSH 대입 {#IP} 1시간 20회 이상"}, {
        "description": "SEC-SSH-002 / T1110 느린 SSH 대입 {#IP} 1시간 20회 이상", "expression": f"{expr}>=20",
        "recovery_mode": 1, "recovery_expression": f"{expr}<10", "priority": 4}, "triggerid")
    print(f"완료: master {master}, 탐색 규칙 {rule}, 항목 원형 {proto}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
