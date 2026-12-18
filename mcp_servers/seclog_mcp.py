import os
import re
import subprocess

from mcp_servers.common import MCPServer

from mcp_servers.common import audit, check_keyword, check_range, tail_lines, untrusted

# 읽을 수 있는 경로를 고정한다: 임의 경로 read_file 도구는 만들지 않는다 (DESIGN 3-2)
AUTH_LOG = os.environ.get("SECLOG_AUTH_LOG", "/var/log/auth.log")
WEB_LOG = os.environ.get("SECLOG_WEB_LOG", "/var/log/nginx/access.log")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}$")

mcp = MCPServer("seclog-mcp")


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    # 셸을 거치지 않고 고정된 명령 목록만 실행한다
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)


def search_file(path: str, keyword: str, max_lines: int, scan_lines: int) -> list[str]:
    check_keyword(keyword)
    check_range("max_lines", max_lines, 1, 200)
    check_range("scan_lines", scan_lines, 100, 50000)
    needle = keyword.lower()
    hits = [line for line in tail_lines(path, scan_lines) if needle in line.lower()]
    return hits[-max_lines:]


def auth_lines_with_ip(ip: str, scan_lines: int = 20000) -> list[str]:
    # 1.2.3.4 검색이 1.2.3.45에 걸리지 않도록 앞뒤 경계를 둔다
    pattern = re.compile(rf"(?<![\d.:a-fA-F]){re.escape(ip)}(?![\d.:a-fA-F])")
    return [line for line in tail_lines(AUTH_LOG, scan_lines) if pattern.search(line)]


def ip_seen_in_auth_log(ip: str) -> bool:
    # action-mcp가 차단 대상 IP의 출처를 확인할 때 쓴다 (DESIGN 11-3)
    return bool(auth_lines_with_ip(ip))


@mcp.tool(description="auth.log 최근 줄에서 keyword(부분 문자열, 대소문자 무시)를 포함한 줄 검색. 예: 'Failed password', 'sudo:', 'useradd'")
def search_auth_log(keyword: str, max_lines: int = 50, scan_lines: int = 5000) -> dict:
    lines = search_file(AUTH_LOG, keyword, max_lines, scan_lines)
    audit({"server": "seclog-mcp", "tool": "search_auth_log", "keyword": keyword, "hits": len(lines)})
    return untrusted("auth.log", lines)


@mcp.tool(description="웹 접근 로그 최근 줄에서 keyword를 포함한 줄 검색. 예: 'union select', '../', '<script'")
def search_web_log(keyword: str, max_lines: int = 50, scan_lines: int = 5000) -> dict:
    lines = search_file(WEB_LOG, keyword, max_lines, scan_lines)
    audit({"server": "seclog-mcp", "tool": "search_web_log", "keyword": keyword, "hits": len(lines)})
    return untrusted("nginx access.log", lines)


def parse_ss(output: str) -> list[dict]:
    ports = []
    for line in output.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            addr, _, port = cols[3].rpartition(":")
            ports.append({"addr": addr, "port": int(port)})
    return sorted(ports, key=lambda p: p["port"])


@mcp.tool(description="현재 열려 있는 TCP 수신 포트 목록 (ss -tlnH)")
def list_listening_ports() -> dict:
    proc = run(["ss", "-tlnH"])
    audit({"server": "seclog-mcp", "tool": "list_listening_ports"})
    return {"ports": parse_ss(proc.stdout)}


@mcp.tool(description="최근 성공한 로그인 20건 (last -n 20 -w)")
def list_recent_logins() -> dict:
    proc = run(["last", "-n", "20", "-w"])
    audit({"server": "seclog-mcp", "tool": "list_recent_logins"})
    return untrusted("last", [line for line in proc.stdout.splitlines() if line.strip()])


@mcp.tool(description="설치된 패키지 버전 조회 (최대 20개). 취약 버전 대조용")
def get_package_versions(names: list[str]) -> dict:
    if not (1 <= len(names) <= 20) or not all(PACKAGE_RE.match(n) for n in names):
        raise ValueError("패키지 이름은 1~20개, 소문자 · 숫자 · . + - 만 허용합니다")
    proc = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n", *names])
    found = dict(line.split("\t", 1) for line in proc.stdout.splitlines() if "\t" in line)
    audit({"server": "seclog-mcp", "tool": "get_package_versions", "names": names})
    return {"versions": {n: found.get(n) for n in names}}


if __name__ == "__main__":
    mcp.run()
