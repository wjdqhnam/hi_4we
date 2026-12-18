import glob
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import urlparse

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_servers.action_mcp import ACTION_TTL_SEC, IPSET_NAME, ipset_cmd, load_state
from mcp_servers.seclog_mcp import auth_lines_with_ip

# 관제 요원용 승인 화면: 보여 주기만 하고, 승인은 기존 approve.py를 그대로 탄다 (docs/superpowers/specs/2026-12-15-soc-console-design.md)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.environ.get("SOC_REPORT_DIR", os.path.join(ROOT, "reports"))
TOKEN_FILE = os.environ.get("SOC_CONSOLE_TOKEN_FILE", "/var/lib/soc-web/token")
APPROVE_CMD = "/usr/local/sbin/soc-approve"
PREPARE_CMD = "/usr/local/sbin/soc-prepare"
# 조치 없이 닫은 사건: 웹 계정만 쓰는 파일 (사건 기록은 Agent 계정 소유라 웹이 고치지 않는다)
CLOSED_FILE = os.environ.get("SOC_CONSOLE_CLOSED_FILE", "/var/lib/soc-web/closed.json")
COOKIE = "soc_console"
WHO_COOKIE = "soc_who"
WHO_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# 실행안 없이 끝났지만 사람이 판단해야 하는 결론
NEEDS_PERSON = {"human_review", "error", "budget_exceeded"}
# 사람이 고르는 차단 기간: 1시간 · 24시간 · 영구(0)
BLOCK_MINUTES = (60, 1440, 0)
RELEASE_CMD = "/usr/local/sbin/soc-release"
# 화면 파일은 이 목록만 내준다: 경로를 파일 이름으로 그대로 쓰지 않는다
STATIC = {"/page.js": "page.js", "/page.css": "page.css", "/tokens.css": "tokens.css", "/base.css": "base.css"}
NAME_RE = re.compile(r"^\d{8}-\d{6}_incident\.json$")
CSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


# 화면에 띄울 경보 이름: Zabbix 규칙 원문은 길어서 규칙 번호마다 미리 정한 이름을 쓴다
ALERT_NAMES = json.load(open(os.path.join(HERE, "alert_names.json"), encoding="utf-8"))
RULE_RE = re.compile(r"^(SEC-[A-Z]+-\d+)")


def title_of(alert: str | None, report: dict) -> tuple[str | None, str | None]:
    # 반환: (화면 이름, 규칙 번호). 경보 이름 자체가 없는 옛 기록만 AI가 분류한 공격 유형으로 정한다
    name = alert or (report.get("alert") or {}).get("name") or ""
    m = RULE_RE.match(name)
    if m and m.group(1) in ALERT_NAMES["rules"]:
        return ALERT_NAMES["rules"][m.group(1)], m.group(1)
    for key, title in ALERT_NAMES["rules"].items():
        if key in name:
            return title, None
    # 이름표에 없는 규칙은 원문 그대로: 공격 유형으로 추측하면 다른 경보 이름이 붙는다
    if name:
        return name, (m.group(1) if m else None)
    for t in (report.get("classification") or {}).get("attack_types") or []:
        if t in ALERT_NAMES["attack_types"] and t != "prompt_injection_attempt":
            return ALERT_NAMES["attack_types"][t], None
    return None, None


def blocked_all() -> dict[str, int]:
    # 지금 차단 중인 IP와 남은 초(0 = 영구). ipset list의 "IP timeout N" 줄
    out = ipset_cmd("list", IPSET_NAME).stdout
    return {m.group(1): int(m.group(2)) for m in re.finditer(r"^(\S+) timeout (\d+)$", out, re.M)}


def blocked_ttl(ip: str) -> int | None:
    return blocked_all().get(ip)


def run_approve(action_id: str, yes: bool, who: str, minutes: int | None = None) -> tuple[int, str]:
    # 웹은 버튼일 뿐: 검증 · 실행은 approve.py. sudo python -m 을 직접 허용하면 현재 폴더 코드가 root로 돌 수 있어 root 소유 래퍼만 허용
    res = subprocess.run(["sudo", "-n", APPROVE_CMD, action_id, who or "web", *([str(minutes)] if minutes is not None else [])],
                         input="yes\n" if yes else "no\n", capture_output=True, text=True, timeout=60, cwd=ROOT)
    return res.returncode, (res.stdout + res.stderr)[-2000:]


def run_release(action_id: str, who: str) -> tuple[int, str]:
    res = subprocess.run(["sudo", "-n", RELEASE_CMD, action_id, who or "web"], capture_output=True, text=True, timeout=60)
    return res.returncode, (res.stdout + res.stderr)[-2000:]


def run_prepare(name: str, ip: str, minutes: int, reason: str, who: str) -> tuple[int, dict]:
    # 실행안 파일은 Agent 계정 소유: 그 계정 권한으로 도는 래퍼 하나만 허용 (같은 검사를 Agent와 똑같이 탄다)
    res = subprocess.run(["sudo", "-n", "-u", "soc-agent", PREPARE_CMD, name, ip, str(minutes), who or "web"],
                         input=reason, capture_output=True, text=True, timeout=60)
    try:
        return res.returncode, json.loads(res.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return 1, {"error": (res.stderr or res.stdout or "실행안을 만들지 못했습니다")[-300:]}


def effective_status(action: dict | None) -> str | None:
    # 유효기간이 지난 대기 실행안은 화면에서 만료로 보여 준다 (실행도 approve.py가 거부)
    if not action:
        return None
    if action.get("status") == "pending" and time.time() - action.get("created", 0) > ACTION_TTL_SEC:
        return "expired"
    return action.get("status")


def ip_candidates(report: dict) -> list[str]:
    # 보고서 증거에 나온 공인 IP만 후보로 보여 준다. 보호 대역 검사는 실행안을 만들 때 Agent 계정이 다시 한다
    found = [(report.get("iocs") or {}).get("src_ip") or ""] + IPV4_RE.findall(json.dumps(report.get("evidence") or [], ensure_ascii=False))
    out = []
    for ip in found:
        try:
            if ipaddress.ip_address(ip).is_global and ip not in out:
                out.append(ip)
        except ValueError:
            pass
    return out[:5]


def read_json(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def create_app(token: str, report_dir: str = REPORT_DIR, runner=run_approve, preparer=run_prepare, releaser=run_release, closed_file: str = CLOSED_FILE) -> Starlette:
    def authed(req: Request) -> bool:
        return hmac.compare_digest(req.cookies.get(COOKIE, ""), token)

    def same_origin_post(req: Request) -> bool:
        # 다른 사이트는 쿠키는 실어 보낼 수 있어도 사용자 정의 헤더는 못 붙인다 (CSRF 방지)
        origin = req.headers.get("origin")
        return req.headers.get("x-soc-console") == "1" and (origin is None or urlparse(origin).netloc == req.headers.get("host"))

    def guard(handler, post=False):
        async def wrapped(req: Request):
            if not authed(req):
                return JSONResponse({"error": "로그인 필요"}, 401)
            if post and not same_origin_post(req):
                return JSONResponse({"error": "허용되지 않은 요청"}, 403)
            resp = await handler(req)
            resp.headers["Cache-Control"] = "no-store"
            return resp
        return wrapped

    def incident_path(name: str) -> str | None:
        return os.path.join(report_dir, name) if NAME_RE.match(name) and os.path.isfile(os.path.join(report_dir, name)) else None

    def who(req: Request) -> str:
        w = req.cookies.get(WHO_COOKIE, "")
        return w if WHO_RE.match(w) else ""

    def closed() -> dict:
        try:
            return read_json(closed_file)
        except (OSError, ValueError):
            return {}

    def action_id_of(inc: dict, name: str, state: dict) -> str | None:
        # Agent가 만든 실행안은 사건 기록에, 요원이 만든 실행안은 실행안 쪽에 사건 이름이 있다
        # 만료 · 실패 뒤 요원이 다시 만든 실행안이 있으면 가장 최근 것을 쓴다
        aid = ((inc.get("response") or {}).get("prepared") or {}).get("action_id")
        mine = [(a.get("created", 0), k) for k, a in state.items() if a.get("incident") == name]
        if aid:
            mine.append(((state.get(aid) or {}).get("created", 0), aid))
        return max(mine)[1] if mine else None

    def can_act(inc: dict, act: dict | None, shut: bool) -> bool:
        # 사람이 할 일이 남은 사건: 실행안 없이 사람에게 넘어왔거나, 실행안이 만료 · 실패했다
        return not shut and (effective_status(act) in ("expired", "failed") or (not act and inc.get("decision") in NEEDS_PERSON))

    def report_of(inc: dict) -> dict:
        # 사건 기록이 가리키는 보고서는 보고서 폴더 안의 파일만 읽는다
        rp = os.path.realpath(inc.get("report_path") or "")
        return read_json(rp) if rp.startswith(os.path.realpath(report_dir) + os.sep) and os.path.isfile(rp) else {}

    async def login(req: Request):
        if not hmac.compare_digest(req.query_params.get("token", ""), token):
            return JSONResponse({"error": "토큰이 맞지 않습니다"}, 401)
        resp = RedirectResponse("/", 303)
        resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/")
        # 승인 기록에 남길 요원 이름 (토큰은 공용이라 이름이 없으면 누가 승인했는지 모른다)
        name = req.query_params.get("name", "")
        if WHO_RE.match(name):
            resp.set_cookie(WHO_COOKIE, name, httponly=True, samesite="strict", path="/")
        return resp

    async def page(req: Request):
        if not authed(req):
            return Response("로그인 필요: 서버에서 sudo cat " + TOKEN_FILE + " 로 토큰을 읽고 /login?token=... 로 접속", 401, media_type="text/plain; charset=utf-8")
        name = STATIC.get(req.url.path, "page.html")
        return FileResponse(os.path.join(HERE, name), headers={"Content-Security-Policy": CSP, "Cache-Control": "no-store"})

    async def incidents(req: Request):
        state, shut = load_state(), closed()
        items = []
        # shortcut: 최근 200건만 읽음, 그보다 오래된 사건을 찾아야 하면 페이지 나누기 추가
        for path in sorted(glob.glob(os.path.join(report_dir, "*_incident.json")), reverse=True)[:200]:
            name = os.path.basename(path)
            # 쓰는 중이거나 깨진 파일 하나 때문에 목록 전체가 멈추지 않게 건너뛴다
            try:
                inc = read_json(path)
                title, code = title_of(inc.get("alert"), report_of(inc))
            except (OSError, ValueError, AttributeError):
                continue
            aid = action_id_of(inc, name, state)
            act = state.get(aid) if aid else None
            items.append({"name": name, "event_id": inc.get("event_id"), "alert": inc.get("alert"), "title": title, "code": code,
                          "decision": inc.get("decision"), "tier": inc.get("tier"), "action_id": aid,
                          "action_status": effective_status(act), "action_created": (act or {}).get("created"),
                          "closed": name in shut, "needs_person": can_act(inc, act, name in shut)})
        # 보고서가 없는 기록(중복 묶음 등)은 같은 경보 번호의 다른 기록에서 이름을 빌린다
        known = {i["event_id"]: (i["title"], i["code"]) for i in reversed(items) if i["title"]}
        for i in items:
            if not i["title"] and i["event_id"] in known:
                i["title"], i["code"] = known[i["event_id"]]
        # 처리 중 표시는 Agent 계정이 쓰는 파일: 깨졌거나 없으면 빈 목록
        try:
            inflight = [{"event_id": str(k), "alert": str((v or {}).get("alert") or ""), "title": title_of(str((v or {}).get("alert") or ""), {})[0],
                         "started": int((v or {}).get("started") or 0)}
                        for k, v in read_json(os.path.join(report_dir, ".inflight.json")).items()]
        except (OSError, ValueError, AttributeError, TypeError):
            inflight = []
        # 차단 중인 IP: 방화벽이 기준, 실행 기록이 있으면 해제 버튼을 붙인다
        by_ip = {}
        for aid, a in sorted(state.items(), key=lambda kv: kv[1].get("executed", 0)):
            if a.get("status") == "done":
                by_ip[a.get("ip")] = (aid, a)
        try:
            live = blocked_all()
        except (OSError, subprocess.SubprocessError):
            live = {}
        blocks = [{"ip": ip, "ttl": ttl, "action_id": by_ip.get(ip, (None, {}))[0], "minutes": by_ip.get(ip, (None, {}))[1].get("minutes"),
                   "approver": by_ip.get(ip, (None, {}))[1].get("approver")} for ip, ttl in sorted(live.items())]
        return JSONResponse({"incidents": items, "inflight": inflight, "blocks": blocks})

    async def incident(req: Request):
        path = incident_path(req.path_params["name"])
        if not path:
            return JSONResponse({"error": "없는 사건"}, 404)
        name = req.path_params["name"]
        inc = read_json(path)
        report = report_of(inc)
        candidates = ip_candidates(report)
        report.pop("evidence", None)
        title, code = title_of(inc.get("alert"), report)
        aid = action_id_of(inc, name, load_state())
        action = load_state().get(aid) if aid else None
        if action:
            action = {**action, "status": effective_status(action)}
        ip = (action or {}).get("ip")
        shut = closed().get(name)
        return JSONResponse({"incident": inc, "report": report, "title": title, "code": code, "action_id": aid, "action": action,
                             "evidence": auth_lines_with_ip(ip)[-10:] if ip else [],
                             "blocked_ttl": blocked_ttl(ip) if ip else None, "who": who(req), "closed": shut,
                             "can_act": can_act(inc, action, bool(shut)),
                             "candidates": candidates, "minutes": BLOCK_MINUTES})

    async def prepare(req: Request):
        name = req.path_params["name"]
        path = incident_path(name)
        if not path:
            return JSONResponse({"error": "없는 사건"}, 404)
        state = load_state()
        aid = action_id_of(read_json(path), name, state)
        if not can_act(read_json(path), state.get(aid) if aid else None, name in closed()):
            return JSONResponse({"error": "이미 실행안이 있거나 종결한 사건입니다"}, 409)
        body = await req.json()
        ip, minutes, reason = str(body.get("ip", "")).strip(), body.get("minutes"), str(body.get("reason", "")).strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return JSONResponse({"error": "IP 형식이 아닙니다"}, 400)
        # JSON false도 0과 같다고 보는 일을 막는다
        if type(minutes) is not int or minutes not in BLOCK_MINUTES:
            return JSONResponse({"error": "차단 기간을 골라야 합니다"}, 400)
        # 사유는 선택: 비우면 요원 판단으로만 남긴다
        reason = reason or "요원 판단 (사유 미기재)"
        rc, out = preparer(name, ip, minutes, reason, who(req))
        return JSONResponse({"ok": rc == 0, **out}, 200 if rc == 0 else 400)

    async def close(req: Request):
        name = req.path_params["name"]
        path = incident_path(name)
        if not path:
            return JSONResponse({"error": "없는 사건"}, 404)
        reason = str((await req.json()).get("reason", "")).strip()[:300]
        if not reason:
            return JSONResponse({"error": "종결 사유를 적어야 합니다"}, 400)
        shut, state = closed(), load_state()
        aid = action_id_of(read_json(path), name, state)
        if not can_act(read_json(path), state.get(aid) if aid else None, name in shut):
            return JSONResponse({"error": "이미 실행안이 있거나 종결한 사건입니다"}, 409)
        shut[name] = {"by": who(req) or "web", "at": int(time.time()), "reason": reason}
        with open(closed_file + ".tmp", "w", encoding="utf-8") as f:
            json.dump(shut, f, ensure_ascii=False)
        os.replace(closed_file + ".tmp", closed_file)
        return JSONResponse({"ok": True})

    async def decide(req: Request):
        aid, approve = req.path_params["aid"], req.url.path.endswith("/approve")
        action = load_state().get(aid)
        if not action or effective_status(action) != "pending":
            if effective_status(action) == "expired":
                return JSONResponse({"error": f"승인 유효기간({ACTION_TTL_SEC // 3600}시간)이 지났습니다. 로그를 다시 보고 새 실행안을 만드세요."}, 409)
            return JSONResponse({"error": "승인 대기 중인 실행안이 아닙니다"}, 409)
        minutes = None
        if approve:
            # 버튼 한 번 승인: 화면에 보이는 대상 IP를 그대로 보내 다른 실행안을 승인하는 실수만 막는다
            body = await req.json()
            if str(body.get("ip", "")).strip() != action["ip"]:
                return JSONResponse({"error": "화면의 IP와 실행안의 IP가 다릅니다. 새로고침 뒤 다시 확인하세요."}, 400)
            minutes = body.get("minutes", action["minutes"])
            if type(minutes) is not int or (minutes != action["minutes"] and minutes not in BLOCK_MINUTES):
                return JSONResponse({"error": "고를 수 없는 차단 기간입니다"}, 400)
        rc, out = runner(aid, approve, who(req), minutes)
        return JSONResponse({"ok": rc == 0, "output": out, "action": load_state().get(aid)})

    async def release(req: Request):
        aid = req.path_params["aid"]
        action = load_state().get(aid)
        if not action or action.get("status") != "done":
            return JSONResponse({"error": "실행된 차단이 아닙니다"}, 409)
        rc, out = releaser(aid, who(req))
        return JSONResponse({"ok": rc == 0, "output": out, "action": load_state().get(aid)})

    return Starlette(routes=[
        Route("/login", login),
        Route("/", page),
        *[Route(path, page) for path in STATIC],
        Route("/api/incidents", guard(incidents)),
        Route("/api/incidents/{name}", guard(incident)),
        Route("/api/incidents/{name}/prepare", guard(prepare, post=True), methods=["POST"]),
        Route("/api/incidents/{name}/close", guard(close, post=True), methods=["POST"]),
        Route("/api/actions/{aid}/approve", guard(decide, post=True), methods=["POST"]),
        Route("/api/actions/{aid}/reject", guard(decide, post=True), methods=["POST"]),
        Route("/api/actions/{aid}/release", guard(release, post=True), methods=["POST"]),
    ])


def main() -> int:
    import uvicorn
    token = secrets.token_urlsafe(24)
    # 토큰은 화면 · journal에 남기지 않고 soc-web만 읽는 파일에 둔다 (Agent 계정은 adm 그룹이라 journal을 읽을 수 있다)
    os.makedirs(os.path.dirname(TOKEN_FILE), exist_ok=True)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")
    print(f"SOC Console: http://127.0.0.1:8090  토큰 파일: {TOKEN_FILE}")
    # access_log를 끈다: /login?token=... 주소가 로그에 남지 않게
    uvicorn.run(create_app(token), host="127.0.0.1", port=8090, access_log=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
