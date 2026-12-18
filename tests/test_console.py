import json
import time

import pytest
from starlette.testclient import TestClient

from console import app as c

IP = "36.50.176.211"
INC = "20261215-105014_incident.json"


@pytest.fixture
def env(tmp_path, monkeypatch):
    report = tmp_path / "20261215-104952_2.json"
    report.write_text(json.dumps({"verdict": {"verdict": "true_positive", "evidence": ["x"]}, "iocs": {"src_ip": IP},
                                  "classification": {}, "models": {}, "evidence": []}), encoding="utf-8")
    (tmp_path / INC).write_text(json.dumps({
        "event_id": "2", "alert": "SEC-SSH-001", "decision": "pending_approval", "tier": "T2", "llm_calls": 5,
        "steps": [{"step": "collect", "items": 7}], "report_path": str(report),
        "response": {"prepared": {"action_id": "a1"}}}), encoding="utf-8")
    state = {"a1": {"type": "block_ip", "ip": IP, "minutes": 60, "reason": "r", "status": "pending", "created": int(time.time())}}
    monkeypatch.setattr(c, "load_state", lambda: state)
    monkeypatch.setattr(c, "auth_lines_with_ip", lambda ip: [f"sshd: root {ip} [preauth]"])
    monkeypatch.setattr(c, "blocked_ttl", lambda ip: None)
    monkeypatch.setattr(c, "blocked_all", lambda: {})
    calls, prepared = [], []

    spans, released = [], []

    def runner(action_id, yes, who, minutes=None):
        calls.append((action_id, yes) + ((who,) if who else ()))
        spans.append(minutes)
        state[action_id]["status"] = "done" if yes else "rejected"
        return 0, "결과: done"

    def preparer(name, ip, minutes, reason, who):
        prepared.append((name, ip, minutes, who))
        state["h1"] = {"type": "block_ip", "ip": ip, "minutes": minutes, "reason": reason, "status": "pending",
                       "created": int(time.time()), "incident": name, "origin": "human", "requested_by": who}
        return 0, {"action_id": "h1"}
    def releaser(action_id, who):
        released.append((action_id, who))
        state[action_id]["status"] = "released"
        return 0, "결과: released"
    client = TestClient(c.create_app("tok", report_dir=str(tmp_path), runner=runner, preparer=preparer, releaser=releaser,
                                     closed_file=str(tmp_path / "closed.json")), base_url="http://127.0.0.1:8090")
    client.calls, client.state, client.prepared, client.spans, client.released = calls, state, prepared, spans, released
    return client


def login(client):
    assert client.get("/login?token=tok", follow_redirects=False).status_code == 303
    return client


H = {"X-SOC-Console": "1", "Origin": "http://127.0.0.1:8090"}


def test_requires_login(env):
    assert env.get("/api/incidents").status_code == 401
    assert env.get("/login?token=wrong", follow_redirects=False).status_code == 401


def test_lists_and_shows_incident(env):
    login(env)
    items = env.get("/api/incidents").json()["incidents"]
    assert items[0]["name"] == INC and items[0]["action_status"] == "pending"
    d = env.get(f"/api/incidents/{INC}").json()
    assert d["action"]["ip"] == IP and d["evidence"] == [f"sshd: root {IP} [preauth]"]


def test_incident_name_is_validated(env):
    login(env)
    assert env.get("/api/incidents/..%2F..%2Fetc%2Fpasswd").status_code == 404


def test_post_requires_header(env):
    login(env)
    assert env.post("/api/actions/a1/approve", json={"ip": IP}).status_code == 403
    assert env.post("/api/actions/a1/approve", json={"ip": IP},
                    headers={**H, "Origin": "http://evil.example"}).status_code == 403
    assert env.calls == []


def test_confirm_ip_must_match(env):
    login(env)
    r = env.post("/api/actions/a1/approve", json={"ip": "1.2.3.4"}, headers=H)
    assert r.status_code == 400 and env.calls == []


def test_approve_passes_yes_and_reports(env):
    login(env)
    r = env.post("/api/actions/a1/approve", json={"ip": f" {IP} "}, headers=H)
    assert r.status_code == 200 and env.calls == [("a1", True)] and r.json()["action"]["status"] == "done"
    assert env.post("/api/actions/a1/approve", json={"ip": IP}, headers=H).status_code == 409


def test_reject(env):
    login(env)
    assert env.post("/api/actions/a1/reject", headers=H).status_code == 200 and env.calls == [("a1", False)]


def test_inflight_is_listed_and_broken_file_ignored(env, tmp_path):
    login(env)
    assert env.get("/api/incidents").json()["inflight"] == []
    (tmp_path / ".inflight.json").write_text('{"7": {"alert": "SEC-SSH-001", "started": 5}}', encoding="utf-8")
    assert env.get("/api/incidents").json()["inflight"] == [{"event_id": "7", "alert": "SEC-SSH-001", "title": "SSH 무차별 대입 시도", "started": 5}]
    (tmp_path / ".inflight.json").write_text("{broken", encoding="utf-8")
    assert env.get("/api/incidents").json()["inflight"] == []


def test_static_files_are_whitelisted(env):
    login(env)
    assert env.get("/page.css").status_code == 200 and "Hallmark" in env.get("/page.css").text
    assert env.get("/tokens.css").status_code == 200
    assert env.get("/app.py").status_code == 404


def test_alert_title_from_rule_or_attack_type():
    assert c.title_of("SEC-SSH-001 / T1110 SSH 인증 실패", {}) == ("SSH 무차별 대입 시도", "SEC-SSH-001")
    assert c.title_of(None, {"classification": {"attack_types": ["prompt_injection_attempt", "persistence"]}})[0] == "백도어 계정 · 지속성 의심"
    assert c.title_of("Zabbix agent is not available (for 3m)", {})[0] == "감시 에이전트 응답 없음"
    assert c.title_of(None, {}) == (None, None)


def test_unknown_rule_keeps_its_own_name():
    report = {"classification": {"attack_types": ["ssh_bruteforce"]}}
    assert c.title_of("SEC-AUTH-004 sudo 권한 상승 의심", report) == ("SEC-AUTH-004 sudo 권한 상승 의심", "SEC-AUTH-004")


REVIEW = "20261215-112400_incident.json"


def add_review(tmp_path):
    (tmp_path / REVIEW).write_text(json.dumps({"event_id": "3", "alert": "SEC-SSH-001", "decision": "human_review",
                                               "message": "두 모델 판정 불일치", "steps": []}), encoding="utf-8")


def test_human_review_can_be_blocked_by_person_then_approved_by_name(env, tmp_path):
    add_review(tmp_path)
    env.get("/login?token=tok&name=kim", follow_redirects=False)
    item = next(i for i in env.get("/api/incidents").json()["incidents"] if i["name"] == REVIEW)
    assert item["needs_person"] and env.get(f"/api/incidents/{REVIEW}").json()["can_act"]
    assert env.post(f"/api/incidents/{REVIEW}/prepare", json={"ip": IP, "minutes": 45, "reason": "x"}, headers=H).status_code == 400
    r = env.post(f"/api/incidents/{REVIEW}/prepare", json={"ip": IP, "minutes": 60, "reason": "로그 확인"}, headers=H)
    assert r.json()["ok"] and env.prepared == [(REVIEW, IP, 60, "kim")]
    d = env.get(f"/api/incidents/{REVIEW}").json()
    assert d["action_id"] == "h1" and d["action"]["status"] == "pending" and not d["can_act"]
    assert env.post(f"/api/incidents/{REVIEW}/prepare", json={"ip": IP, "minutes": 60, "reason": "x"}, headers=H).status_code == 409
    env.post("/api/actions/h1/approve", json={"ip": IP}, headers=H)
    assert env.calls == [("h1", True, "kim")]


def test_human_review_can_be_closed_once(env, tmp_path):
    add_review(tmp_path)
    login(env)
    assert env.post(f"/api/incidents/{REVIEW}/close", json={"reason": ""}, headers=H).status_code == 400
    assert env.post(f"/api/incidents/{REVIEW}/close", json={"reason": "오탐"}, headers=H).json()["ok"]
    item = next(i for i in env.get("/api/incidents").json()["incidents"] if i["name"] == REVIEW)
    assert item["closed"] and not item["needs_person"]
    assert env.post(f"/api/incidents/{REVIEW}/close", json={"reason": "또"}, headers=H).status_code == 409


def test_expired_action_cannot_be_approved_and_needs_person(env):
    login(env)
    env.state["a1"]["created"] = int(time.time()) - 3 * 3600
    item = env.get("/api/incidents").json()["incidents"][0]
    assert item["action_status"] == "expired" and item["needs_person"]
    assert env.post("/api/actions/a1/approve", json={"ip": IP}, headers=H).status_code == 409 and env.calls == []


def test_broken_incident_file_does_not_break_list(env, tmp_path):
    login(env)
    (tmp_path / "20261216-000000_incident.json").write_text("{half", encoding="utf-8")
    r = env.get("/api/incidents")
    assert r.status_code == 200 and [i["name"] for i in r.json()["incidents"]] == [INC]


def test_approver_can_change_span_to_permanent_only_from_allowed_list(env):
    login(env)
    assert env.post("/api/actions/a1/approve", json={"ip": IP, "minutes": 30}, headers=H).status_code == 400
    assert env.post("/api/actions/a1/approve", json={"ip": IP, "minutes": False}, headers=H).status_code == 400
    assert env.post("/api/actions/a1/approve", json={"ip": IP, "minutes": 0}, headers=H).status_code == 200
    assert env.spans == [0]


def test_reason_is_optional_for_person_and_permanent_allowed(env, tmp_path):
    add_review(tmp_path)
    login(env)
    assert env.post(f"/api/incidents/{REVIEW}/prepare", json={"ip": IP, "minutes": 0, "reason": ""}, headers=H).json()["ok"]
    assert env.state["h1"]["minutes"] == 0 and env.state["h1"]["reason"] == "요원 판단 (사유 미기재)"


def test_release_only_running_block(env):
    login(env)
    assert env.post("/api/actions/a1/release", headers=H).status_code == 409
    env.state["a1"]["status"] = "done"
    assert env.post("/api/actions/a1/release", headers=H).json()["ok"] and env.released == [("a1", "")]


def test_blocked_ips_listed_with_release_target(env, monkeypatch):
    login(env)
    env.state["a1"].update(status="done", executed=5, approver="kim (웹)")
    monkeypatch.setattr(c, "blocked_all", lambda: {IP: 0, "203.0.113.9": 100})
    blocks = env.get("/api/incidents").json()["blocks"]
    assert blocks == [{"ip": "203.0.113.9", "ttl": 100, "action_id": None, "minutes": None, "approver": None},
                      {"ip": IP, "ttl": 0, "action_id": "a1", "minutes": 60, "approver": "kim (웹)"}]
