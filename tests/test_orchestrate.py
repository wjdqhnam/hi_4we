import pytest

from soc_agent import orchestrate as o

IP = "45.33.32.156"
LINE = f"Dec 15 03:01:02 web sshd[812]: Failed password for root from {IP} port 50122 ssh2"
EVIDENCE = [{"tool": "search_auth_log", "content": LINE}]
IOC = {"src_ip": IP, "target_user": "root", "port": None, "process": "sshd", "file_path": None,
       "first_seen": "Dec 15 03:01:02", "last_seen": None, "attempt_count": 11, "success_login": False}


def verdict(v="true_positive", action="block_ip", risk=3):
    return {"analysis": "-", "verdict": v, "risk_score": risk, "evidence_score": 2, "evidence": [LINE],
            "raw_explanation": "-", "confidence": "high", "need_info": [], "recommended_action": action}


def fake_ask(first=None, cross=None, plan=None):
    calls = []
    out = {"classify": {"attack_types": ["ssh_bruteforce"], "reason": "-"}, "extract": IOC,
           "verdict": first or verdict(), "cross": cross or first or verdict(),
           "respond": plan or {"analysis": "-", "action": "block_ip", "minutes": 60}}

    def ask(step, system, user, schema):
        calls.append(step)
        return dict(out[step]), {}
    return ask, calls


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    prepared = []

    async def prepare(ip, minutes, reason):
        prepared.append(ip)
        return {"action_id": "x1", "next": "approve x1"}

    def go(ask, alert=None, **kw):
        alert = alert or {"event_id": "1", "name": "SEC-SSH-001", "host": "web"}
        return o.handle(alert, EVIDENCE, ask=ask, prepare=prepare, state_file=str(tmp_path / "state.json"),
                        budget=kw.pop("budget", o.Budget(rate=1000)), save=lambda r: "mem", **kw)
    go.prepared = prepared
    return go


def test_t2_block_goes_through_cross_check_and_waits_for_human(run):
    ask, calls = fake_ask()
    inc = run(ask)
    assert calls == ["classify", "extract", "verdict", "cross", "respond"]
    assert inc["decision"] == "pending_approval" and inc["tier"] == "T2" and run.prepared == [IP]


def test_model_disagreement_stops_before_response(run):
    ask, calls = fake_ask(cross=verdict(v="unknown", action="escalate"))
    inc = run(ask)
    assert inc["decision"] == "human_review" and "respond" not in calls and run.prepared == []


def test_false_positive_is_reported_without_cross_check(run):
    ask, calls = fake_ask(first=verdict(v="false_positive", action="none", risk=1))
    inc = run(ask)
    assert inc["decision"] == "auto_report" and inc["tier"] == "T1" and "cross" not in calls


def test_t3_is_never_automated(run):
    ask, calls = fake_ask(first=verdict(action="lock_account", risk=5))
    inc = run(ask)
    assert inc["decision"] == "human_review" and inc["tier"] == "T3" and "respond" not in calls


def test_budget_stops_runaway(run):
    ask, calls = fake_ask()
    inc = run(ask, budget=o.Budget(max_calls=2, rate=1000))
    assert inc["decision"] == "budget_exceeded" and len(calls) == 2 and run.prepared == []


def test_same_alert_is_grouped(run):
    ask, calls = fake_ask()
    run(ask)
    again = run(ask, alert={"event_id": "2", "name": "SEC-SSH-001", "host": "web"})
    assert again["decision"] == "skipped_duplicate" and len(calls) == 5


def test_unnamed_alerts_are_not_grouped_together(run):
    ask, calls = fake_ask()
    run(ask, alert={"event_id": "7"})
    other = run(ask, alert={"event_id": "8"})
    assert other["decision"] != "skipped_duplicate"


def test_model_error_fails_closed(run):
    ask, calls = fake_ask()

    def broken(step, *a):
        if step == "cross":
            raise RuntimeError("cross: 출력 한도에서 잘림")
        return ask(step, *a)
    inc = run(broken)
    assert inc["decision"] == "error" and "잘림" in inc["message"] and run.prepared == []


def test_rate_limit_waits():
    now = [0.0]
    waited = []
    b = o.Budget(rate=2, clock=lambda: now[0], sleep=lambda s: waited.append(s))
    o._recent_calls.clear()
    ask = b.wrap(lambda *a: ({}, {}))
    for _ in range(3):
        ask("x", "", "", {})
    assert waited and waited[0] == 60
    o._recent_calls.clear()


def test_ip_alert_must_match_ai_target(run):
    ask, calls = fake_ask()
    inc = run(ask, alert={"event_id": "2", "name": "SEC-SSH-002 / T1110 느린 SSH 대입 92.118.39.75 1시간 20회 이상", "host": "web"})
    assert inc["decision"] == "human_review" and "92.118.39.75" in inc["message"] and "cross" not in calls and run.prepared == []
    ask, calls = fake_ask()
    inc = run(ask, alert={"event_id": "3", "name": f"SEC-SSH-002 / T1110 느린 SSH 대입 {IP} 1시간 20회 이상", "host": "web"})
    assert inc["decision"] == "pending_approval" and run.prepared == [IP]
