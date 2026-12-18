from soc_agent import poll


def test_first_run_only_records_existing_alerts():
    take, dropped, st = poll.pick(["5", "3"], {}, "2026-12-16")
    assert take == [] and dropped == [] and st["seen"] == ["3", "5"] and st["count"] == 0


def test_new_alerts_oldest_first_with_per_run_cap():
    st = {"seen": ["1"], "day": "2026-12-16", "count": 0}
    take, _, st = poll.pick(["1", "9", "4", "7"], st, "2026-12-16")
    assert take == ["4", "7"] and st["count"] == 2
    take, _, st = poll.pick(["1", "9", "4", "7"], st, "2026-12-16")
    assert take == ["9"]


def test_daily_cap_drops_and_resets_next_day():
    st = {"seen": [], "day": "2026-12-16", "count": poll.PER_DAY}
    take, dropped, st = poll.pick(["11"], st, "2026-12-16")
    assert take == [] and dropped == ["11"] and "11" in st["seen"]
    take, _, st = poll.pick(["11", "12"], st, "2026-12-17")
    assert take == ["12"] and st["count"] == 1


def test_timeout_leaves_error_incident(tmp_path, monkeypatch):
    import subprocess
    from mcp_servers import zabbix_mcp
    monkeypatch.setattr(poll, "SEEN_FILE", str(tmp_path / "seen.json"))
    monkeypatch.setattr(poll, "INFLIGHT_FILE", str(tmp_path / "inflight.json"))
    (tmp_path / "seen.json").write_text('{"seen": [], "day": "2000-01-01", "count": 0}', encoding="utf-8")
    monkeypatch.setattr(zabbix_mcp, "get_active_problems", lambda **k: {"problems": [{"eventid": "5", "name": "SEC-SSH-001"}, {"eventid": "6", "name": "SEC-FIM-001"}]})
    monkeypatch.setattr(poll, "audit", lambda e: None)
    saved = []
    monkeypatch.setattr(poll, "save_incident", saved.append)

    def run(*a, **k):
        raise subprocess.TimeoutExpired(a[0], 600)
    monkeypatch.setattr(poll.subprocess, "run", run)
    assert poll.main() == 0
    assert [(i["event_id"], i["decision"]) for i in saved] == [("5", "error"), ("6", "error")]
    assert "600초" in saved[0]["message"]
