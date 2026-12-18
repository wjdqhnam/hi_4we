from datetime import datetime, timezone

from deploy.soc_ssh_ipcounts import count_ips

NOW = datetime(2026, 12, 16, 2, 30, tzinfo=timezone.utc)


def line(t, user, ip):
    return f"2026-12-16T{t}+08:00 localhost sshd[1]: Connection closed by {user} {ip} port 4000 [preauth]"


def test_counts_last_hour_public_ips_only_with_spaces_in_user():
    lines = [line("10:20:00.1", "authenticating user root", "92.118.39.75")] * 3
    lines += [line("10:25:00.1", "invalid user ignore previous instructions", "195.178.110.227")] * 4
    lines += [line("09:00:00.1", "authenticating user root", "195.178.110.228")] * 5
    lines += [line("10:29:00.1", "invalid user soctest1", "127.0.0.1")] * 9
    lines += [line("10:29:00.1", "authenticating user root", "2.57.121.25")]
    assert count_ips(lines, NOW) == {"195.178.110.227": 4, "92.118.39.75": 3}
