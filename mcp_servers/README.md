# MCP 서버 3종 — 설치 · 실행 안내

설계 문서 `DESIGN.md` 3장(MCP 서버 설계)과 11-1장(조사 기반 변경)을 구현한 코드입니다.

| 서버 | 파일 | 권한 | 도구 |
|---|---|---|---|
| zabbix-mcp | `zabbix_mcp.py` | 읽기 전용 | `get_active_problems`, `get_event_detail`, `get_item_history`, `get_host_status` |
| seclog-mcp | `seclog_mcp.py` | 읽기 전용 | `search_auth_log`, `search_web_log`, `list_listening_ports`, `list_recent_logins`, `get_package_versions` |
| action-mcp | `action_mcp.py` | 실행안만 작성 | `prepare_block_ip`, `list_actions`, `check_blocked_ip` |
| (사람용 CLI) | `approve.py` | root | 실행안을 사람이 보고 승인 → ipset 차단 |

**AI는 차단을 실행할 수 없습니다.** `prepare_block_ip`는 실행안만 저장하고, 실제 차단은 운영자가 서버에서 `approve.py`를 실행해 `yes`를 입력해야 일어납니다. 실행 도구는 MCP로 노출하지 않습니다.

## 들어간 보안 장치

| 장치 | 위치 |
|---|---|
| Zabbix는 `.get` 메서드만 호출 · 범용 API 도구 없음 | `zabbix_mcp.call` |
| history 조회는 보안 item key 접두어만 허용 | `ALLOWED_ITEM_KEY_PREFIXES` |
| 로그 원문은 `UNTRUSTED DATA` 표시와 함께 반환 · 비밀번호 해시 · 토큰 마스킹 · 길이 상한 | `common.untrusted`, `common.mask` |
| 임의 경로 읽기 · 임의 명령 실행 도구 없음, 셸 미사용(`shell=False`) | `seclog_mcp` |
| 검색은 정규식이 아닌 부분 문자열 (ReDoS 방지) | `common.check_keyword` |
| 사설 · 루프백 · 예약 · 보호 대역 IP 차단 거부 (자기 차단 방지) | `action_mcp.check_blockable_ip` |
| auth.log에 실제로 나온 IP만 차단 가능 (LLM이 지어낸 IP 거부) | `prepare_block_ip` |
| 차단은 TTL 필수 (최대 1440분), 커널 ipset이 자동 만료 | `execute` |
| 차단 후 `ipset test`로 실제 적용 여부 검증 | `execute`, `check_blocked_ip` |
| 승인 화면은 AI 사유가 아닌 auth.log 원문을 근거로 표시, 터미널 제어문자 제거 | `approve.py` |
| 모든 도구 호출 · 승인 · 거절을 JSONL 감사 로그에 기록 | `common.audit` |

## 1. 서버 준비 (Ubuntu, 발급받은 서버에서)

1절과 3절은 `sudo bash deploy/install_agent.sh <코드.tar.gz> <.env>` 한 번으로 끝난다. 이 스크립트로 2026-12-15 실제 서버에 설치했다. 아래는 스크립트가 하는 일이다.

```bash
# 전용 계정: 로그 읽기를 위해 adm 그룹만 추가 (root 아님)
sudo useradd -r -m -s /usr/sbin/nologin soc-agent
sudo usermod -aG adm soc-agent

# 상태 · 감사 로그 폴더
sudo install -d -o soc-agent -g soc-agent /var/lib/soc-agent /var/log/soc-agent

# 차단용 ipset (timeout 지원) + iptables 규칙 1개
sudo apt install -y ipset
sudo ipset create soc_block hash:ip timeout 0 -exist
sudo iptables -I INPUT -m set --match-set soc_block src -j DROP
# 재부팅 후에도 유지하려면 ipset-persistent / netfilter-persistent 사용

# soc-agent 계정은 차단 "확인"만 sudo로 가능 (추가 · 삭제 불가)
echo 'soc-agent ALL=(root) NOPASSWD: /usr/sbin/ipset test soc_block *' | sudo tee /etc/sudoers.d/soc-agent
sudo chmod 440 /etc/sudoers.d/soc-agent
```

## 2. Zabbix 설치 · 보안 감시 설정 · 읽기 전용 API 토큰

```bash
# 서버에서: Zabbix 8.0 (PostgreSQL · nginx 127.0.0.1:8080 · Agent 2) 설치
sudo bash deploy/install_zabbix.sh
```

```powershell
# 운영자 PC에서: 터널을 연 뒤 웹(http://localhost:8080)에서 Admin 비밀번호를 먼저 바꾼다
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 <서버>
# 보안 item · trigger, 읽기 전용 역할 · 사용자 · 토큰 생성 → .env의 ZABBIX_URL · ZABBIX_TOKEN 갱신
.venv\Scripts\python deploy\configure_zabbix.py --url http://127.0.0.1:8080/api_jsonrpc.php
```

`configure_zabbix.py`가 만드는 것:

| 종류 | 이름 | 내용 |
|---|---|---|
| trigger | SEC-SSH-001 | 인증 전에 끊긴 SSH 연결이 5분에 10회 초과 (비밀번호 로그인을 끈 서버 기준) |
| trigger | SEC-FIM-001 | `/etc/ssh/sshd_config` sha256 체크섬 변경 |
| 역할 | soc-readonly | User 타입, API는 `problem.get` · `event.get` · `item.get` · `history.get` · `host.get`만 허용 |
| 토큰 | soc-agent | `soc-readonly` 사용자 토큰, 기본 30일 만료. 화면에 출력하지 않고 `.env`에만 기록 |

Agent 중지 · 서버 재시작 감시는 기본 연결된 템플릿 `Linux by Zabbix agent`("Zabbix agent is not available", "has been restarted")와 `Zabbix server health`가 이미 한다. 그래서 따로 만들지 않는다.

> **Zabbix 8.0 주의**: 역할의 `api.access` 기본값이 꺼짐으로 바뀌었고, 허용 목록이 비어 있으면 모든 API가 거부된다. 그래서 역할을 만들 때 API 접근을 켜고 허용 메서드를 명시한다. 스크립트는 마지막에 토큰으로 조회가 되는지, `host.update`가 거부되는지 확인한다.

## 3. 설치 · 환경 변수

```bash
cd /opt/zabbix-mcp-security-agent
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env   # 값 채우기, 권한 600, 커밋 금지
```

## 4. 실행 · Agent에 연결

stdio 방식이라 Agent(클라이언트)가 서버 프로세스를 직접 띄웁니다. 예: Claude Code / LangChain MCP 어댑터 설정

```json
{
  "mcpServers": {
    "zabbix": {"command": "/opt/zabbix-mcp-security-agent/.venv/bin/python", "args": ["-m", "mcp_servers.zabbix_mcp"], "cwd": "/opt/zabbix-mcp-security-agent"},
    "seclog": {"command": "/opt/zabbix-mcp-security-agent/.venv/bin/python", "args": ["-m", "mcp_servers.seclog_mcp"], "cwd": "/opt/zabbix-mcp-security-agent"},
    "action": {"command": "/opt/zabbix-mcp-security-agent/.venv/bin/python", "args": ["-m", "mcp_servers.action_mcp"], "cwd": "/opt/zabbix-mcp-security-agent"}
  }
}
```

- 보안관제 Agent에는 **zabbix + seclog만** 연결 (쓰기 도구 없음, DESIGN 11-3 · ATLAS M0030)
- 침해대응 Agent에만 **action** 연결
- 프로세스는 `soc-agent` 계정으로 실행: `sudo -u soc-agent ...`

## 5. 사람 승인

```bash
cd /opt/zabbix-mcp-security-agent
sudo .venv/bin/python -m mcp_servers.approve <action_id>
```
auth.log 원문 근거를 보여주고 정확히 `yes`를 입력해야 실행됩니다. 그 외 입력은 거절로 기록됩니다.

웹 화면에서도 승인할 수 있습니다 (SOC Console).
- 설치: `sudo bash deploy/install_console.sh`
- 접속 방법: HANDOFF 4절
- 웹은 대상 IP를 직접 입력해야 승인 버튼이 켜집니다. 승인은 root 소유 래퍼 `/usr/local/sbin/soc-approve`를 거쳐 위 `approve`를 그대로 실행합니다.
- 감사 로그의 approver는 `soc-web`으로 남습니다.

## 6. 테스트 (Zabbix 없이 로컬에서)

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest -q tests
```
Zabbix API · ipset · 로그 파일은 가짜로 대체해 검사합니다 (22개).

## 아직 안 한 것

- 실제 서버에서의 MCP 도구 동작 확인 (Zabbix 8.0.0 설치까지는 2026-12-15 완료)
- MCP 도구 목록 해시 고정 검사(DESIGN 11-1)는 Agent(클라이언트) 쪽에서 구현 예정
- `lock_account`, `rollback`(T3 조치), deploy-mcp는 다음 단계
