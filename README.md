# hi_4we · Zabbix + MCP 보안관제 Agent

> AI는 실행안까지, 차단은 사람이.

실제 인터넷에 열린 Linux 서버로 들어오는 SSH 공격을 Zabbix가 탐지합니다. AI Agent가 MCP 도구로 로그를 조사하고 판정해 **차단 실행안**까지 만듭니다. 방화벽(ipset)은 **사람이 웹 화면이나 CLI에서 승인할 때만** 바뀝니다.

FDE 양성과정 특강 4강 과제입니다. 정보보호 관점에서 "AI에게 방화벽을 맡겨도 되는가"에 답하려고 만들었습니다.

## 흐름

```
Zabbix 경보 ─▶ poll.py (10초마다 새 경보 수신)
             ─▶ 증거 수집 Agent (읽기 MCP 도구만)
             ─▶ 분류 (Haiku) ─▶ IOC 추출 · 판정 (Sonnet)
             ─▶ postcheck (코드로 근거 · IP 검증)
             ─▶ 교차 검증 (Opus, 다른 모델)
             ─▶ 침해대응 Agent: prepare_block_ip (실행안만 저장, 2시간 뒤 만료)
             ─▶ 사람 승인 (SOC Console 웹 / approve.py)
             ─▶ ipset soc_block 차단 (1시간 · 24시간 · 영구)
```

두 모델의 판정이 다르거나, 경보의 IP와 AI가 고른 IP가 다르거나, 오류가 나면 실행안 없이 **사람 검토**로 넘깁니다.

## 보안 원칙

| 원칙 | 구현 |
|---|---|
| 보는 Agent와 손대는 Agent를 나눈다 | 보안관제 Agent에는 읽기 MCP 도구만 연결. Zabbix 토큰도 읽기 메서드만 허용된 역할 |
| 로그는 데이터일 뿐 지시가 아니다 | 로그 원문을 `UNTRUSTED` 블록으로 감싸 프롬프트 인젝션 차단 |
| LLM 출력은 코드로 다시 검증한다 | `postcheck`: 인용한 로그 줄이 실제로 있는지, IOC가 로그에 나오는지, 보호 대역이 아닌지 확인 |
| 위험한 조치는 사람이 승인한다 | `prepare` → 사람 승인 순서로만 실행. 실행 도구는 MCP로 노출하지 않음 |
| MCP 도구 변조 방지 | 도구 이름 · 설명 · 인자의 해시를 `tool_pins.json`에 고정, 바뀌면 시작 거부 |
| 비용 폭주 방지 | 사건당 LLM 호출 예산, 하루 처리 상한 |

## 폴더

| 폴더 | 내용 |
|---|---|
| `mcp_servers/` | MCP 서버 3종: `zabbix_mcp`(읽기), `seclog_mcp`(읽기), `action_mcp`(실행안만), 사람용 `approve.py` · `release.py` |
| `soc_agent/` | 보안관제 Agent, 총괄 `orchestrate.py`, 침해대응 `respond.py`, 자동 수신 `poll.py`, 정책 `policy.json` |
| `console/` | SOC Console 웹 승인 화면 (Starlette): 승인 대기, 사람 검토 사건 직접 차단, 차단 목록과 해제 |
| `deploy/` | Ubuntu 서버 설치 스크립트 (Zabbix 8.0, Agent, 콘솔, 자동 수신, 재부팅 차단 복원, 느린 SSH 대입 규칙) |
| `evals/` | 평가셋 30건과 실행 기록 |
| `tests/` | pytest 81개 |
| `samples/` | Zabbix 없이 시연하는 샘플 로그와 경보 |
| `slides/` | 발표 자료 (HTML, 브라우저로 열기) |
| `DESIGN.md` | 설계 문서 |

## 실행

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env          # 권한 600, 커밋 금지

# 테스트
python -m pytest -q tests

# Zabbix 없이 시연: 샘플 로그 + 샘플 경보
SECLOG_AUTH_LOG=samples/auth.log python -m soc_agent.run --no-zabbix --alert-file samples/alert_ssh_bruteforce.json

# MCP 서버 코드를 바꾸면 도구 해시를 다시 고정
python -m soc_agent.run --pin-tools
python -m soc_agent.respond --pin-tools
```

서버 설치는 `deploy/` 스크립트를 순서대로 씁니다. 자세한 내용은 `mcp_servers/README.md`, `soc_agent/README.md`, `DESIGN.md`에 있습니다.

## 실서버 결과 (2026-12-16)

- 자동 테스트 81개 통과, 평가셋 30건 판정 일치
- 서버 자신에게 SSH 실패 12회를 재현: 공격에서 AI 수신까지 약 17초
- AI 수신에서 승인 대기 실행안까지 약 1분 (두 모델 일치, LLM 5회 호출)
- 10시간 동안 SSH 공격 기록 355줄. 봇이 천천히 시도해서 "5분 10회" 규칙은 1번만 넘었습니다. 그래서 IP별 1시간 20회 규칙(SEC-SSH-002)을 추가했습니다.

## 한계

- Zabbix와 감시 대상이 같은 서버라, 서버가 죽으면 경보도 멈춥니다.
- 탐지 규칙은 SSH 대입과 설정 파일 변조 위주입니다.
- 계정 잠금처럼 위험도가 높은 조치는 자동화하지 않습니다.

문서와 설정의 IP 주소 중 관리자 · 서버 주소는 예시 값(`203.0.113.10`, `198.51.100.20`)으로 바꿔 두었습니다. 공격자 IP는 실제 로그 그대로입니다.
