# SOC Console 구현 계획

> 실행: Native (사용자 "진행해서 크롬에 띄워봐라", 2026-12-15). git 저장소가 아니라 커밋 단계는 없다.

**Goal:** 사건 흐름 · 원문 근거 · 승인/거절 · 차단 확인을 보여 주는 서버용 웹 화면
**Architecture:** Starlette 앱(console/app.py)이 reports · pending.json · auth.log를 읽고, 승인은 sudo approve.py로 넘긴다. 화면은 page.html 1장 + fetch.
**Tech Stack:** Starlette 1.10, uvicorn 0.57 (mcp 의존성으로 설치됨), 새 의존성 없음
**Spec:** `docs/superpowers/specs/2026-12-15-soc-console-design.md`

## Global Constraints
- 127.0.0.1:8090만, 계정 soc-web, 토큰 파일 `/var/lib/soc-web/token` 600, 토큰은 출력 · 로그 금지
- POST는 쿠키 + `X-SOC-Console: 1` + 같은 Origin
- 로그 · AI 문장은 textContent로만 표시
- 주석 `#` 한 줄, docstring 금지

## Review Focus
- 토큰 없이 API 호출 → 401 (test_requires_login)
- 헤더 없는 POST(CSRF) → 403 (test_post_requires_header)
- 확인 IP 불일치 → 400, approve 호출 안 함 (test_confirm_ip_must_match)
- 이미 처리된 실행안 승인 → approve.py가 거부, 화면에 메시지 (test_approve_passes_yes_and_reports)
- 경로 조작 사건 파일명(`../`) → 404 (test_incident_name_is_validated)

### Task 1: 경보 이름 채우기
- Modify: `soc_agent/orchestrate.py` main: `--event-id`이고 `--no-zabbix`가 아니면 `zabbix_mcp.get_event_detail`로 name · host · severity를 채운다.
- 확인: 서버에서 실행하면 incident의 `alert`가 경보 이름으로 채워진다.

### Task 2: console/app.py + 테스트
- Create: `console/__init__.py`, `console/app.py`, `tests/test_console.py`
- Produces: `create_app(token: str, runner=run_approve) -> Starlette`, `run_approve(action_id: str, yes: bool) -> tuple[int, str]`
- 라우트:
  - `GET /login?token=` → 쿠키를 주고 `/`로 보낸다
  - `GET /` → page.html
  - `GET /api/incidents` → 목록
  - `GET /api/incidents/{name}` → incident + report + action + 원문 근거 + 차단 상태
  - `POST /api/actions/{id}/approve {confirm_ip}`
  - `POST /api/actions/{id}/reject`
- 테스트: Review Focus 5개 + 목록 조회
- 실행: `.venv\Scripts\python -m pytest -q tests`

### Task 3: console/page.html
- 왼쪽: 사건 목록. 오른쪽: 단계 흐름(AI 파랑 · 코드 초록 · 사람 주황), 원문 근거, 흐린 AI 사유, IP 입력 · 승인 · 거절, 차단 남은 시간 카운트다운

### Task 4: 서버 배포 · Chrome 확인
- `deploy/install_console.sh`:
  - soc-web 계정(adm)과 `/var/lib/soc-web`을 만든다.
  - sudoers 2줄: approve, `ipset list soc_block`
  - systemd `soc-console`
- 터널 8090을 열고, Chrome에서 사건 #2(승인 완료 · 차단 중)를 확인한다.
