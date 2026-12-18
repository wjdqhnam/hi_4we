# 관제 요원용 승인 웹 화면 (SOC Console) 설계
2026-12-15 · 사용자 승인: 방식 A, 화면 구성 ("오케이 진행해서 크롬에 띄워봐라")

## 목적
- 과제 발표 · 면접에서 "AI는 실행안까지, 실제 차단은 사람 승인 뒤"라는 흐름을 화면 하나로 보여 준다.
- 서버에 SSH로 들어가 `approve.py`를 치던 승인을 웹 버튼으로 옮긴다.

## 목표 / 비목표
- 목표: 사건 목록, 사건 1건의 단계 흐름(누가 했는지 색 구분: AI · 코드 · 사람), 원문 근거, 승인 · 거절, 차단 확인과 남은 시간
- 비목표: 다중 사용자 계정, 검색 · 필터, 경보 자동 수신(다음 작업)
- 실패로 보는 것: 웹이 승인 안전장치를 우회하는 길이 되는 것, Agent 계정이 승인을 부를 수 있는 것

## 방식 (비교 후 A 선택)
- **A (선택):** 이미 설치된 Starlette · uvicorn으로 서버에 작은 웹 앱을 만든다. 승인은 기존 `approve.py`를 sudo로 호출해 같은 검증 경로를 탄다.
- B: 표준 라이브러리 http.server를 쓴다. 보안 처리를 직접 짜야 하고, A보다 나은 점이 없다.
- C: 보기만 웹으로 하고 승인은 CLI로 한다. "사이트에서 승인"이라는 요구가 빠진다.

## 설계
- 위치: `console/app.py`, `console/page.html`
  - 화면은 HTML 1장이고, JS가 JSON API를 부른다.
  - 로그 · AI 문장은 `textContent`로만 넣는다 (XSS 방지).
- 실행
  - 계정: `soc-web` (adm 그룹으로 auth.log 읽기)
  - 주소: `127.0.0.1:8090`
  - systemd 서비스: `soc-console`
  - 접속: SSH 터널
- 인증
  - 시작할 때 1회용 토큰을 만들어 `/var/lib/soc-web/token`(600)에 쓴다. 로그 · journal에는 남기지 않는다.
  - 운영자는 `sudo cat`으로 토큰을 읽어 `/login?token=`으로 들어간다.
  - 로그인하면 HttpOnly · SameSite=Strict 쿠키를 받는다.
  - soc-agent는 토큰 파일을 못 읽는다.
- CSRF: POST는 쿠키에 더해 `X-SOC-Console` 헤더와 같은 출처(Origin)를 요구한다.
- 승인
  - 대상 IP를 직접 타이핑해서 실행안의 IP와 일치해야 한다.
  - 웹이 `sudo -n <venv>/python -m mcp_servers.approve <id>`에 stdin으로 `yes` 또는 `no`를 넘긴다.
  - sudoers는 soc-web에게만 approve 실행과 `ipset list soc_block`을 허용한다.
  - 감사 로그 approver는 `soc-web`이 된다 (CLI 승인 `ubuntu`와 구분).
- 화면 데이터
  - `reports/*_incident.json`과 판정 보고서, `pending.json`을 읽는다.
  - 원문 근거는 화면을 열 때 `auth_lines_with_ip`로 서버 로그에서 다시 읽는다 (approve.py와 같다).
  - 차단 남은 시간은 `ipset list`의 timeout 값으로 보여 준다.
- 함께 고치는 것: `orchestrate --event-id`가 Zabbix에서 경보 이름 · 호스트를 채운다. 지금은 비어 있어 5분 중복 묶기가 다른 경보까지 묶을 수 있다.

## 빌더 재량
- 색 · 글꼴 · 배치 세부
- 사건 목록 정렬 (최신순)
