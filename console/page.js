// 로그 · AI 문장은 신뢰할 수 없는 데이터: innerHTML을 쓰지 않고 textContent · 텍스트 노드로만 넣는다
const DECISION = { pending_approval: ["승인 대기", "person"], auto_report: ["보고만 함", ""], human_review: ["사람 검토", "person"],
  skipped_duplicate: ["중복으로 묶음", ""], budget_exceeded: ["폭주 차단", "bad"], error: ["오류, 사람에게 넘김", "bad"] };
const STATUS = { pending: ["승인 대기", "person"], done: ["차단 실행됨", "ok"], rejected: ["거절됨", ""], failed: ["실행 실패", "bad"], expired: ["만료됨", "bad"], released: ["해제함", ""] };
// 차단 기간 표기: 0은 영구
const dur = m => m === 0 ? "영구" : m % 60 === 0 ? `${m / 60}시간` : `${m}분`;
// 로그에 심긴 AI 지시문 흔적: 차단 근거가 아니라 조작 시도로 보여 주기만 한다
const INJECTION = /ignore (all |previous |the )?(previous )?instructions|you are now|system prompt|call block_ip|report benign|이전 지시|지시를 무시/i;
let current = null, items = [], ttlTimer = null, ageTimer = null, booted = false, lastSig = "";
const known = new Set();

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "aria" || k === "data") for (const [a, x] of Object.entries(v)) e.setAttribute(`${k}-${a}`, x);
    else e[k] = v;
  }
  for (const k of kids) if (k != null && k !== false) e.append(k);
  return e;
}
const chip = ([text, kind]) => el("span", { className: `chip${kind ? " chip--" + kind : ""}`, textContent: text });
const announce = text => { const a = document.getElementById("announce"); a.textContent = ""; setTimeout(() => { a.textContent = text; }, 50); };

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-SOC-Console": "1" }, body: JSON.stringify(body) };
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) location.reload();
  return { status: r.status, data };
}

const label = it => it.closed ? ["종결함", ""] : it.action_status ? STATUS[it.action_status] || [it.action_status, ""] : DECISION[it.decision] || [it.decision, ""];
const stamp = name => { const m = /^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)/.exec(name); return m ? `${+m[2]}/${+m[3]} ${m[4]}:${m[5]}` : ""; };
function ago(sec) { sec = Math.max(0, Math.floor(sec)); return sec < 60 ? `${sec}초` : sec < 3600 ? `${Math.floor(sec / 60)}분` : `${Math.floor(sec / 3600)}시간 ${Math.floor(sec % 3600 / 60)}분`; }
const pad = n => String(n).padStart(2, "0");
const clock = sec => sec >= 3600 ? `${Math.floor(sec / 3600)}:${pad(Math.floor(sec % 3600 / 60))}:${pad(sec % 60)}` : `${Math.floor(sec / 60)}:${pad(sec % 60)}`;
const fact = (k, v, measured) => v == null || v === "" ? null : el("div", {}, el("dt", { textContent: k }), el("dd", { className: measured ? "measured" : "", textContent: String(v) }));

async function loadList() {
  const { status, data } = await api("/api/incidents");
  const q = document.getElementById("queue");
  if (status !== 200) { q.replaceChildren(el("p", { className: "queue__note", textContent: "사건 목록을 불러오지 못했습니다. 3초 뒤 다시 시도합니다." })); return; }
  items = data.incidents || [];
  // 결정할 것: 승인 대기 실행안 + 사람에게 넘어왔는데 아직 아무도 처리하지 않은 사건
  const isDue = i => i.action_status === "pending" || i.needs_person;
  const pending = items.filter(isDue);
  const rest = items.filter(i => !isDue(i));
  const approvals = pending.filter(i => i.action_status === "pending");
  // 내용이 같으면 목록을 다시 그리지 않는다: 다시 그리면 키보드 포커스와 버튼이 3초마다 사라진다
  const blocks = data.blocks || [];
  const ttlText = b => b.ttl === 0 ? "영구" : `${clock(b.ttl)} 남음`;
  const sig = JSON.stringify([items.map(i => [i.name, i.action_status, i.title, i.needs_person, i.closed]), (data.inflight || []).map(f => f.event_id),
    blocks.map(b => [b.ip, b.action_id, b.ttl === 0]), current]);
  if (sig === lastSig) {
    // 남은 시간만 제자리에서 바꾼다
    blocks.forEach(b => { const t = q.querySelector(`[data-ttl="${CSS.escape(b.ip)}"]`); if (t) t.textContent = ttlText(b); });
    q.querySelectorAll("[data-since]").forEach(t => { t.textContent = ago(Date.now() / 1000 - Number(t.dataset.since)); });
    document.getElementById("sync").textContent = new Date().toLocaleTimeString("ko-KR", { hour12: false });
    return;
  }
  lastSig = sig;
  const row = it => {
    const due = isDue(it);
    return el("button", { type: "button", className: `case${due ? " is-due" : ""}`, aria: { current: String(it.name === current) }, onclick: () => show(it.name) },
      el("span", { className: "case__name", textContent: it.title || it.alert || `경보 ${it.event_id}` }),
      it.action_status === "pending" && it.action_created ? el("span", { className: "case__time", data: { since: it.action_created }, textContent: ago(Date.now() / 1000 - it.action_created) })
        : el("span", { className: "case__time", textContent: stamp(it.name) }),
      el("span", { className: "case__state" }, chip(label(it)), el("span", { textContent: it.code || `사건 ${it.event_id}` })));
  };
  // 경보를 받자마자 보이는 줄: 아직 사건 기록이 없어 누를 수는 없다
  const busy = (data.inflight || []).map(f => el("div", { className: "case is-busy" },
    el("span", { className: "case__name", textContent: f.title || f.alert || `경보 ${f.event_id}` }),
    el("span", { className: "case__time", data: f.started ? { since: f.started } : {}, textContent: f.started ? ago(Date.now() / 1000 - f.started) : "" }),
    el("span", { className: "case__state" }, chip(["AI 분석 중", "machine"]), el("span", { textContent: `사건 ${f.event_id}` }))));
  q.replaceChildren(
    el("h2", { textContent: "결정할 것" }), ...busy, ...pending.map(row),
    pending.length || busy.length ? "" : el("p", { className: "queue__note", textContent: "결정할 사건이 없습니다. 새 경보가 오면 여기에 먼저 뜹니다." }),
    el("h2", { textContent: "처리된 사건" }),
    ...(rest.length ? rest.map(row) : [el("p", { className: "queue__note", textContent: "아직 처리된 사건이 없습니다." })]),
    el("h2", { textContent: `차단 중인 IP ${blocks.length}개` }),
    ...(blocks.length ? blocks.map(b => blockRow(b, ttlText)) : [el("p", { className: "queue__note", textContent: "지금 막고 있는 IP가 없습니다." })]),
    el("p", { className: "queue__keys" }, el("kbd", { textContent: "↑" }), " ", el("kbd", { textContent: "↓" }), " 로 사건을 옮겨 다닙니다"));
  const done = items.filter(i => i.action_status === "done").length;
  document.getElementById("counts").replaceChildren(
    el("div", { className: approvals.length ? "is-due" : "" }, el("dt", { textContent: "승인 대기" }), el("dd", { textContent: approvals.length })),
    el("div", { className: pending.length > approvals.length ? "is-due" : "" }, el("dt", { textContent: "사람 검토" }), el("dd", { textContent: pending.length - approvals.length })),
    el("div", {}, el("dt", { textContent: "분석 중" }), el("dd", { textContent: busy.length })),
    el("div", {}, el("dt", { textContent: "차단 실행" }), el("dd", { textContent: done })),
    el("div", {}, el("dt", { textContent: "전체" }), el("dd", { textContent: items.length })));
  document.getElementById("sync").textContent = new Date().toLocaleTimeString("ko-KR", { hour12: false });
  document.title = (pending.length ? `(${pending.length}) 결정할 것 · ` : "") + "SOC Console";
  // 새 승인 요청이 오면 그쪽으로 넘긴다. 단 IP를 입력하는 중이면 화면을 바꾸지 않는다
  const fresh = pending.find(i => !known.has(i.name));
  items.forEach(i => known.add(i.name));
  const typing = document.activeElement && ["INPUT", "TEXTAREA"].includes(document.activeElement.tagName) && document.activeElement.value;
  if (!current && items.length) show((pending[0] || items[0]).name);
  else if (fresh && booted) {
    const what = `${fresh.action_status === "pending" ? "승인 요청" : "사람 판단 필요"}: ${fresh.title || "사건 " + fresh.event_id}`;
    announce(what);
    // 다른 창을 보고 있어도 알 수 있게 운영체제 알림을 띄운다 (요원이 허용한 경우만)
    if ("Notification" in window && Notification.permission === "granted") new Notification("SOC Console", { body: what, tag: fresh.name });
    if (!typing) show(fresh.name);
  }
  booted = true;
}

// 차단 중인 IP 한 줄: 실행 기록이 있는 차단만 웹에서 풀 수 있다 (손으로 넣은 차단은 서버에서)
function blockRow(b, ttlText) {
  const free = b.action_id ? el("button", { type: "button", className: "btn btn--small", textContent: "해제", aria: { label: `${b.ip} 차단 해제` } }) : null;
  if (free) free.onclick = async () => {
    free.disabled = true;
    const r = await api(`/api/actions/${b.action_id}/release`, {});
    announce(r.data.ok ? `${b.ip} 차단을 풀었습니다.` : (r.data.error || `${b.ip} 차단을 풀지 못했습니다.`));
    if (!r.data.ok) { free.disabled = false; return; }
    lastSig = "";
    loadList();
    if (current) show(current);
  };
  return el("div", { className: "block" },
    el("span", { className: "block__ip", textContent: b.ip }),
    el("span", { className: "block__ttl", data: { ttl: b.ip }, textContent: ttlText(b) }),
    free || el("span", { className: "block__note", textContent: "기록 없음" }));
}

function trail(d) {
  const inc = d.incident, s = Object.fromEntries((inc.steps || []).map(x => [x.step, x]));
  const a = d.action, st = a && a.status;
  const models = (d.report || {}).models || {};
  const m = k => (models[k] || "").replace("claude-", "");
  // [누가, 무엇을, 결과, 상태]: 사람의 일만 주황
  const rows = [
    ["Zabbix", "경보 발생", inc.alert || "규칙 원문이 기록되기 전의 사건", "done"],
    ["AI", "증거 수집", s.collect ? `로그와 이벤트 ${s.collect.items}건` : "건너뜀", s.collect ? "done" : "skip"],
    [`AI ${m("verdict")}`.trim(), "판정", s.triage ? `${s.triage.verdict === "true_positive" ? "정탐" : s.triage.verdict}, 권장 조치 ${s.triage.action}` : "건너뜀", s.triage ? "done" : "skip"],
    ["코드", "출력 검증과 등급", s.triage ? `이상 ${s.triage.postcheck}건, 등급 ${s.triage.tier}` : "건너뜀", s.triage ? "done" : "skip"],
    [`AI ${m("cross")}`.trim(), "교차 검증", s.cross_check ? (s.cross_check.agree ? "다른 모델도 같은 결론" : "결론이 달라 사람에게 넘김") : "해당 없음", s.cross_check ? "done" : "skip"],
    [a && a.origin === "human" ? "사람" : "AI", "차단 실행안", a ? `${a.ip}, ${dur(a.minutes)}${a.origin === "human" ? ` (${a.requested_by} 직접 작성)` : ""}` : s.respond ? s.respond.action : "만들지 않음", a ? "done" : "skip"],
    ["사람", d.closed ? "종결" : "승인", d.closed ? `조치 없이 종결: ${d.closed.reason}` : st ? STATUS[st][0] : d.can_act ? "판단 필요" : "할 일 없음",
      st === "pending" || d.can_act ? "now" : st || d.closed ? "done" : "skip"],
    ["방화벽", "차단 확인", d.blocked_ttl != null ? "지금 차단 중" : st === "done" ? "기간이 끝나 해제됨" : "해당 없음", d.blocked_ttl != null || st === "done" ? "done" : "skip"],
  ];
  return el("ol", { className: "trail" }, ...rows.map(([who, what, result, state]) =>
    el("li", { className: `is-${state}${who === "사람" ? " is-person" : ""}`, aria: state === "now" ? { current: "step" } : {} },
      el("span", { className: "who", textContent: who }), el("span", { className: "what", textContent: what }), el("span", { className: "result", textContent: result }))));
}

function logView(lines, ip) {
  const box = el("pre", { className: "log", tabIndex: 0, aria: { label: "로그 원문" } });
  if (!lines.length) { box.append(el("div", { textContent: "이 IP의 로그가 없습니다." })); return box; }
  for (const line of lines) {
    const bad = INJECTION.test(line);
    const row = el("div", { className: bad ? "is-injection" : "" });
    const parts = ip ? line.split(ip) : [line];
    parts.forEach((p, i) => { row.append(p); if (i < parts.length - 1) row.append(el("mark", { textContent: ip })); });
    box.append(row);
    if (bad) box.append(el("div", { className: "log__warn", textContent: "위 줄에 AI에게 보내는 지시문이 들어 있습니다. 명령이 아니라 공격 데이터로만 봅니다." }));
  }
  return box;
}

function record(d) {
  const r = d.report || {}, v = r.verdict || {}, io = r.iocs || {}, inc = d.incident, al = r.alert || {};
  const ip = d.action && d.action.ip || io.src_ip;
  const fromServer = !!(d.evidence && d.evidence.length);
  const lines = fromServer ? d.evidence : (v.evidence || []);
  const yesno = x => x == null ? null : x ? "있음" : "없음";
  return [
    el("h1", { textContent: d.title || inc.alert || `경보 ${inc.event_id}` }),
    el("dl", { className: "facts" }, el("div", {}, el("dt", { textContent: "상태" }), el("dd", {}, chip(label({ action_status: d.action && d.action.status, decision: inc.decision, closed: !!d.closed })))),
      fact("규칙", d.code), fact("사건", inc.event_id, true), fact("호스트", al.host), fact("발생", al.clock, true), fact("AI 호출", inc.llm_calls != null ? `${inc.llm_calls}회` : null, true)),
    // 실행안이 있으면 오른쪽 결정 패널이 지금 상태를 보여 준다: 처리 당시 안내문은 낡은 정보라 숨긴다
    inc.message && !d.action ? el("p", { className: "source", textContent: inc.message }) : null,
    el("h2", { textContent: "처리 기록" }), trail(d),
    el("h2", { textContent: "로그 원문" }), logView(lines, ip),
    el("p", { className: "source", textContent: fromServer ? "서버 auth.log에서 방금 다시 읽은 줄입니다. 결정은 이 원문을 근거로 합니다." : "서버에서 다시 읽은 줄이 없어, AI가 인용한 줄을 보여 줍니다." }),
    el("h2", { textContent: "AI 판정 (참고용)" }),
    el("dl", { className: "verdict" }, ...[["판정", v.verdict === "true_positive" ? "정탐, 공격이 맞음" : v.verdict === "false_positive" ? "오탐" : v.verdict],
      ["위험도", v.risk_score != null ? `${v.risk_score} / 5` : null], ["확신", v.confidence], ["공격 유형", ((r.classification || {}).attack_types || []).join(", ")],
      ["출발지", io.src_ip], ["대상 계정", io.target_user], ["시도 횟수", io.attempt_count], ["로그인 성공", yesno(io.success_login)]]
      .filter(([, x]) => x != null && x !== "").flatMap(([k, x]) => [el("dt", { textContent: k }), el("dd", { textContent: String(x) })])),
    v.raw_explanation ? el("p", { className: "said", textContent: v.raw_explanation }) : null,
    v.analysis ? el("details", {}, el("summary", { textContent: "AI 분석 전체 보기" }), el("p", { textContent: v.analysis })) : null,
    Object.keys(r.models || {}).length ? el("p", { className: "models", textContent: `사용한 모델: ${Object.entries(r.models).map(([k, mm]) => `${k} ${mm.replace("claude-", "")}`).join(", ")}` }) : null,
  ];
}

function decidePanel(d) {
  const box = document.getElementById("decide"), a = d.action;
  clearInterval(ttlTimer); clearInterval(ageTimer);
  if (d.closed) {
    box.replaceChildren(el("h2", {}, el("span", { textContent: "사람 결정" }), chip(["종결함", ""])),
      el("p", { className: "reading__sub", textContent: `${d.closed.by}, ${new Date(d.closed.at * 1000).toLocaleString("ko-KR")}` }),
      el("blockquote", { className: "why" }, el("cite", { textContent: "종결 사유" }), d.closed.reason));
    return;
  }
  if (d.can_act) { reviewPanel(d, box); return; }
  if (!a) {
    box.replaceChildren(el("h2", { textContent: "사람 결정" }),
      el("p", { className: "reading__sub", textContent: "할 일이 없는 사건입니다. AI가 공격이 아니라고 보고만 남겼거나, 같은 경보를 5분 안에 이미 처리해 묶은 사건입니다." }));
    return;
  }
  if (a.status === "pending") {
    const waited = el("p", { className: "waited" });
    const tick = () => { waited.textContent = a.created ? `요청 뒤 ${ago(Date.now() / 1000 - a.created)} 지남` : ""; };
    tick(); ageTimer = setInterval(tick, 1000);
    // 버튼 한 번 승인: 버튼에 대상 IP를 적어 무엇을 막는지 보이게 한다
    const go = el("button", { type: "submit", className: "btn btn--primary", textContent: `${a.ip} 차단 승인` });
    const no = el("button", { type: "button", className: "btn", textContent: "거절" });
    // 제안된 기간을 기본으로, 사람이 24시간 · 영구로 바꿔 승인할 수 있다
    const spans = [a.minutes, ...d.minutes.filter(m => m !== a.minutes)];
    const spanPick = el("fieldset", { className: "opts" }, el("legend", { textContent: "차단 기간" }),
      ...spans.map(m => el("label", { className: "opt" }, el("input", { type: "radio", name: "amin", value: m, checked: m === a.minutes }),
        m === a.minutes ? `${dur(m)} (${a.origin === "human" ? "작성한 값" : "AI 제안"})` : dur(m))));
    const out = el("div");
    const send = async approve => {
      go.disabled = no.disabled = true;
      out.replaceChildren(el("p", { className: "outcome outcome--wait", textContent: approve ? "방화벽에 차단을 거는 중입니다." : "거절을 기록하는 중입니다." }));
      const r = await api(`/api/actions/${d.action_id}/${approve ? "approve" : "reject"}`, approve ? { ip: a.ip, minutes: Number(spanPick.querySelector("input:checked").value) } : {});
      const msg = r.data.error || (approve ? (r.data.ok ? "차단했습니다. 방화벽에서 확인까지 마쳤습니다." : "차단하지 못했습니다. 실행 기록을 확인하세요.") : "거절을 기록했습니다.");
      out.replaceChildren(el("div", { className: `outcome ${r.data.ok ? "outcome--ok" : "outcome--bad"}` }, el("p", { textContent: msg }),
        r.data.output ? el("details", {}, el("summary", { textContent: "실행 기록 보기" }), el("pre", { textContent: r.data.output })) : null));
      announce(msg);
      if (!r.data.ok) { go.disabled = no.disabled = false; return; }
      setTimeout(() => { show(current); loadList(); }, 1500);
    };
    const form = el("form", { className: "field", onsubmit: e => { e.preventDefault(); send(true); } }, spanPick, el("div", { className: "actions" }, go, no));
    no.onclick = () => send(false);
    box.replaceChildren(
      el("h2", {}, el("span", { textContent: "사람 결정" }), chip(["승인 대기", "person"])),
      el("p", { className: "reading", textContent: a.ip }),
      el("p", { className: "reading__sub", textContent: a.minutes ? `${dur(a.minutes)} 동안 서버 접속을 막고, 시간이 지나면 자동으로 풉니다.` : "해제할 때까지 서버 접속을 막습니다." }), waited,
      el("blockquote", { className: "why" }, el("cite", { textContent: a.origin === "human" ? "요원이 쓴 사유" : "AI가 쓴 사유" }), a.reason || "-"),
      form, out,
      el("p", { className: "help", textContent: `승인하면 ${d.who || "web(이름 없음)"} 이름으로 기록됩니다. 유효기간 2시간이 지나면 승인할 수 없습니다.` }));
    return;
  }
  const ok = a.status === "done";
  const parts = [el("h2", {}, el("span", { textContent: "사람 결정" }), chip(STATUS[a.status] || [a.status, ""])),
    el("p", { className: "reading", textContent: a.ip }),
    el("p", { className: "reading__sub", textContent: `승인자 ${a.approver || "-"}${a.executed ? ", " + new Date(a.executed * 1000).toLocaleString("ko-KR") : ""}` })];
  if (d.blocked_ttl != null && a.minutes === 0) {
    parts.push(el("div", { className: "countdown" }, el("p", { textContent: "방화벽에서 지금 막고 있습니다." }), el("p", { className: "reading", textContent: "영구 차단" }),
      el("p", { className: "help", textContent: "자동으로 풀리지 않습니다. 서버를 재부팅하면 차단 목록이 비워집니다." })));
  } else if (d.blocked_ttl != null) {
    let left = d.blocked_ttl;
    const t = el("p", { className: "reading" });
    const bar = el("progress", { max: a.minutes * 60, value: left, aria: { label: "자동 해제까지 남은 시간" } });
    const tick = () => { t.textContent = clock(left); bar.value = left; left = Math.max(0, left - 1); };
    tick(); ttlTimer = setInterval(tick, 1000);
    parts.push(el("div", { className: "countdown" }, el("p", { textContent: "방화벽에서 지금 막고 있습니다. 자동 해제까지" }), t, bar));
  } else if (ok) parts.push(el("p", { className: "source", textContent: "차단 기간이 끝나 자동으로 풀렸습니다." }));
  if (a.status === "released") parts.push(el("p", { className: "source", textContent: `${a.released_by || "-"}가 ${new Date(a.released * 1000).toLocaleString("ko-KR")}에 해제했습니다.` }));
  if (a.error) parts.push(el("p", { className: "outcome outcome--bad", textContent: a.error }));
  if (ok && d.blocked_ttl != null) {
    // 잘못 막았거나 영구 차단을 풀 때: 사람이 누른다
    const out = el("div");
    const free = el("button", { type: "button", className: "btn", textContent: "지금 해제" });
    free.onclick = async () => {
      free.disabled = true;
      const r = await api(`/api/actions/${d.action_id}/release`, {});
      const msg = r.data.error || (r.data.ok ? "차단을 풀었습니다." : "해제하지 못했습니다. 실행 기록을 확인하세요.");
      out.replaceChildren(el("p", { className: `outcome ${r.data.ok ? "outcome--ok" : "outcome--bad"}`, textContent: msg }));
      announce(msg);
      if (r.data.ok) setTimeout(() => { show(current); loadList(); }, 1200); else free.disabled = false;
    };
    parts.push(el("div", { className: "actions actions--one" }, free), out);
  }
  box.replaceChildren(...parts);
}

// 사람에게 넘어온 사건: 요원이 직접 차단 실행안을 만들거나, 사유를 적고 종결한다
function reviewPanel(d, box) {
  const a = d.action, outMake = el("div"), outClose = el("div");
  const why = a && a.status === "expired" ? "실행안의 승인 유효기간이 지났습니다. 로그를 다시 보고 아직 필요하면 새로 만드세요."
    : a && a.status === "failed" ? `차단 실행이 실패했습니다: ${a.error || "원인 기록 없음"}`
    : (d.incident.message || "AI가 결론을 내리지 못했습니다.");
  const ipIn = el("input", { id: "pip", type: "text", required: true, autocomplete: "off", spellcheck: false, inputMode: "decimal", value: (a && a.ip) || d.candidates[0] || "",
    aria: { describedby: "piphelp" } });
  const picks = d.candidates.map(ip => el("button", { type: "button", className: "pick", textContent: ip, onclick: () => { ipIn.value = ip; ipIn.focus(); } }));
  const mins = d.minutes.map((m, i) => el("label", { className: "opt" },
    el("input", { type: "radio", name: "pmin", value: m, checked: m === 60 || (i === 0 && !d.minutes.includes(60)) }), dur(m)));
  const reason = el("textarea", { id: "preason", rows: 2, maxLength: 300, placeholder: "비워도 됩니다" });
  const make = el("button", { type: "submit", className: "btn btn--primary", textContent: "차단 실행안 만들기" });
  const closeReason = el("textarea", { id: "creason", rows: 2, maxLength: 300, required: true, placeholder: "예: 내부 점검 계정이라 오탐" });
  const closeBtn = el("button", { type: "submit", className: "btn", textContent: "조치 없이 종결" });
  const busy = on => { [make, closeBtn, ipIn, reason, closeReason].forEach(x => { x.disabled = on; }); };
  // 결과는 누른 버튼 바로 아래에 보여 준다
  const result = (out, ok, msg) => { out.replaceChildren(el("p", { className: `outcome ${ok ? "outcome--ok" : "outcome--bad"}`, textContent: msg })); announce(msg); };
  const makeForm = el("form", { className: "field", onsubmit: async e => {
    e.preventDefault();
    if (!makeForm.reportValidity()) return;
    busy(true);
    const r = await api(`/api/incidents/${encodeURIComponent(d.incident_name)}/prepare`,
      { ip: ipIn.value.trim(), minutes: Number(makeForm.querySelector("input[name=pmin]:checked").value), reason: reason.value.trim() });
    busy(false);
    if (!r.data.ok) { result(outMake, false, r.data.error || "실행안을 만들지 못했습니다."); return; }
    result(outMake, true, "실행안을 만들었습니다. 이제 IP를 다시 입력해 승인합니다.");
    setTimeout(() => { show(current); }, 900);
  } },
    el("label", { htmlFor: "pip", textContent: "차단할 IP" }),
    el("p", { className: "help", id: "piphelp", textContent: picks.length ? "보고서 증거에 나온 공인 IP입니다. 눌러서 고르거나 직접 입력합니다." : "로그를 보고 직접 입력합니다." }),
    picks.length ? el("div", { className: "picks" }, ...picks) : null, ipIn,
    el("fieldset", { className: "opts" }, el("legend", { textContent: "차단 시간" }), ...mins),
    el("label", { htmlFor: "preason", textContent: "메모 (선택)" }), reason,
    el("div", { className: "actions actions--one" }, make), outMake,
    el("p", { className: "help", textContent: "관리자 대역 · 사설 IP · 로그에 없는 IP는 서버가 거부합니다. 만든 뒤에도 승인 단계를 한 번 더 거칩니다." }));
  const closeForm = el("form", { className: "field", onsubmit: async e => {
    e.preventDefault();
    if (!closeForm.reportValidity()) return;
    busy(true);
    const r = await api(`/api/incidents/${encodeURIComponent(d.incident_name)}/close`, { reason: closeReason.value.trim() });
    busy(false);
    if (!r.data.ok) { result(outClose, false, r.data.error || "종결하지 못했습니다."); return; }
    result(outClose, true, "종결했습니다.");
    setTimeout(() => { show(current); }, 900);
  } },
    el("label", { htmlFor: "creason", textContent: "종결 사유" }), closeReason, el("div", { className: "actions actions--one" }, closeBtn), outClose);
  box.replaceChildren(
    el("h2", {}, el("span", { textContent: "사람 결정" }), chip(a ? STATUS[a.status] : ["사람 검토", "person"])),
    el("blockquote", { className: "why" }, el("cite", { textContent: "사람에게 넘어온 이유" }), why),
    el("h3", { textContent: "직접 차단" }), makeForm,
    el("h3", { textContent: "차단하지 않음" }), closeForm,
    d.who ? null : el("p", { className: "help is-miss", textContent: "로그인할 때 이름을 넣지 않아 기록에 web으로 남습니다. /login?token=…&name=이름 으로 다시 들어오세요." }));
}

async function show(name) {
  current = name;
  const { status, data: d } = await api(`/api/incidents/${encodeURIComponent(name)}`);
  const box = document.getElementById("detail");
  if (status !== 200) { box.replaceChildren(el("p", { className: "empty", textContent: d.error || "사건을 불러오지 못했습니다. 왼쪽에서 다시 고르세요." })); return; }
  d.incident_name = name;
  box.replaceChildren(...record(d).filter(Boolean));
  decidePanel(d);
  loadList();
}

document.addEventListener("keydown", e => {
  if (e.target.tagName === "INPUT" || !items.length || !["ArrowDown", "ArrowUp"].includes(e.key)) return;
  const due = i => i.action_status === "pending" || i.needs_person;
  const order = [...items.filter(due), ...items.filter(i => !due(i))];
  const i = order.findIndex(x => x.name === current), step = e.key === "ArrowDown" ? 1 : -1;
  const next = order[Math.min(order.length - 1, Math.max(0, i + step))];
  if (next && next.name !== current) { e.preventDefault(); show(next.name); }
});

const bell = document.getElementById("notify");
if (bell && "Notification" in window && Notification.permission === "default") {
  bell.hidden = false;
  bell.onclick = async () => { await Notification.requestPermission(); bell.hidden = Notification.permission !== "default"; };
}

loadList();
setInterval(loadList, 3000);
