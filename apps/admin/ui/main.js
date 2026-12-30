'use strict';
const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

/** 요소 생성. 가져온 JSON 은 신뢰할 수 없는 입력이므로 값은 textContent 로만 넣는다. */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) el.append(c instanceof Node ? c : document.createTextNode(c ?? ''));
  return el;
}

const LABEL = { PASS: '양호', FAIL: '취약', MANUAL: '수동', NA: '해당없음' };
const BADGE = { PASS: 'pass', FAIL: 'fail', MANUAL: 'manual', NA: 'na' };
const badge = (item) => h('span', { class: 'b ' + (BADGE[item.result] || 'na') }, item.result_label);
const when = (r) => r.diagnosed_at.slice(0, 19).replace('T', ' ');
const osLabel = (r) => `${r.device.os_name} ${r.device.os_version}`;

let data = null;          // overview 응답
const opened = new Set(); // 펼쳐 둔 report_id

function message(text, kind) {
  $('msg').textContent = text || '';
  $('msg').className = 'msg ' + (kind || 'info');
  $('msg').hidden = !text;
}

async function refresh() {
  try {
    data = await invoke('overview', { all: $('all').checked });
    render();
  } catch (e) {
    message(String(e), 'err');
  }
}

// 공개키는 길어서 앞뒤만 보여 준다. 전체 값은 '공개키 복사' 버튼으로 가져간다.
const shortKey = (k) => (k.length > 24 ? `${k.slice(0, 12)}…${k.slice(-8)}` : k);

function render() {
  const reports = data.reports;
  $('meta').textContent = `결과 폴더: ${data.results_dir} · 보관 파일 ${data.total_files}건`;
  $('empty').hidden = reports.length > 0;
  $('content').hidden = reports.length === 0;
  $('report').disabled = reports.length === 0;
  $('s3push').disabled = $('s3pull').disabled = !data.s3_location;

  const settings = [
    ['설정 파일', data.config_exists ? data.config_path : `${data.config_path} (없음 — 기본값 사용)`],
    ['S3 보관 위치', data.s3_location || '설정 안 됨'],
    ['암호화 공개키', data.public_key ? shortKey(data.public_key) : '키 없음 (암호화된 결과를 열 수 없습니다)'],
    ['개인키 파일', data.public_key ? data.key_path : '-'],
  ];
  $('keygen').hidden = !!data.public_key;
  $('copyKey').hidden = !data.public_key;
  if (data.skipped.length) {
    message(`읽지 못한 파일 ${data.skipped.length}건:\n` + data.skipped.slice(0, 5).map((s) => `· ${s.path}\n  ${s.reason}`).join('\n'), 'err');
  }
  $('settings').replaceChildren(...settings.flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
  if (reports.length === 0) return;

  // ---- 요약 타일 ----
  const sum = (f) => reports.reduce((a, r) => a + f(r), 0);
  const win = reports.filter((r) => r.device.os_family === 'windows').length;
  const tiles = [
    ['진단 PC', `${reports.length}대`],
    ['Windows / macOS', `${win} / ${reports.length - win}`],
    ['취약 항목 보유 PC', `${reports.filter((r) => r.summary.fail > 0).length}대`],
    ['취약 항목 합계', `${sum((r) => r.summary.fail)}건`],
    ['수동 확인 필요', `${sum((r) => r.summary.manual)}건`],
    ['평균 점수', (sum((r) => r.summary.score) / reports.length).toFixed(1)],
  ];
  $('tiles').replaceChildren(...tiles.map(([k, v]) => h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v))));

  // ---- 항목별 현황 ----
  const agg = new Map();
  for (const r of reports) for (const it of r.items) {
    const a = agg.get(it.code) || { it, PASS: 0, FAIL: 0, MANUAL: 0, NA: 0 };
    a[it.result] = (a[it.result] || 0) + 1;
    agg.set(it.code, a);
  }
  $('byItem').replaceChildren(...[...agg.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([code, a]) => {
    const judged = a.PASS + a.FAIL;
    const fill = h('i');
    fill.style.width = (judged ? (a.FAIL / judged) * 100 : 0) + '%';
    return h('tr', null,
      h('td', { class: 'nowrap' }, code), h('td', { class: 'nowrap' }, a.it.kisa || '-'), h('td', { class: 'nowrap' }, a.it.category), h('td', null, a.it.title), h('td', null, a.it.isms_p),
      h('td', { class: 'num' }, String(a.PASS)), h('td', { class: 'num' }, String(a.FAIL)),
      h('td', { class: 'num' }, String(a.MANUAL)), h('td', { class: 'num' }, String(a.NA)),
      h('td', null, h('div', { class: 'bar', title: judged ? `${Math.round((a.FAIL / judged) * 100)}%` : '-' }, fill)));
  }));

  renderPcs();
}

function renderPcs() {
  const q = $('search').value.trim().toLowerCase();
  const onlyFail = $('onlyFail').checked;
  const rows = [];
  for (const r of data.reports) {
    if (onlyFail && r.summary.fail === 0) continue;
    const hay = [r.subject.user_name, r.subject.email, r.device.hostname, r.device.ip_address].join(' ').toLowerCase();
    if (q && !hay.includes(q)) continue;
    const fails = r.items.filter((i) => i.result === 'FAIL').map((i) => i.code).join(', ');
    const tr = h('tr', { class: 'pick', tabindex: '0' },
      h('td', { class: 'nowrap' }, r.subject.user_name), h('td', null, r.subject.email), h('td', null, r.device.hostname),
      h('td', { class: 'nowrap' }, r.device.ip_address), h('td', null, osLabel(r)), h('td', { class: 'nowrap' }, when(r)),
      h('td', { class: 'num' }, String(r.summary.pass)), h('td', { class: 'num' }, String(r.summary.fail)),
      h('td', { class: 'num' }, String(r.summary.manual)), h('td', { class: 'num' }, r.summary.score.toFixed(1)),
      h('td', null, fails || '-'));
    const toggle = () => { opened.has(r.report_id) ? opened.delete(r.report_id) : opened.add(r.report_id); renderPcs(); };
    tr.addEventListener('click', toggle);
    tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
    rows.push(tr);
    if (opened.has(r.report_id)) rows.push(h('tr', { class: 'detail' }, h('td', { colspan: '11' }, detail(r))));
  }
  if (rows.length === 0) rows.push(h('tr', null, h('td', { colspan: '11', class: 'sub' }, '조건에 맞는 PC 가 없습니다.')));
  $('byPc').replaceChildren(...rows);
}

function detail(r) {
  const d = r.device;
  const info = [
    ['로그인 계정', d.login_account], ['MAC 주소', d.mac_address || '-'], ['모델', d.model || '-'],
    ['시리얼번호', d.serial_number || '-'], ['OS 빌드', d.os_build || '-'], ['관리자 권한 실행', d.elevated ? '예' : '아니오'],
  ];
  const fixes = r.remediations || [];
  if (fixes.length) info.push(['조치 이력', fixes.map((f) => `${f.code} ${LABEL[f.before] || f.before}→${LABEL[f.after] || f.after}`).join(', ')]);
  const installed = (r.facts && r.facts.installed_software) || [];
  return h('div', null,
    h('dl', { class: 'info' }, ...info.flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
    h('details', { class: 'installed' }, h('summary', null, `설치된 프로그램 ${installed.length}개`), h('pre', null, installed.join('\n'))),
    h('div', { class: 'wrap gap-top' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, '코드'), h('th', null, '점검 항목'), h('th', null, '결과'), h('th', null, '현황 / 조치 방법'))),
      h('tbody', null, ...r.items.map((it) => h('tr', null,
        h('td', { class: 'nowrap' }, it.code), h('td', null, it.title), h('td', null, badge(it)),
        h('td', null, h('pre', null, it.current), it.remediation ? h('div', { class: 'note' }, '조치: ' + it.remediation) : '')))))));
}

function importDone(st) {
  if (!st) return; // 선택 창에서 취소
  const parts = [`신규 ${st.new}건`, `중복 ${st.duplicate}건`];
  if (st.invalid) parts.push(`읽지 못함 ${st.invalid}건`);
  const detail = st.problems.length ? '\n' + st.problems.slice(0, 5).map((p) => '· ' + p).join('\n') : '';
  refresh().then(() => message('가져오기 완료: ' + parts.join(', ') + detail, st.invalid ? 'err' : st.new > 0 ? 'ok' : 'info'));
}

async function act(button, fn) {
  button.disabled = true;
  try { await fn(); } catch (e) { message(String(e), 'err'); } finally { button.disabled = false; if (data) render(); }
}

$('importFiles').addEventListener('click', (e) => act(e.currentTarget, async () => importDone(await invoke('pick_and_import', { folder: false }))));
$('importFolder').addEventListener('click', (e) => act(e.currentTarget, async () => importDone(await invoke('pick_and_import', { folder: true }))));
$('report').addEventListener('click', (e) => act(e.currentTarget, async () => {
  const out = await invoke('make_report', { all: $('all').checked });
  message(`보고서를 만들었습니다 (${out.count}건): ${out.dir}\nsummary.csv · items.csv · report.html`, 'ok');
}));
$('openDir').addEventListener('click', () => invoke('open_results_dir').catch((e) => message(String(e), 'err')));
$('openConfig').addEventListener('click', () => invoke('open_config_dir').catch((e) => message(String(e), 'err')));
for (const [id, direction, label] of [['s3push', 'push', 'S3 에 보관하는 중…'], ['s3pull', 'pull', 'S3 에서 내려받는 중…']]) {
  $(id).addEventListener('click', (e) => act(e.currentTarget, async () => {
    message(label, 'info');
    message(await invoke('s3_sync', { direction }), 'ok');
    await refresh();
  }));
}
$('keygen').addEventListener('click', (e) => act(e.currentTarget, async () => {
  await invoke('generate_key');
  await refresh();
  message(`암호화 키를 만들었습니다. 개인키 파일을 반드시 백업하세요.\n공개키는 '공개키 복사' 버튼으로 복사할 수 있습니다.`, 'ok');
}));
$('copyKey').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(data.public_key); message('공개키를 복사했습니다.', 'ok'); }
  catch (e) { message('공개키: ' + data.public_key, 'info'); }
});
// ---- 판정 기준 (임계값). 화면 잠금은 분 단위로 보여 주고 초로 저장한다 ----
const POLICY_NUMBERS = ['max_password_age_days', 'min_password_length', 'lockout_threshold', 'patch_max_age_days', 'min_macos_major'];
function renderPolicy(p) {
  for (const k of POLICY_NUMBERS) $('p_' + k).value = p[k];
  $('p_screen_lock_minutes').value = Math.round(p.screen_lock_seconds / 60);
  $('p_check_default_shares').checked = p.check_default_shares;
}
$('policyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const policy = { screen_lock_seconds: Number($('p_screen_lock_minutes').value) * 60, check_default_shares: $('p_check_default_shares').checked };
  for (const k of POLICY_NUMBERS) policy[k] = Number($('p_' + k).value);
  try {
    renderPolicy(await invoke('save_policy', { policy }));
    await refresh(); // 취합한 결과가 새 기준으로 다시 판정된다
    message('판정 기준을 저장했습니다. 가져온 결과를 새 기준으로 다시 판정했습니다.', 'ok');
  } catch (err) {
    message(String(err), 'err');
  }
});
invoke('policy').then(renderPolicy).catch((e) => message(String(e), 'err'));

// ---- 비인가 소프트웨어 (PC-17) 감시 목록: 기본 목록 + 추가 − 제외 ----
let sw = null;
const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();

function renderSoftware() {
  const chip = (text, cls, title, onClick) => {
    const b = h('button', { type: 'button', class: 'chip ' + cls, title }, text);
    b.addEventListener('click', onClick);
    return b;
  };
  $('swBase').replaceChildren(...sw.base.map((k) => {
    const off = sw.exclude.some((x) => same(x, k));
    return chip(k, off ? 'off' : '', off ? '제외됨 — 누르면 다시 감시' : '감시 중 — 누르면 제외', () =>
      saveSoftware(sw.add, off ? sw.exclude.filter((x) => !same(x, k)) : [...sw.exclude, k]));
  }));
  $('swAdd').replaceChildren(...(sw.add.length
    ? sw.add.map((k) => chip(k + ' ×', 'added', '누르면 삭제', () => saveSoftware(sw.add.filter((x) => !same(x, k)), sw.exclude)))
    : [h('span', { class: 'sub' }, '없음')]));
}

async function saveSoftware(add, exclude) {
  try {
    sw = await invoke('save_software_policy', { add, exclude });
    renderSoftware();
    await refresh(); // 취합한 결과의 PC-17 판정이 새 목록으로 바뀐다
  } catch (e) {
    message(String(e), 'err');
  }
}

$('swForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const k = $('swInput').value.trim();
  if (!k || !sw) return;
  $('swInput').value = '';
  if (sw.base.some((x) => same(x, k))) {
    // 기본 목록에 있는 이름이면 제외만 풀어 준다
    saveSoftware(sw.add, sw.exclude.filter((x) => !same(x, k)));
  } else if (!sw.add.some((x) => same(x, k))) {
    saveSoftware([...sw.add, k], sw.exclude);
  }
});
$('exportConfig').addEventListener('click', (e) => act(e.currentTarget, async () => {
  const path = await invoke('export_client_config');
  if (path) message(`판정 기준 파일을 저장했습니다: ${path}\n임직원이 클라이언트의 '판정 기준 파일 불러오기' 로 적용할 수 있습니다.`, 'ok');
}));
invoke('software_policy').then((p) => { sw = p; renderSoftware(); }).catch((e) => message(String(e), 'err'));

$('all').addEventListener('change', refresh);
$('onlyFail').addEventListener('change', renderPcs);
$('search').addEventListener('input', renderPcs);

// 창에 끌어다 놓은 파일/폴더 가져오기
window.__TAURI__.webview.getCurrentWebview().onDragDropEvent((event) => {
  const p = event.payload;
  document.body.classList.toggle('dropping', p.type === 'enter' || p.type === 'over');
  if (p.type === 'drop' && p.paths && p.paths.length) {
    invoke('import_paths', { paths: p.paths }).then(importDone).catch((e) => message(String(e), 'err'));
  }
});

refresh();
