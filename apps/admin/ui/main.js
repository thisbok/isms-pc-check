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
  for (const el of document.querySelectorAll('.no-data')) el.hidden = reports.length > 0;
  for (const el of document.querySelectorAll('.has-data')) el.hidden = reports.length === 0;
  $('pcCount').textContent = reports.length ? String(reports.length) : '';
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
  if (reports.length === 0) return renderSoftware();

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
  $('byItem').replaceChildren(...[...agg.entries()].sort(([a], [b]) => (a.startsWith('PC') ? 0 : 1) - (b.startsWith('PC') ? 0 : 1) || a.localeCompare(b)).map(([code, a]) => {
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
  renderSoftware(); // 설치 현황 숫자가 결과에 따라 바뀐다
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
  const extra = (r.facts && r.facts.extra) || {};
  const asList = (v) => (Array.isArray(v) ? v : v ? [v] : []); // PowerShell 은 원소 1개짜리 배열을 풀어서 보낸다
  const fold = (title, rows) => h('details', { class: 'installed' }, h('summary', null, `${title} ${rows.length}개`), h('pre', null, rows.join('\n')));
  const who = `${r.subject.user_name} · ${d.hostname} · ${when(r)}`;
  const archive = h('button', null, '보관으로 이동');
  archive.addEventListener('click', () => askRemove([r.report_id], true, `이 결과 1건(${who})`));
  const remove = h('button', { class: 'danger' }, '삭제');
  remove.addEventListener('click', () => askRemove([r.report_id], false, `이 결과 1건(${who})`));
  return h('div', null,
    h('div', { class: 'toolbar first' },
      h('span', { class: 'sub' }, r.facts ? '' : '조회값이 없는 이전 형식의 결과입니다. 현재 기준으로 다시 판정할 수 없어 진단 당시 판정을 그대로 보여 줍니다.'),
      h('span', { class: 'spacer' }), archive, remove),
    h('dl', { class: 'info gap-top' }, ...info.flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
    fold('설치된 프로그램', installed),
    fold('자동 시작 항목', asList(extra.startup_items)),
    fold('브라우저 확장', asList(extra.browser_extensions)),
    h('div', { class: 'wrap gap-top' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, '코드'), h('th', null, '점검 항목'), h('th', null, '결과'), h('th', null, '현황 / 조치 방법'))),
      h('tbody', null, ...r.items.map((it) => h('tr', null,
        h('td', { class: 'nowrap' }, it.code), h('td', null, it.title), h('td', null, badge(it)),
        h('td', null, h('pre', null, it.current), it.remediation ? h('div', { class: 'note' }, '조치: ' + it.remediation) : '')))))));
}

// ---- 결과 빼기: 보관 이동 / 삭제 (한 건 또는 전체). 실행 전에 한 번 더 확인한다 ----
let pendingRemove = null;
function askRemove(ids, archive, label) {
  pendingRemove = { ids, archive };
  $('pcConfirmText').textContent = archive
    ? `${label}을 보관 폴더로 옮깁니다. 화면·보고서·S3 보관 대상에서 빠지며, 보관 폴더를 다시 가져오면 되돌릴 수 있습니다.`
    : `${label}을 삭제합니다. 되돌릴 수 없습니다. S3 에 올려 둔 사본은 지워지지 않으며 'S3 에서 내려받기' 를 하면 다시 들어옵니다.`;
  $('pcConfirmGo').textContent = archive ? '보관으로 이동' : '삭제';
  $('pcConfirmGo').className = archive ? 'primary' : 'primary danger';
  $('pcConfirm').hidden = false;
  $('pcConfirm').scrollIntoView({ block: 'nearest' });
  $('pcConfirmGo').focus();
}
$('pcConfirmCancel').addEventListener('click', () => { pendingRemove = null; $('pcConfirm').hidden = true; });
$('pcConfirmGo').addEventListener('click', (e) => act(e.currentTarget, async () => {
  const job = pendingRemove;
  pendingRemove = null;
  $('pcConfirm').hidden = true;
  if (!job) return;
  const done = await invoke('remove_results', { ids: job.ids, archive: job.archive });
  await refresh();
  message(job.archive ? `${done.count}건을 보관 폴더로 옮겼습니다: ${done.archive_dir}` : `${done.count}건을 삭제했습니다.`, 'ok');
}));
$('archiveAll').addEventListener('click', () => askRemove(null, true, `결과 전체 ${data.total_files}건(이전 진단 이력 포함)`));
$('deleteAll').addEventListener('click', () => askRemove(null, false, `결과 전체 ${data.total_files}건(이전 진단 이력 포함)`));
$('openArchive').addEventListener('click', () => invoke('open_archive_dir').catch((e) => message(String(e), 'err')));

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
// ---- 보고서: 만들 때마다 새 폴더에 저장하고 이력으로 관리한다 ----
async function loadReports() {
  const list = await invoke('report_history');
  $('reportCount').textContent = list.length ? String(list.length) : '';
  $('reportList').replaceChildren(...(list.length ? list.map((m) => {
    const open = h('button', { type: 'button' }, '열기');
    open.addEventListener('click', () => invoke('open_report', { id: m.id, folder: false }).catch((e) => message(String(e), 'err')));
    const folder = h('button', { type: 'button' }, '폴더');
    folder.addEventListener('click', () => invoke('open_report', { id: m.id, folder: true }).catch((e) => message(String(e), 'err')));
    const del = h('button', { type: 'button', class: 'danger' }, '삭제');
    let armed = null; // 한 번 더 눌러야 지운다
    del.addEventListener('click', async () => {
      if (!armed) {
        del.textContent = '한 번 더 누르면 삭제';
        armed = setTimeout(() => { armed = null; del.textContent = '삭제'; }, 4000);
        return;
      }
      clearTimeout(armed);
      try {
        await invoke('delete_report', { id: m.id });
        message('보고서를 삭제했습니다.', 'ok');
      } catch (e) {
        message(String(e), 'err');
      }
      loadReports().catch((e) => message(String(e), 'err'));
    });
    return h('tr', null,
      h('td', { class: 'nowrap' }, m.created_at.slice(0, 19).replace('T', ' ')),
      h('td', null, m.title || h('span', { class: 'sub' }, '(제목 없음)'), h('div', { class: 'note' }, m.basis)),
      h('td', { class: 'nowrap' }, m.scope === 'all' ? '전체 이력' : 'PC별 최신'),
      h('td', { class: 'num' }, `${m.count}건`), h('td', { class: 'num' }, String(m.fail_pcs)), h('td', { class: 'num' }, String(m.fail_items)),
      h('td', { class: 'num' }, String(m.manual_items)), h('td', { class: 'num' }, m.avg_score.toFixed(1)),
      h('td', { class: 'nowrap rowacts' }, open, folder, del));
  }) : [h('tr', null, h('td', { colspan: '9', class: 'sub' }, '아직 만든 보고서가 없습니다.'))]));
}
$('reportForm').addEventListener('submit', (e) => {
  e.preventDefault();
  act($('report'), async () => {
    const made = await invoke('make_report', { all: $('all').checked, title: $('reportTitle').value });
    $('reportTitle').value = '';
    await loadReports();
    message(`보고서를 만들어 열었습니다 (${made.count}건). 이력에 저장했습니다.`, 'ok');
  });
});
$('openDir').addEventListener('click', () => invoke('open_results_dir').catch((e) => message(String(e), 'err')));
$('openConfig').addEventListener('click', () => invoke('open_config_dir').catch((e) => message(String(e), 'err')));
for (const [id, direction, label] of [['s3push', 'push', 'S3 에 보관하는 중…'], ['s3pull', 'pull', 'S3 에서 내려받는 중…']]) {
  $(id).addEventListener('click', (e) => act(e.currentTarget, async () => {
    message(label, 'info');
    try {
      message(await invoke('s3_sync', { direction }), 'ok');
      await refresh();
      await loadReports(); // 내려받은 보고서가 이력에 들어온다
    } finally {
      loadS3(); // 실패한 작업도 이력에 남는다
    }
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
  $('p_internal_checks').checked = p.internal_checks;
}
$('policyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const policy = { screen_lock_seconds: Number($('p_screen_lock_minutes').value) * 60, check_default_shares: $('p_check_default_shares').checked, internal_checks: $('p_internal_checks').checked };
  for (const k of POLICY_NUMBERS) policy[k] = Number($('p_' + k).value);
  try {
    renderPolicy(await invoke('save_policy', { policy }));
    await refresh(); // 취합한 결과가 새 기준으로 다시 판정된다
    message('판정 기준을 저장했습니다. 가져온 결과를 새 기준으로 다시 판정했습니다.', 'ok');
  } catch (err) {
    message(String(err), 'err');
  }
});

// ---- 소프트웨어 관리: 비인가 소프트웨어(PC-17), 필수 보안 프로그램(IN-01), 최소 버전(IN-02) ----
let sw = null;
const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();
const splitNames = (text) => text.split(/[,\n]/).map((t) => t.trim()).filter(Boolean);
const asArray = (v) => (Array.isArray(v) ? v : v ? [v] : []);
const owner = (r) => `${r.subject.user_name} (${r.device.hostname})`;

/** 판정과 같은 규칙: 대소문자 무시 부분 일치, 4글자 이하 영문 키워드는 단어 단위 */
function nameMatches(name, keyword) {
  const low = String(name).toLowerCase();
  const k = keyword.trim().toLowerCase();
  if (!k) return false;
  return k.length <= 4 && /^[\x00-\x7f]*$/.test(k) ? low.split(/[^\p{L}\p{N}]+/u).includes(k) : low.includes(k);
}
const installedOf = (r) => asArray(r.facts && r.facts.installed_software);
const reportsWith = (keyword) => (data ? data.reports.filter((r) => installedOf(r).some((n) => nameMatches(n, keyword))) : []);

function chip(text, cls, title, onClick, count) {
  const b = h('button', { type: 'button', class: 'chip ' + cls, title }, text, count ? h('span', { class: 'n' }, String(count)) : '');
  b.addEventListener('click', onClick);
  return b;
}
const emptyRow = (cols, text) => h('tr', null, h('td', { colspan: String(cols), class: 'sub' }, text));

function showSoftwareSection(name) {
  for (const b of document.querySelectorAll('.seg [data-sw]')) {
    const on = b.dataset.sw === name;
    b.setAttribute('aria-selected', String(on));
    $('sw-' + b.dataset.sw).hidden = !on;
  }
  try { localStorage.setItem('swSection', name); } catch (e) { /* 무시 */ }
}
for (const b of document.querySelectorAll('.seg [data-sw]')) b.addEventListener('click', () => showSoftwareSection(b.dataset.sw));
{
  let saved = null;
  try { saved = localStorage.getItem('swSection'); } catch (e) { /* 무시 */ }
  showSoftwareSection(['watch', 'required', 'versions', 'all'].includes(saved) ? saved : 'watch');
}

function renderSoftware() {
  if (!sw) return;
  const q = $('swFilter').value.trim().toLowerCase();
  const shown = (k) => !q || k.toLowerCase().includes(q);
  const excluded = (k) => sw.exclude.some((x) => same(x, k));
  const activeBase = sw.base.filter((k) => !excluded(k));
  const offBase = sw.base.filter(excluded);

  // 입력 자동 완성: 가져온 결과에 실제로 설치되어 있는 프로그램 이름
  const names = new Set();
  for (const r of (data ? data.reports : [])) for (const n of installedOf(r)) if (names.size < 3000) names.add(n);
  $('swNames').replaceChildren(...[...names].sort().map((n) => h('option', { value: n })));

  // ---- 비인가 소프트웨어 ----
  $('swWatchCount').textContent = String(activeBase.length + sw.add.length);
  $('swWatchSummary').textContent = `감시 중 ${activeBase.length + sw.add.length}개 (기본 ${activeBase.length} · 직접 추가 ${sw.add.length}) · 제외 ${offBase.length}개`;
  $('swReset').disabled = sw.add.length === 0 && sw.exclude.length === 0;
  const active = [
    ...activeBase.filter(shown).map((k) => chip(k, '', '기본 목록 — 누르면 제외', () => saveSoftware(sw.add, [...sw.exclude, k]), reportsWith(k).length)),
    ...sw.add.filter(shown).map((k) => chip(k + ' ×', 'added', '직접 추가 — 누르면 삭제', () => saveSoftware(sw.add.filter((x) => !same(x, k)), sw.exclude), reportsWith(k).length)),
  ];
  $('swActive').replaceChildren(...(active.length ? active : [h('span', { class: 'sub' }, q ? '찾는 이름이 없습니다.' : '없음')]));
  const off = offBase.filter(shown).map((k) => chip(k, 'off', '제외됨 — 누르면 다시 감시', () => saveSoftware(sw.add, sw.exclude.filter((x) => !same(x, k))), reportsWith(k).length));
  $('swExcluded').replaceChildren(...(off.length ? off : [h('span', { class: 'sub' }, '없음')]));
  const hits = [...activeBase, ...sw.add].map((k) => [k, reportsWith(k)]).filter(([, rs]) => rs.length).sort((a, b) => b[1].length - a[1].length);
  $('swHits').replaceChildren(...(hits.length
    ? hits.map(([k, rs]) => h('tr', null, h('td', { class: 'nowrap' }, k), h('td', { class: 'num' }, String(rs.length)), h('td', null, rs.map(owner).join(', '))))
    : [emptyRow(3, data && data.reports.length ? '발견된 비인가 소프트웨어가 없습니다.' : '가져온 결과가 없습니다.')]));

  // ---- 필수 보안 프로그램 ----
  $('swRequiredCount').textContent = sw.required.length ? String(sw.required.length) : '';
  $('reqList').replaceChildren(...(sw.required.length
    ? sw.required.map((k) => chip(k + ' ×', 'added', '누르면 삭제', () => saveRules(sw.required.filter((x) => !same(x, k)), sw.min_versions)))
    : [h('span', { class: 'sub' }, '지정한 프로그램이 없습니다. IN-01 은 판정하지 않습니다.')]));
  const total = data ? data.reports.length : 0;
  $('reqHits').replaceChildren(...(sw.required.length
    ? sw.required.map((k) => {
      const has = reportsWith(k);
      const missing = (data ? data.reports : []).filter((r) => !has.includes(r));
      return h('tr', null, h('td', { class: 'nowrap' }, k), h('td', { class: 'num' }, String(has.length)), h('td', { class: 'num' }, String(total - has.length)),
        h('td', null, missing.length ? missing.map(owner).join(', ') : '-'));
    })
    : [emptyRow(4, '지정한 프로그램이 없습니다.')]));

  // ---- 최소 버전 ----
  $('swVersionsCount').textContent = sw.min_versions.length ? String(sw.min_versions.length) : '';
  $('verList').replaceChildren(...(sw.min_versions.length
    ? sw.min_versions.map(([name, min]) => {
      const seen = new Map(); // 버전 → PC 수
      let below = 0;
      for (const r of (data ? data.reports : [])) {
        const versions = asArray(r.facts && r.facts.extra && r.facts.extra.software_versions).filter((v) => v && nameMatches(v.name, name));
        for (const v of versions) seen.set(v.version, (seen.get(v.version) || 0) + 1);
        if (r.items.some((i) => i.code === 'IN-02' && i.result === 'FAIL' && i.current.split('기준 충족')[0].toLowerCase().includes(name.toLowerCase()))) below += 1;
      }
      const remove = h('button', { type: 'button', class: 'danger' }, '삭제');
      remove.addEventListener('click', () => saveRules(sw.required, sw.min_versions.filter(([n]) => !same(n, name))));
      return h('tr', null, h('td', null, name), h('td', { class: 'nowrap' }, min + ' 이상'), h('td', { class: 'num' }, String(below)),
        h('td', null, seen.size ? [...seen.entries()].map(([v, n]) => `${v} (${n}대)`).join(', ') : '-'), h('td', { class: 'nowrap' }, remove));
    })
    : [emptyRow(5, '지정한 기준이 없습니다. IN-02 는 판정하지 않습니다.')]));

  renderAllSoftware();
}

// ---- 전체 설치 프로그램: 모든 PC 의 설치 목록을 합쳐 보여 주고 바로 감시·필수 목록에 넣는다 ----
const ALL_LIMIT = 300;
function renderAllSoftware() {
  if (!sw) return;
  const byName = new Map(); // 이름 → 설치된 결과들
  for (const r of (data ? data.reports : [])) for (const n of new Set(installedOf(r))) {
    if (!byName.has(n)) byName.set(n, []);
    byName.get(n).push(r);
  }
  $('swAllCount').textContent = byName.size ? String(byName.size) : '';
  const watching = [...sw.base.filter((k) => !sw.exclude.some((x) => same(x, k))), ...sw.add];
  const q = $('allFilter').value.trim().toLowerCase();
  let rows = [...byName.entries()].map(([name, rs]) => ({
    name, rs,
    watch: watching.find((k) => nameMatches(name, k)),
    required: sw.required.find((k) => nameMatches(name, k)),
  }));
  if ($('allUnlisted').checked) rows = rows.filter((x) => !x.watch && !x.required);
  if (q) rows = rows.filter((x) => x.name.toLowerCase().includes(q) || x.rs.some((r) => owner(r).toLowerCase().includes(q)));
  const sort = $('allSort').value;
  rows.sort((a, b) => (sort === 'name' ? 0 : sort === 'rare' ? a.rs.length - b.rs.length : b.rs.length - a.rs.length) || a.name.localeCompare(b.name));
  $('allSummary').textContent = byName.size
    ? `프로그램 ${byName.size}종 중 ${rows.length}종` + (rows.length > ALL_LIMIT ? ` (앞의 ${ALL_LIMIT}종만 표시 — 찾기로 좁혀 보세요)` : '')
    : '';
  $('allList').replaceChildren(...(rows.length ? rows.slice(0, ALL_LIMIT).map((x) => {
    const actions = [];
    if (!x.watch) {
      const b = h('button', { type: 'button' }, '비인가로 추가');
      b.addEventListener('click', () => {
        // 기본 목록에서 제외해 둔 이름이면 제외를 풀고, 아니면 새로 넣는다
        const base = sw.base.find((k) => nameMatches(x.name, k));
        saveSoftware(base ? sw.add : [...sw.add, x.name], base ? sw.exclude.filter((e) => !same(e, base)) : sw.exclude);
      });
      actions.push(b);
    }
    if (!x.required) {
      const b = h('button', { type: 'button' }, '필수로 추가');
      b.addEventListener('click', () => saveRules([...sw.required, x.name], sw.min_versions));
      actions.push(b);
    }
    const state = [x.watch ? h('span', { class: 'b manual', title: `감시 이름: ${x.watch}` }, '비인가 감시 중') : '', x.required ? h('span', { class: 'b pass', title: `필수 이름: ${x.required}` }, '필수') : ''];
    return h('tr', null, h('td', null, x.name), h('td', { class: 'num' }, String(x.rs.length)),
      h('td', null, x.rs.slice(0, 8).map(owner).join(', ') + (x.rs.length > 8 ? ` 외 ${x.rs.length - 8}대` : '')),
      h('td', { class: 'nowrap' }, ...state), h('td', { class: 'nowrap rowacts' }, ...actions));
  }) : [emptyRow(5, byName.size ? '조건에 맞는 프로그램이 없습니다.' : '설치 프로그램 조회값이 있는 결과가 없습니다.')]));
}
for (const [id, type] of [['allFilter', 'input'], ['allUnlisted', 'change'], ['allSort', 'change']]) $(id).addEventListener(type, renderAllSoftware);

async function saveSoftware(add, exclude) {
  try {
    sw = await invoke('save_software_policy', { add, exclude });
    await refresh(); // 취합한 결과의 PC-17 판정이 새 목록으로 바뀐다
    const hit = data.reports.filter((r) => r.items.some((i) => i.code === 'PC-17' && i.result !== 'PASS' && i.result !== 'NA')).length;
    message(data.reports.length
      ? `비인가 소프트웨어 목록을 저장하고 가져온 결과 ${data.reports.length}건의 PC-17 을 바로 다시 판정했습니다. 감시 대상이 설치된 PC: ${hit}대`
      : '비인가 소프트웨어 목록을 저장했습니다. 결과를 가져오면 이 목록으로 판정합니다.', 'ok');
  } catch (e) {
    message(String(e), 'err');
  }
}

async function saveRules(required, minVersions) {
  try {
    sw = await invoke('save_software_rules', { required, minVersions });
    await refresh(); // IN-01 / IN-02 가 새 기준으로 다시 판정된다
    message('저장했습니다. 가져온 결과의 내규 항목(IN-01, IN-02)을 바로 다시 판정했습니다.', 'ok');
  } catch (e) {
    message(String(e), 'err');
  }
}

$('swForm').addEventListener('submit', (e) => {
  e.preventDefault();
  if (!sw) return;
  const names = splitNames($('swInput').value);
  if (!names.length) return;
  $('swInput').value = '';
  let { add, exclude } = sw;
  for (const k of names) {
    if (sw.base.some((x) => same(x, k))) exclude = exclude.filter((x) => !same(x, k)); // 기본 목록에 있는 이름이면 제외만 풀어 준다
    else if (!add.some((x) => same(x, k))) add = [...add, k];
  }
  saveSoftware(add, exclude);
});
$('swFilter').addEventListener('input', renderSoftware);
// 실수로 누르지 않도록 한 번 더 눌러야 되돌린다
let resetArmed = null;
$('swReset').addEventListener('click', () => {
  if (resetArmed) {
    clearTimeout(resetArmed);
    resetArmed = null;
    $('swReset').textContent = '기본값으로 되돌리기';
    return saveSoftware([], []);
  }
  $('swReset').textContent = '한 번 더 누르면 되돌립니다';
  resetArmed = setTimeout(() => { resetArmed = null; $('swReset').textContent = '기본값으로 되돌리기'; }, 4000);
});
$('reqForm').addEventListener('submit', (e) => {
  e.preventDefault();
  if (!sw) return;
  const names = splitNames($('reqInput').value).filter((k) => !sw.required.some((x) => same(x, k)));
  $('reqInput').value = '';
  if (names.length) saveRules([...sw.required, ...names], sw.min_versions);
});
$('verForm').addEventListener('submit', (e) => {
  e.preventDefault();
  if (!sw) return;
  const [name, min] = [$('verName').value.trim(), $('verMin').value.trim()];
  if (!name || !min) return;
  $('verName').value = $('verMin').value = '';
  saveRules(sw.required, [...sw.min_versions.filter(([n]) => !same(n, name)), [name, min]]);
});
$('exportConfig').addEventListener('click', (e) => act(e.currentTarget, async () => {
  const path = await invoke('export_client_config');
  if (path) message(`판정 기준 파일을 저장했습니다: ${path}\n임직원이 클라이언트의 '판정 기준 파일 불러오기' 로 적용할 수 있습니다.`, 'ok');
}));

// ---- S3 보관 설정 (액세스 키는 화면으로 다루지 않는다) ----
const S3_FIELDS = ['bucket', 'region', 'prefix', 'profile', 'endpoint'];
function renderS3(s) {
  for (const k of S3_FIELDS) $('s3_' + k).value = s[k];
  $('s3Test').disabled = !s.bucket;
  $('s3State').textContent = !s.bucket ? 'S3 보관을 쓰지 않습니다.'
    : s.key_in_file ? '설정 파일에 액세스 키가 직접 적혀 있습니다. 프로필이나 환경변수로 옮기는 것을 권장합니다.' : '';
}
$('s3Form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const settings = Object.fromEntries(S3_FIELDS.map((k) => [k, $('s3_' + k).value]));
  try {
    renderS3(await invoke('save_s3_settings', { settings }));
    await refresh(); // S3 보관 / 내려받기 버튼 상태가 바뀐다
    loadS3();
    message(data.s3_location ? `S3 설정을 저장했습니다: ${data.s3_location}\n'연결 확인' 으로 접속을 확인해 보세요.` : 'S3 설정을 저장했습니다. 버킷이 비어 있어 S3 보관을 쓰지 않습니다.', 'ok');
  } catch (err) {
    message(String(err), 'err');
  }
});
$('s3Test').addEventListener('click', (e) => act(e.currentTarget, async () => {
  message('S3 에 연결하는 중…', 'info');
  message(await invoke('s3_test'), 'ok');
}));

// ---- S3 보관 탭: 보관 상태(결과 폴더 ↔ 버킷 비교)와 작업 이력 ----
const S3_STATE = { local: ['manual', '미보관'], remote: ['na', 'S3 에만 있음'], synced: ['pass', '보관됨'] };
function s3StatusMessage(text, kind) {
  $('s3StatusMsg').textContent = text || '';
  $('s3StatusMsg').className = 'msg ' + (kind || 'info');
  $('s3StatusMsg').hidden = !text;
}
async function loadS3History() {
  const events = await invoke('s3_history');
  $('s3History').replaceChildren(...(events.length ? events.map((ev) => h('tr', null,
    h('td', { class: 'nowrap' }, ev.at.slice(0, 19).replace('T', ' ')),
    h('td', { class: 'nowrap' }, ev.direction === 'push' ? '보관 (올리기)' : '내려받기'),
    h('td', { class: 'num' }, String(ev.new)), h('td', { class: 'num' }, String(ev.skipped)), h('td', { class: 'num' }, String(ev.reports_new || 0)),
    h('td', null, ev.location),
    h('td', null, ev.error ? h('span', { class: 'b fail' }, '실패') : h('span', { class: 'b pass' }, '완료'), ev.error ? h('div', { class: 'note' }, ev.error) : '')))
    : [h('tr', null, h('td', { colspan: '7', class: 'sub' }, '아직 실행한 작업이 없습니다.'))]));
}
async function loadS3Status() {
  $('s3Where').textContent = (data && data.s3_location) || '';
  $('s3Tiles').replaceChildren();
  $('s3FilesWrap').hidden = true;
  if (!data) return; // 아직 첫 조회 전
  if (!data.s3_location) return s3StatusMessage('S3 버킷이 설정되지 않았습니다. 아래 S3 설정에서 버킷을 입력해 저장하세요.');
  s3StatusMessage('S3 와 비교하는 중…');
  $('s3Refresh').disabled = true;
  try {
    const st = await invoke('s3_status');
    const count = (state) => st.files.filter((f) => f.state === state).length;
    const tiles = [['보관됨', count('synced')], ['미보관 (이 PC 에만 있음)', count('local')], ['S3 에만 있음', count('remote')]];
    $('s3Tiles').replaceChildren(...tiles.map(([k, v]) => h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, `${v}건`))));
    $('s3Files').replaceChildren(...st.files.map((f) => h('tr', null,
      h('td', null, h('span', { class: 'b ' + S3_STATE[f.state][0] }, S3_STATE[f.state][1])),
      h('td', null, f.name), h('td', { class: 'nowrap' }, f.user || '-'), h('td', null, f.hostname || '-'),
      h('td', { class: 'nowrap' }, f.diagnosed_at ? f.diagnosed_at.slice(0, 19).replace('T', ' ') : '-'))));
    $('s3FilesWrap').hidden = st.files.length === 0;
    s3StatusMessage(st.files.length ? '' : '이 PC 와 S3 어디에도 결과 파일이 없습니다.');
  } catch (e) {
    s3StatusMessage(String(e), 'err');
  } finally {
    $('s3Refresh').disabled = false;
  }
}
function loadS3() {
  loadS3History().catch((e) => message(String(e), 'err'));
  return loadS3Status();
}
$('s3Refresh').addEventListener('click', loadS3);

// ---- 탭 ----
const tabs = [...document.querySelectorAll('.tabs [role="tab"]')];
function showTab(name) {
  if (!tabs.some((t) => t.dataset.tab === name)) name = tabs[0].dataset.tab;
  for (const t of tabs) {
    const on = t.dataset.tab === name;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    $('panel-' + t.dataset.tab).hidden = !on;
  }
  if (name === 's3') loadS3(); // 탭을 열 때만 버킷을 조회한다
  try { localStorage.setItem('tab', name); } catch (e) { /* 저장 못 해도 동작에는 지장 없음 */ }
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => showTab(t.dataset.tab));
  t.addEventListener('keydown', (e) => {
    const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = tabs[(i + step + tabs.length) % tabs.length];
    showTab(next.dataset.tab);
    next.focus();
  });
});
let savedTab = null;
try { savedTab = localStorage.getItem('tab'); } catch (e) { /* 무시 */ }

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

// ---- 앱 잠금: 비밀번호, 자동 잠금 ----
// 잠금은 백엔드가 강제한다 (잠긴 동안 모든 명령이 거부되고 개인키는 메모리에 없다). 화면은 그 상태를 보여 줄 뿐이다.
let lockInfo = { enabled: false, locked: false, wait_seconds: 0 };
let lastActivity = Date.now();
const AUTO_LOCK_DEFAULT = 5;
function autoLockMinutes() {
  let v = null;
  try { v = localStorage.getItem('autoLockMinutes'); } catch (e) { /* 무시 */ }
  const n = v === null ? AUTO_LOCK_DEFAULT : Number(v);
  return Number.isFinite(n) && n >= 0 ? n : AUTO_LOCK_DEFAULT;
}
function lockError(text) {
  $('lockErr').textContent = text || '';
  $('lockErr').hidden = !text;
}
function pwMessage(text, kind) {
  $('pwMsg').textContent = text || '';
  $('pwMsg').className = 'msg ' + (kind || 'info');
  $('pwMsg').hidden = !text;
}
function renderLock() {
  const on = lockInfo.enabled;
  $('lockNow').hidden = $('lockNow2').hidden = !on;
  $('pwCurrentField').hidden = !on;
  $('pwCurrent').required = on;
  $('pwRemove').hidden = !on;
  $('pwSubmit').textContent = on ? '비밀번호 변경' : '비밀번호 설정';
  $('pwState').textContent = on ? '비밀번호가 설정되어 있습니다. 개인키 파일은 이 비밀번호로 암호화되어 있습니다.' : '비밀번호가 설정되어 있지 않습니다. 이 PC 에 로그인한 사람은 누구나 앱을 열 수 있습니다.';
  $('autoLock').disabled = !on;
  $('autoLock').value = String(autoLockMinutes());
}
// 잠글 때는 화면을 새로 불러와 조회해 둔 결과를 웹뷰 메모리에서도 비운다
async function lockApp() {
  try { await invoke('lock_now'); } finally { location.reload(); }
}
function start() {
  $('lock').hidden = true;
  $('app').hidden = false;
  renderLock();
  invoke('policy').then(renderPolicy).catch((e) => message(String(e), 'err'));
  invoke('software_policy').then((p) => { sw = p; renderSoftware(); }).catch((e) => message(String(e), 'err'));
  invoke('s3_settings').then(renderS3).catch((e) => message(String(e), 'err'));
  loadReports().catch((e) => message(String(e), 'err'));
  showTab(savedTab);
  refresh().then(() => { if (!$('panel-s3').hidden) loadS3(); });
}
function showLockScreen() {
  $('app').hidden = true;
  $('lock').hidden = false;
  lockError(lockInfo.wait_seconds > 0 ? `비밀번호를 여러 번 틀렸습니다. ${lockInfo.wait_seconds}초 뒤에 다시 시도해 주세요.` : '');
  $('lockPassword').focus();
}
$('lockForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const password = $('lockPassword').value;
  if (!password) return;
  $('lockSubmit').disabled = true;
  lockError('');
  try {
    lockInfo = await invoke('unlock', { password });
    $('lockPassword').value = '';
    lastActivity = Date.now();
    start();
  } catch (err) {
    lockError(String(err));
    $('lockPassword').select();
  } finally {
    $('lockSubmit').disabled = false;
  }
});
$('lockNow').addEventListener('click', lockApp);
$('lockNow2').addEventListener('click', lockApp);
$('pwForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const [current, next, again] = [$('pwCurrent').value, $('pwNew').value, $('pwNew2').value];
  if (next !== again) return pwMessage('새 비밀번호와 확인 값이 서로 다릅니다.', 'err');
  $('pwSubmit').disabled = true;
  pwMessage('처리하는 중…');
  try {
    const was = lockInfo.enabled;
    lockInfo = await invoke('set_password', { current, new: next });
    for (const id of ['pwCurrent', 'pwNew', 'pwNew2']) $(id).value = '';
    renderLock();
    pwMessage(was ? '비밀번호를 바꿨습니다.' : '비밀번호를 설정했습니다. 다음 실행부터 비밀번호를 물어봅니다. 잊어버리면 개인키를 복구할 수 없으니 안전한 곳에 따로 보관하세요.', 'ok');
  } catch (err) {
    pwMessage(String(err), 'err');
  } finally {
    $('pwSubmit').disabled = false;
  }
});
$('pwRemove').addEventListener('click', async () => {
  const current = $('pwCurrent').value;
  if (!current) { pwMessage('해제하려면 현재 비밀번호를 입력해 주세요.', 'err'); return $('pwCurrent').focus(); }
  $('pwRemove').disabled = true;
  pwMessage('처리하는 중…');
  try {
    lockInfo = await invoke('set_password', { current, new: '' });
    for (const id of ['pwCurrent', 'pwNew', 'pwNew2']) $(id).value = '';
    renderLock();
    pwMessage('비밀번호를 해제했습니다. 개인키 파일은 암호화되지 않은 상태로 돌아갔습니다.', 'ok');
  } catch (err) {
    pwMessage(String(err), 'err');
  } finally {
    $('pwRemove').disabled = false;
  }
});
$('autoLock').addEventListener('change', () => {
  try { localStorage.setItem('autoLockMinutes', $('autoLock').value); } catch (e) { /* 무시 */ }
  lastActivity = Date.now();
});
for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel']) {
  window.addEventListener(type, () => { lastActivity = Date.now(); }, { passive: true, capture: true });
}
setInterval(() => {
  const minutes = autoLockMinutes();
  if (lockInfo.enabled && !lockInfo.locked && minutes > 0 && Date.now() - lastActivity >= minutes * 60000) lockApp();
}, 5000);

invoke('lock_state').then((st) => {
  lockInfo = st;
  if (st.locked) showLockScreen(); else start();
}).catch((e) => { $('app').hidden = false; message(String(e), 'err'); });
