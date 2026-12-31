'use strict';
const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

/** 요소 생성. 모든 값은 textContent 로만 넣는다. */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) el.append(c instanceof Node ? c : document.createTextNode(c ?? ''));
  return el;
}

const BADGE = { PASS: 'pass', FAIL: 'fail', MANUAL: 'manual', NA: 'na' };
const badge = (item) => h('span', { class: 'b ' + (BADGE[item.result] || 'na') }, item.result_label);

function showError(text) {
  $('error').textContent = text;
  $('error').hidden = !text;
}

function validEmail(v) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
}

async function run() {
  const name = $('name').value.trim();
  const email = $('email').value.trim();
  showError('');
  if (!name) return showError('사용자 이름을 입력해 주세요.');
  if (!validEmail(email)) return showError('이메일 형식이 올바르지 않습니다. (예: hong@example.com)');

  $('run').disabled = true;
  $('progress').hidden = false;
  $('result').hidden = true;
  try {
    render(await invoke('diagnose'));
  } catch (e) {
    showError('진단에 실패했습니다.\n' + e);
  } finally {
    $('run').disabled = false;
    $('run').textContent = '다시 진단';
    $('progress').hidden = true;
  }
}

function render(result) {
  const { diagnosis, summary } = result;
  const d = diagnosis.device;
  const rows = [
    ['PC 이름', d.hostname],
    ['운영체제', `${d.os_name} ${d.os_version} (${d.os_build})`],
    ['로그인 계정', d.login_account],
    ['MAC 주소', d.mac_address || '-'],
    ['모델 / 시리얼', `${d.model || '-'} / ${d.serial_number || '-'}`],
  ];
  $('device').replaceChildren(...rows.flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)]));

  $('ip').value = d.ip_address;
  $('ips').replaceChildren(...d.ip_candidates.map((ip) => h('option', { value: ip })));
  $('adminNote').hidden = !(d.os_family === 'windows' && !d.elevated);

  const tiles = [['양호', summary.pass], ['취약', summary.fail], ['수동 확인', summary.manual], ['해당없음', summary.na]];
  $('tiles').replaceChildren(...tiles.map(([k, v]) => h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, String(v)))));

  $('items').replaceChildren(...diagnosis.items.map((it) =>
    h('details', { class: 'item', open: it.result === 'FAIL' },
      h('summary', null, h('span', { class: 'code' }, it.code), h('span', { class: 'title' }, it.title), badge(it)),
      h('div', { class: 'body' },
        h('pre', null, it.current),
        h('div', { class: 'note' }, '기준: ' + it.criteria),
        h('div', { class: 'note' }, `근거: ISMS-P ${it.isms_p}` + (it.kisa && it.kisa !== '-' ? ` · KISA 2026 상세가이드 ${it.kisa}` : '')),
        it.remediation ? h('div', { class: 'note' }, '조치: ' + it.remediation) : ''))));

  renderFix(result.actions, result.remediations);
  $('saved').hidden = true;
  $('reveal').hidden = true;
  $('result').hidden = false;
}

// ---- 취약점 조치 ----
const VERDICT = { PASS: ['pass', '양호'], FAIL: ['fail', '취약'], MANUAL: ['manual', '수동'], NA: ['na', '해당없음'] };
const verdictBadge = (v) => h('span', { class: 'b ' + (VERDICT[v] || VERDICT.NA)[0] }, (VERDICT[v] || VERDICT.NA)[1]);
let autoActions = [];

function selectedIds() {
  return [...document.querySelectorAll('#autoList input:checked')].map((el) => el.value);
}

function updateFixCount() {
  const n = selectedIds().length;
  $('fixCount').textContent = `${n}개 선택`;
  $('fixRun').disabled = n === 0;
  $('fixConfirm').hidden = true;
}

function actionText(a) {
  return h('div', { class: 'text' },
    h('div', { class: 'name' }, a.title, h('span', { class: 'codes' }, a.codes.join(', '))),
    h('div', { class: 'note' }, a.detail),
    a.warning ? h('div', { class: 'warn' }, '주의: ' + a.warning) : '');
}

function renderFix(actions, remediations) {
  autoActions = actions.filter((a) => a.auto);
  const guides = actions.filter((a) => !a.auto);
  $('fix').hidden = actions.length === 0 && remediations.length === 0;

  $('autoBox').hidden = autoActions.length === 0;
  $('autoList').replaceChildren(...autoActions.map((a) => {
    const box = h('input', { type: 'checkbox', value: a.id, id: 'fix-' + a.id, checked: a.default_selected });
    box.addEventListener('change', updateFixCount);
    return h('label', { class: 'action', for: 'fix-' + a.id }, box, actionText(a));
  }));
  updateFixCount();

  $('guideBox').hidden = guides.length === 0;
  $('guideList').replaceChildren(...guides.map((a) => {
    const open = h('button', null, '설정 열기');
    open.addEventListener('click', () => invoke('open_settings', { id: a.id }).catch((e) => fixMessage(String(e), 'err')));
    return h('div', { class: 'action' }, actionText(a), open);
  }));

  $('logBox').hidden = remediations.length === 0;
  $('logList').replaceChildren(...remediations.map((r) => h('tr', null,
    h('td', { class: 'nowrap' }, r.code), h('td', null, r.title), h('td', null, r.action),
    h('td', null, verdictBadge(r.before)), h('td', null, verdictBadge(r.after)))));
}

function fixMessage(text, kind) {
  $('fixMsg').textContent = text || '';
  $('fixMsg').className = 'msg ' + (kind || 'info');
  $('fixMsg').hidden = !text;
}

function askFix() {
  const chosen = autoActions.filter((a) => selectedIds().includes(a.id));
  $('fixConfirmText').textContent =
    `아래 ${chosen.length}개 항목의 PC 설정을 변경합니다. 실행하면 관리자 권한 승인 창이 뜹니다.\n` +
    chosen.map((a) => `· ${a.title}: ${a.detail}`).join('\n');
  $('fixConfirm').hidden = false;
}

async function runFix() {
  const ids = selectedIds();
  const before = ids.length;
  fixMessage('');
  $('fixConfirm').hidden = true;
  $('fixProgress').hidden = false;
  $('fixRun').disabled = true;
  try {
    const result = await invoke('remediate_selected', { ids });
    render(result);
    const still = result.actions.filter((a) => a.auto && ids.includes(a.id));
    fixMessage(still.length === 0
      ? `선택한 ${before}개 항목을 조치했습니다. 재진단 결과가 위에 반영되었습니다.`
      : `조치를 실행했지만 ${still.length}개 항목은 아직 해결되지 않았습니다: ${still.map((a) => a.title).join(', ')}\n각 항목의 안내를 확인해 직접 조치해 주세요.`,
      still.length === 0 ? 'ok' : 'warn');
  } catch (e) {
    fixMessage(String(e), 'err');
    updateFixCount();
  } finally {
    $('fixProgress').hidden = true;
  }
}

async function save() {
  showError('');
  try {
    const saved = await invoke('save', { name: $('name').value, email: $('email').value, ip: $('ip').value });
    if (!saved) return; // 저장 창에서 취소
    $('saved').textContent = `저장했습니다: ${saved.path}\n` +
      (saved.encrypted ? '암호화된 파일입니다. 보안 담당자의 키로만 열 수 있습니다.\n' : '암호화 공개키가 설정되지 않아 평문으로 저장했습니다. 전달·보관에 주의하세요.\n') +
      '이 파일을 보안 담당자에게 제출해 주세요.';
    $('saved').hidden = false;
    $('reveal').hidden = false;
  } catch (e) {
    showError(String(e));
    $('error').scrollIntoView({ block: 'center' });
  }
}

$('run').addEventListener('click', run);
$('save').addEventListener('click', save);
$('fixRun').addEventListener('click', askFix);
$('fixGo').addEventListener('click', runFix);
$('fixCancel').addEventListener('click', () => { $('fixConfirm').hidden = true; });
$('importConfig').addEventListener('click', async () => {
  try {
    const imported = await invoke('import_config');
    if (!imported) return; // 선택 창에서 취소
    if (imported.result) {
      render(imported.result); // 조회해 둔 값을 새 기준으로 바로 다시 판정한 결과
      $('importMsg').textContent = '판정 기준을 불러와 현재 진단 결과에 바로 적용했습니다. 이미 저장한 파일이 있으면 다시 저장해 주세요.';
    } else {
      $('importMsg').textContent = '판정 기준을 불러왔습니다. 진단을 시작하면 새 기준이 적용됩니다.';
    }
  } catch (e) {
    $('importMsg').textContent = '불러오지 못했습니다: ' + e;
  }
});
$('reveal').addEventListener('click', () => invoke('reveal_saved').catch((e) => showError(String(e))));
for (const id of ['name', 'email']) $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
$('name').focus();
