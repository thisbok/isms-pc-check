//! 관리자 앱: 제출받은 진단 결과(JSON) 취합 → 현황 조회 → 보고서 생성 → S3 보관
//!
//! 취합 로직은 공통 라이브러리(isms-pc-check)를 그대로 사용한다 (콘솔판 isms-admin 과 동일).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use isms_pc_check::collect::{self, ImportStats};
use isms_pc_check::config::{Config, Policy, CONFIG_FILE};
use isms_pc_check::model::Report;
use isms_pc_check::{checks, crypto, report, storage};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

fn err(e: impl std::fmt::Display) -> String {
    format!("{e:#}")
}

/// 앱 데이터 폴더 (macOS: ~/Library/Application Support/<id>, Windows: %APPDATA%\<id>)
fn data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(err)?;
    std::fs::create_dir_all(&dir).map_err(err)?;
    Ok(dir)
}

fn config_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(data_dir(app)?.join(CONFIG_FILE))
}

/// 복호화 키: 앱 데이터 폴더의 isms-admin.key
fn key_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(data_dir(app)?.join(crypto::KEY_FILE))
}

/// 개인키. 비밀번호로 잠근 키 파일은 잠금을 풀 때 복호화해 둔 내용을 쓴다 (디스크에는 암호화된 채로 둔다).
fn key(app: &AppHandle) -> Result<Option<age::pq::Identity>, String> {
    ensure_unlocked(app)?;
    let path = key_path(app)?;
    if !key_is_locked(&path) {
        return crypto::load_identity(&path).map_err(err);
    }
    let session = app.state::<Lock>();
    let session = session.0.lock().unwrap();
    let text = session.key_text.as_ref().ok_or(LOCKED)?;
    crypto::parse_identity(text).map(Some).map_err(err)
}

// ---- 앱 잠금 (비밀번호) -------------------------------------------------
//
// 비밀번호를 설정하면 개인키 파일(isms-admin.key)을 그 비밀번호로 암호화해 둔다 (age scrypt).
// 잠금 상태에서는 화면만 가리는 것이 아니라 모든 명령을 거부하고, 개인키는 메모리에도 없다.
// 키가 아직 없을 때도 비밀번호를 확인할 수 있도록 확인용 파일(admin-lock.age)을 함께 둔다.

const LOCKED: &str = "앱이 잠겨 있습니다. 비밀번호로 잠금을 풀어 주세요.";
const LOCK_FILE: &str = "admin-lock.age";
const LOCK_MARKER: &[u8] = b"isms-pc-check admin lock v1";
const MIN_PASSWORD_CHARS: usize = 8;
/// 연속으로 이만큼 틀리면 다음 시도까지 기다리게 한다
const FREE_ATTEMPTS: u32 = 5;

#[derive(Default)]
struct Session {
    /// 잠금을 푼 동안만 들고 있는 비밀번호 (새 키를 만들 때 그 키를 잠그는 데 쓴다)
    password: Option<String>,
    /// 복호화한 개인키 파일 내용
    key_text: Option<String>,
    fails: u32,
    blocked_until: Option<Instant>,
}

#[derive(Default)]
struct Lock(Mutex<Session>);

fn lock_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(data_dir(app)?.join(LOCK_FILE))
}

fn key_is_locked(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 32];
    std::fs::File::open(path).and_then(|mut f| f.read(&mut head)).map(|n| crypto::is_encrypted(&head[..n])).unwrap_or(false)
}

/// 비밀번호가 설정돼 있는지. 개인키가 잠겨 있으면 확인용 파일이 없어도 설정된 것으로 본다.
fn password_enabled(app: &AppHandle) -> Result<bool, String> {
    Ok(lock_path(app)?.is_file() || key_is_locked(&key_path(app)?))
}

fn ensure_unlocked(app: &AppHandle) -> Result<(), String> {
    if password_enabled(app)? && app.state::<Lock>().0.lock().unwrap().password.is_none() {
        return Err(LOCKED.into());
    }
    Ok(())
}

/// 다른 프로그램이 읽는 순간에도 반쪽짜리 파일이 보이지 않도록 임시 파일에 쓴 뒤 바꿔치기한다.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&tmp).and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all())).map_err(err)?;
    std::fs::rename(&tmp, path).map_err(err)
}

/// 비밀번호를 확인한다. 맞으면 복호화한 개인키 파일 내용(키가 잠겨 있을 때)을 돌려준다.
/// 개인키가 잠겨 있으면 그 파일이 기준이고, 아니면 확인용 파일로 확인한다.
fn check_password(key_file: &Path, lock_file: &Path, password: &str) -> Result<Option<String>, String> {
    if key_is_locked(key_file) {
        let plain = crypto::decrypt_with_passphrase(&std::fs::read(key_file).map_err(err)?, password).map_err(err)?;
        return String::from_utf8(plain).map(Some).map_err(|_| "키 파일 형식 오류".to_string());
    }
    let marker = crypto::decrypt_with_passphrase(&std::fs::read(lock_file).map_err(err)?, password).map_err(err)?;
    if marker != LOCK_MARKER {
        return Err("비밀번호가 올바르지 않습니다.".into());
    }
    Ok(None)
}

#[derive(Serialize)]
struct LockState {
    /// 비밀번호가 설정돼 있는지
    enabled: bool,
    locked: bool,
    /// 여러 번 틀려서 기다려야 하는 시간(초)
    wait_seconds: u64,
}

#[tauri::command]
fn lock_state(app: AppHandle, lock: State<'_, Lock>) -> Result<LockState, String> {
    let enabled = password_enabled(&app)?;
    let session = lock.0.lock().unwrap();
    let wait_seconds = session.blocked_until.map(|t| t.saturating_duration_since(Instant::now()).as_secs()).unwrap_or(0);
    Ok(LockState { enabled, locked: enabled && session.password.is_none(), wait_seconds })
}

#[tauri::command]
async fn unlock(app: AppHandle, lock: State<'_, Lock>, password: String) -> Result<LockState, String> {
    if !password_enabled(&app)? {
        return lock_state(app.clone(), lock);
    }
    if let Some(until) = lock.0.lock().unwrap().blocked_until {
        let left = until.saturating_duration_since(Instant::now()).as_secs();
        if left > 0 {
            return Err(format!("비밀번호를 여러 번 틀렸습니다. {left}초 뒤에 다시 시도해 주세요."));
        }
    }
    let (key_file, lock_file) = (key_path(&app)?, lock_path(&app)?);
    let attempt = password.clone();
    // scrypt 는 일부러 느리므로 화면이 멈추지 않게 따로 돌린다
    let checked = tauri::async_runtime::spawn_blocking(move || check_password(&key_file, &lock_file, &attempt)).await.map_err(err)?;
    {
        let mut session = lock.0.lock().unwrap();
        match checked {
            Ok(key_text) => {
                *session = Session { password: Some(password.clone()), key_text, ..Session::default() };
            }
            Err(e) => {
                session.fails += 1;
                if session.fails >= FREE_ATTEMPTS {
                    // 30초부터 두 배씩, 최대 10분
                    let secs = (30u64 << (session.fails - FREE_ATTEMPTS).min(5)).min(600);
                    session.blocked_until = Some(Instant::now() + Duration::from_secs(secs));
                }
                return Err(e);
            }
        }
    }
    // 확인용 파일이 없거나 예전 비밀번호의 것이면 다시 만든다 (비밀번호 변경 도중 중단된 경우)
    let lock_file = lock_path(&app)?;
    let stale = std::fs::read(&lock_file).ok().and_then(|b| crypto::decrypt_with_passphrase(&b, &password).ok()).is_none();
    if stale {
        write_private(&lock_file, &crypto::encrypt_with_passphrase(LOCK_MARKER, &password).map_err(err)?)?;
    }
    lock_state(app.clone(), lock)
}

/// 잠근다. 비밀번호와 복호화한 개인키를 메모리에서 지운다.
#[tauri::command]
fn lock_now(app: AppHandle, lock: State<'_, Lock>) -> Result<LockState, String> {
    {
        let mut session = lock.0.lock().unwrap();
        session.password = None;
        session.key_text = None;
    }
    lock_state(app.clone(), lock)
}

/// 비밀번호를 설정·변경하거나(new 가 있음) 해제한다(new 가 빈 값). 이미 설정돼 있으면 현재 비밀번호가 맞아야 한다.
#[tauri::command]
async fn set_password(app: AppHandle, lock: State<'_, Lock>, current: String, new: String) -> Result<LockState, String> {
    let (key_file, lock_file) = (key_path(&app)?, lock_path(&app)?);
    let enabled = password_enabled(&app)?;
    if !enabled && new.is_empty() {
        return lock_state(app.clone(), lock);
    }
    if !new.is_empty() && new.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!("비밀번호는 {MIN_PASSWORD_CHARS}자 이상으로 정해 주세요."));
    }
    if enabled {
        ensure_unlocked(&app)?;
    }
    let (kf, lf, cur, next) = (key_file.clone(), lock_file.clone(), current, new.clone());
    let key_text = tauri::async_runtime::spawn_blocking(move || -> Result<Option<String>, String> {
        // 현재 개인키 내용 (없으면 None)
        let plain = if enabled {
            check_password(&kf, &lf, &cur).map_err(|_| "현재 비밀번호가 올바르지 않습니다.".to_string())?
        } else if kf.is_file() {
            Some(std::fs::read_to_string(&kf).map_err(err)?)
        } else {
            None
        };
        // 개인키를 먼저 바꾸고 확인용 파일을 나중에 바꾼다. 도중에 중단돼도 개인키 쪽 비밀번호로 열린다.
        if next.is_empty() {
            if let Some(text) = &plain {
                write_private(&kf, text.as_bytes())?;
            }
            if lf.is_file() {
                std::fs::remove_file(&lf).map_err(err)?;
            }
        } else {
            if let Some(text) = &plain {
                write_private(&kf, &crypto::encrypt_with_passphrase(text.as_bytes(), &next).map_err(err)?)?;
            }
            write_private(&lf, &crypto::encrypt_with_passphrase(LOCK_MARKER, &next).map_err(err)?)?;
        }
        Ok(plain)
    })
    .await
    .map_err(err)??;
    {
        let mut session = lock.0.lock().unwrap();
        *session = if new.is_empty() { Session::default() } else { Session { password: Some(new), key_text, ..Session::default() } };
    }
    lock_state(app.clone(), lock)
}

fn load_config(app: &AppHandle) -> Result<Config, String> {
    ensure_unlocked(app)?;
    let p = config_path(app)?;
    Config::load(p.is_file().then_some(p.as_path())).map(|(c, _)| c).map_err(err)
}

/// 취합한 결과를 모아 두는 폴더. 설정의 [output] dir 이 절대 경로면 그곳을 쓴다.
fn results_dir(app: &AppHandle, cfg: &Config) -> Result<PathBuf, String> {
    let custom = Path::new(&cfg.output.dir);
    let dir = if custom.is_absolute() { custom.to_path_buf() } else { data_dir(app)?.join("results") };
    std::fs::create_dir_all(&dir).map_err(err)?;
    Ok(dir)
}

fn open_in_os(path: &Path) -> Result<(), String> {
    let program = if cfg!(target_os = "macos") { "open" } else { "explorer" };
    std::process::Command::new(program).arg(path).spawn().map(|_| ()).map_err(err)
}

/// 결과에 실린 조회값을 현재 판정 기준·비인가 목록으로 다시 판정해 보여 준다.
/// 저장된 결과 파일은 바꾸지 않는다.
fn rejudged(mut report: Report, cfg: &Config) -> Report {
    checks::rejudge(&mut report, &cfg.policy, &cfg.software);
    report
}

#[derive(Serialize)]
struct Overview {
    results_dir: String,
    config_path: String,
    config_exists: bool,
    s3_location: Option<String>,
    /// 결과 폴더의 전체 JSON 건수 (이력 포함)
    total_files: usize,
    /// 읽지 못한 파일 (복호화 키 없음, 형식 오류 등)
    skipped: Vec<storage::Skipped>,
    /// 암호화 공개키 (키가 없으면 None)
    public_key: Option<String>,
    key_path: String,
    /// 화면에 보여 줄 결과 (기본: PC별 최신 1건)
    reports: Vec<Report>,
}

#[tauri::command]
fn overview(app: AppHandle, all: bool) -> Result<Overview, String> {
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let id = key(&app)?;
    let (loaded, skipped) = storage::load_local_detailed(&dir, id.as_ref()).map_err(err)?;
    let loaded: Vec<Report> = loaded.into_iter().map(|(_, r)| rejudged(r, &cfg)).collect();
    let total_files = loaded.len();
    let cfg_path = config_path(&app)?;
    Ok(Overview {
        results_dir: dir.display().to_string(),
        config_exists: cfg_path.is_file(),
        config_path: cfg_path.display().to_string(),
        s3_location: (!cfg.s3.bucket.trim().is_empty())
            .then(|| s3_location(&cfg)),
        total_files,
        skipped,
        public_key: id.as_ref().map(crypto::public_key),
        key_path: key_path(&app)?.display().to_string(),
        reports: if all { loaded } else { report::latest_per_device(loaded) },
    })
}

/// 창에 끌어다 놓은 파일/폴더 가져오기
#[tauri::command]
fn import_paths(app: AppHandle, paths: Vec<String>) -> Result<ImportStats, String> {
    let cfg = load_config(&app)?;
    let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    collect::import(&paths, &results_dir(&app, &cfg)?, key(&app)?.as_ref()).map_err(err)
}

/// 파일/폴더 선택 창을 띄워 가져오기. 취소하면 None.
#[tauri::command]
async fn pick_and_import(app: AppHandle, folder: bool) -> Result<Option<ImportStats>, String> {
    ensure_unlocked(&app)?;
    let dialog = app.dialog().file();
    let picked: Vec<PathBuf> = if folder {
        dialog.blocking_pick_folder().into_iter().filter_map(|p| p.into_path().ok()).collect()
    } else {
        dialog
            .add_filter("진단 결과", &["json", "age"])
            .blocking_pick_files()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| p.into_path().ok())
            .collect()
    };
    if picked.is_empty() {
        return Ok(None);
    }
    let cfg = load_config(&app)?;
    collect::import(&picked, &results_dir(&app, &cfg)?, key(&app)?.as_ref()).map(Some).map_err(err)
}

/// 만든 보고서 1건의 기록. 보고서 폴더(reports/<id>/)의 meta.json 에 저장한다.
#[derive(Serialize, serde::Deserialize, Clone)]
struct ReportMeta {
    /// 폴더 이름 (YYYYMMDD-HHMMSS)
    id: String,
    created_at: String,
    #[serde(default)]
    title: String,
    /// latest = PC별 최신 1건, all = 전체 이력
    scope: String,
    /// 보고서에 담긴 결과 수
    count: usize,
    fail_pcs: usize,
    fail_items: usize,
    manual_items: usize,
    avg_score: f64,
    /// 판정에 쓴 기준
    basis: String,
}

/// 보고서를 모아 두는 폴더. 만들 때마다 새 폴더에 저장해 이전 보고서가 덮어쓰이지 않는다.
fn reports_dir(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(data_dir(app)?.join("reports"))
}

/// 화면이 보낸 보고서 ID 를 폴더 경로로 바꾼다. 숫자와 하이픈만 받아 폴더 밖을 가리킬 수 없게 한다.
fn report_path(app: &AppHandle, id: &str) -> Result<PathBuf, String> {
    if id.is_empty() || id.len() > 32 || !id.chars().all(|c| c.is_ascii_digit() || c == '-') {
        return Err("보고서를 찾을 수 없습니다.".into());
    }
    let dir = reports_dir(app)?.join(id);
    if !dir.is_dir() {
        return Err("보고서를 찾을 수 없습니다. 목록을 새로 고쳐 주세요.".into());
    }
    Ok(dir)
}

/// summary.csv / items.csv / report.html 을 새 폴더에 만들고 보고서를 연다.
#[tauri::command]
fn make_report(app: AppHandle, all: bool, title: String) -> Result<ReportMeta, String> {
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let loaded: Vec<Report> = storage::load_local(&dir, key(&app)?.as_ref()).map_err(err)?.into_iter().map(|(_, r)| rejudged(r, &cfg)).collect();
    if loaded.is_empty() {
        return Err("진단 결과가 없습니다. 먼저 제출받은 결과를 가져오세요.".into());
    }
    let reports = if all { loaded } else { report::latest_per_device(loaded) };
    let now = chrono::Local::now();
    let root = reports_dir(&app)?;
    let mut id = now.format("%Y%m%d-%H%M%S").to_string();
    let mut n = 2;
    while root.join(&id).exists() {
        id = format!("{}-{n}", now.format("%Y%m%d-%H%M%S"));
        n += 1;
    }
    let out = root.join(&id);
    let basis = report::basis(&cfg.policy, &cfg.software);
    let written = report::write_all(&reports, &out, &now.format("%Y-%m-%d %H:%M").to_string(), &basis).map_err(err)?;
    let sum = |f: fn(&Report) -> usize| reports.iter().map(f).sum::<usize>();
    let meta = ReportMeta {
        id,
        created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        title: title.trim().chars().take(100).collect(),
        scope: if all { "all" } else { "latest" }.into(),
        count: reports.len(),
        fail_pcs: reports.iter().filter(|r| r.summary.fail > 0).count(),
        fail_items: sum(|r| r.summary.fail),
        manual_items: sum(|r| r.summary.manual),
        avg_score: (reports.iter().map(|r| r.summary.score).sum::<f64>() / reports.len() as f64 * 10.0).round() / 10.0,
        basis,
    };
    std::fs::write(out.join("meta.json"), serde_json::to_vec_pretty(&meta).map_err(err)?).map_err(err)?;
    open_in_os(&written.html)?;
    Ok(meta)
}

/// 만든 보고서 목록 (최근 것부터)
#[tauri::command]
fn report_history(app: AppHandle) -> Result<Vec<ReportMeta>, String> {
    ensure_unlocked(&app)?;
    let Ok(rd) = std::fs::read_dir(reports_dir(&app)?) else { return Ok(Vec::new()) };
    let mut list: Vec<ReportMeta> = rd
        .flatten()
        .filter_map(|e| {
            let mut meta: ReportMeta = serde_json::from_slice(&std::fs::read(e.path().join("meta.json")).ok()?).ok()?;
            meta.id = e.file_name().to_string_lossy().into_owned(); // 폴더 이름이 기준
            Some(meta)
        })
        .collect();
    list.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(list)
}

/// 보고서(report.html) 또는 그 폴더를 연다.
#[tauri::command]
fn open_report(app: AppHandle, id: String, folder: bool) -> Result<(), String> {
    ensure_unlocked(&app)?;
    let dir = report_path(&app, &id)?;
    open_in_os(&if folder { dir } else { dir.join("report.html") })
}

/// 보고서 1건을 지운다 (되돌릴 수 없다). 진단 결과 파일은 그대로다.
#[tauri::command]
fn delete_report(app: AppHandle, id: String) -> Result<(), String> {
    use std::io::Write;
    ensure_unlocked(&app)?;
    std::fs::remove_dir_all(report_path(&app, &id)?).map_err(err)?;
    let entry = serde_json::json!({
        "at": chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        "action": "delete-report",
        "files": [id],
    });
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(data_dir(&app)?.join("removal-history.jsonl")).map_err(err)?;
    writeln!(log, "{entry}").map_err(err)
}

/// 결과 폴더에서 뺀 결과를 옮겨 두는 폴더. 결과 폴더 밖이므로 화면·보고서·S3 보관 대상에서 빠진다.
fn archive_dir(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(data_dir(app)?.join("archive"))
}

/// 같은 이름이 있으면 덮어쓰지 않고 -2, -3 … 을 붙인다.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let mut dest = dir.join(name);
    let mut n = 2;
    while dest.exists() {
        dest = dir.join(format!("{n}-{name}"));
        n += 1;
    }
    dest
}

#[derive(Serialize)]
struct Removed {
    count: usize,
    /// 보관 이동이면 옮긴 폴더
    archive_dir: Option<String>,
}

/// 결과를 결과 폴더에서 뺀다. `ids` 가 없으면 읽을 수 있는 결과 전체가 대상이다.
/// archive = true 면 보관 폴더로 옮기고, false 면 지운다 (되돌릴 수 없다). 작업은 removal-history.jsonl 에 남긴다.
#[tauri::command]
fn remove_results(app: AppHandle, ids: Option<Vec<String>>, archive: bool) -> Result<Removed, String> {
    use std::io::Write;
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let (loaded, _) = storage::load_local_detailed(&dir, key(&app)?.as_ref()).map_err(err)?;
    let targets: Vec<(PathBuf, Report)> =
        loaded.into_iter().filter(|(_, r)| ids.as_ref().map_or(true, |ids| ids.contains(&r.report_id))).collect();
    if targets.is_empty() {
        return Err("대상 결과를 찾을 수 없습니다. 화면을 새로 고친 뒤 다시 시도해 주세요.".into());
    }
    let dest_dir = archive_dir(&app)?;
    if archive {
        std::fs::create_dir_all(&dest_dir).map_err(err)?;
    }
    let mut names = Vec::new();
    for (path, _) in &targets {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if archive {
            let dest = free_path(&dest_dir, &name);
            // 다른 디스크면 rename 이 안 되므로 복사 후 삭제
            if std::fs::rename(path, &dest).is_err() {
                std::fs::copy(path, &dest).map_err(err)?;
                std::fs::remove_file(path).map_err(err)?;
            }
        } else {
            std::fs::remove_file(path).map_err(err)?;
        }
        names.push(name);
    }
    let entry = serde_json::json!({
        "at": chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        "action": if archive { "archive" } else { "delete" },
        "files": names,
    });
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(data_dir(&app)?.join("removal-history.jsonl")).map_err(err)?;
    writeln!(log, "{entry}").map_err(err)?;
    Ok(Removed { count: targets.len(), archive_dir: archive.then(|| dest_dir.display().to_string()) })
}

#[tauri::command]
fn open_archive_dir(app: AppHandle) -> Result<(), String> {
    ensure_unlocked(&app)?;
    let dir = archive_dir(&app)?;
    std::fs::create_dir_all(&dir).map_err(err)?;
    open_in_os(&dir)
}

#[tauri::command]
fn open_results_dir(app: AppHandle) -> Result<(), String> {
    let cfg = load_config(&app)?;
    open_in_os(&results_dir(&app, &cfg)?)
}

#[tauri::command]
fn open_config_dir(app: AppHandle) -> Result<(), String> {
    ensure_unlocked(&app)?;
    open_in_os(&data_dir(&app)?)
}

/// 암호화 키 쌍을 만들고 공개키를 돌려준다. 기존 키가 있으면 거부한다.
/// 비밀번호가 설정돼 있으면 새 키도 바로 그 비밀번호로 잠근다.
#[tauri::command]
async fn generate_key(app: AppHandle, lock: State<'_, Lock>) -> Result<String, String> {
    ensure_unlocked(&app)?;
    let path = key_path(&app)?;
    let password = lock.0.lock().unwrap().password.clone();
    let (public, key_text) = tauri::async_runtime::spawn_blocking(move || -> Result<(String, Option<String>), String> {
        let public = crypto::generate_key(&path).map_err(err)?;
        let Some(password) = password else { return Ok((public, None)) };
        let text = std::fs::read_to_string(&path).map_err(err)?;
        write_private(&path, &crypto::encrypt_with_passphrase(text.as_bytes(), &password).map_err(err)?)?;
        Ok((public, Some(text)))
    })
    .await
    .map_err(err)??;
    if key_text.is_some() {
        lock.0.lock().unwrap().key_text = key_text;
    }
    Ok(public)
}

/// 비인가 소프트웨어(PC-17) 감시 목록: 기본 목록 + 추가 − 제외
#[derive(Serialize)]
struct SoftwarePolicy {
    /// 기본 목록 (설정의 watch_keywords, 지정하지 않았으면 내장 기본값)
    base: Vec<String>,
    add: Vec<String>,
    exclude: Vec<String>,
    /// 필수 보안 프로그램 (IN-01)
    required: Vec<String>,
    /// 프로그램별 최소 버전 (IN-02): [이름, 버전]
    min_versions: Vec<(String, String)>,
}

fn software_policy_of(cfg: &Config) -> SoftwarePolicy {
    SoftwarePolicy {
        base: cfg.software.watch_keywords.clone(),
        add: cfg.software.watch_add.clone(),
        exclude: cfg.software.watch_exclude.clone(),
        required: cfg.software.required_keywords.clone(),
        min_versions: cfg.software.min_versions.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
    }
}

/// 앞뒤 공백 제거, 빈 값·중복(대소문자 무시) 제거
fn clean_keywords(list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for k in list {
        let k = k.trim();
        if !k.is_empty() && !out.iter().any(|o| o.to_lowercase() == k.to_lowercase()) {
            out.push(k.to_string());
        }
    }
    out
}

#[tauri::command]
fn software_policy(app: AppHandle) -> Result<SoftwarePolicy, String> {
    Ok(software_policy_of(&load_config(&app)?))
}

/// 설정 파일의 한 구역([policy], [software])을 고친다. 파일의 다른 내용과 주석은 그대로 둔다.
fn edit_config(app: &AppHandle, section: &str, edit: impl FnOnce(&mut dyn toml_edit::TableLike)) -> Result<(), String> {
    use toml_edit::{DocumentMut, Item, Table};
    ensure_unlocked(app)?;
    let path = config_path(app)?;
    let text = if path.is_file() { std::fs::read_to_string(&path).map_err(err)? } else { String::new() };
    let mut doc: DocumentMut =
        text.trim_start_matches('\u{feff}').parse().map_err(|e| format!("설정 파일 형식 오류: {}: {e}", path.display()))?;
    let table = doc
        .entry(section)
        .or_insert(Item::Table(Table::new()))
        .as_table_like_mut()
        .ok_or_else(|| format!("설정 파일의 {section} 항목이 표(table) 형식이 아닙니다."))?;
    edit(table);
    // S3 액세스 키가 적혀 있을 수 있으므로 본인만 읽을 수 있게 저장한다
    write_private(&path, doc.to_string().as_bytes())
}

/// 추가/제외 목록을 설정 파일의 [software] 에 저장한다.
#[tauri::command]
fn save_software_policy(app: AppHandle, add: Vec<String>, exclude: Vec<String>) -> Result<SoftwarePolicy, String> {
    use toml_edit::{value, Array};
    edit_config(&app, "software", |section| {
        for (name, list) in [("watch_add", clean_keywords(add)), ("watch_exclude", clean_keywords(exclude))] {
            if list.is_empty() {
                section.remove(name);
            } else {
                section.insert(name, value(Array::from_iter(list.iter().map(String::as_str))));
            }
        }
    })?;
    software_policy(app)
}

/// 필수 보안 프로그램(IN-01)과 프로그램별 최소 버전(IN-02)을 설정 파일의 [software] 에 저장한다.
#[tauri::command]
fn save_software_rules(app: AppHandle, required: Vec<String>, min_versions: Vec<(String, String)>) -> Result<SoftwarePolicy, String> {
    use toml_edit::{value, Array, Item, Table};
    let required = clean_keywords(required);
    let mut versions: Vec<(String, String)> = Vec::new();
    for (name, version) in min_versions {
        let (name, version) = (name.trim().to_string(), version.trim().to_string());
        if name.is_empty() {
            continue;
        }
        if !version.chars().any(|c| c.is_ascii_digit()) || version.len() > 40 {
            return Err(format!("'{name}' 의 최소 버전은 131.0 처럼 숫자로 적어 주세요."));
        }
        if !versions.iter().any(|(n, _)| n.to_lowercase() == name.to_lowercase()) {
            versions.push((name, version));
        }
    }
    edit_config(&app, "software", |section| {
        if required.is_empty() {
            section.remove("required_keywords");
        } else {
            section.insert("required_keywords", value(Array::from_iter(required.iter().map(String::as_str))));
        }
        if versions.is_empty() {
            section.remove("min_versions");
        } else {
            let mut table = Table::new();
            for (name, version) in &versions {
                table.insert(name, value(version));
            }
            section.insert("min_versions", Item::Table(table));
        }
    })?;
    software_policy(app)
}

/// 판정 기준 (임계값)
#[tauri::command]
fn policy(app: AppHandle) -> Result<Policy, String> {
    Ok(load_config(&app)?.policy)
}

/// 판정 기준을 설정 파일의 [policy] 에 저장한다. 취합한 결과는 이 기준으로 다시 판정된다.
#[tauri::command]
fn save_policy(app: AppHandle, policy: Policy) -> Result<Policy, String> {
    use toml_edit::value;
    let p = policy;
    let numbers = [
        ("max_password_age_days", p.max_password_age_days, 1, 3650),
        ("min_password_length", p.min_password_length, 1, 64),
        ("lockout_threshold", p.lockout_threshold, 1, 100),
        ("screen_lock_seconds", p.screen_lock_seconds, 60, 86400),
        ("patch_max_age_days", p.patch_max_age_days, 1, 3650),
        ("min_macos_major", p.min_macos_major, 10, 99),
    ];
    if let Some((name, v, min, max)) = numbers.iter().find(|(_, v, min, max)| v < min || v > max) {
        return Err(format!("{name} 값({v})이 범위({min}~{max})를 벗어났습니다."));
    }
    edit_config(&app, "policy", |section| {
        for (name, v, _, _) in numbers {
            section.insert(name, value(v));
        }
        section.insert("check_default_shares", value(p.check_default_shares));
        section.insert("internal_checks", value(p.internal_checks));
    })?;
    self::policy(app)
}

/// 임직원 배포용 설정 파일 내보내기 (판정 기준 + 공개키, S3 정보 제외). 취소하면 None.
/// 클라이언트의 '판정 기준 파일 불러오기' 로 적용하거나, ISMS_DEFAULT_CONFIG 로 내장해 클라이언트를 빌드한다.
#[tauri::command]
async fn export_client_config(app: AppHandle) -> Result<Option<String>, String> {
    let cfg = load_config(&app)?;
    let public_key = key(&app)?.as_ref().map(crypto::public_key);
    let text = cfg.client_toml(public_key.as_deref()).map_err(err)?;
    let Some(picked) = app.dialog().file().set_file_name(CONFIG_FILE).add_filter("설정", &["toml"]).blocking_save_file() else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(err)?;
    if path == config_path(&app)? {
        return Err("관리자 설정 파일과 같은 위치에는 내보낼 수 없습니다. 다른 폴더를 고르세요.".into());
    }
    std::fs::write(&path, text).map_err(err)?;
    Ok(Some(path.display().to_string()))
}

/// 화면에서 고치는 S3 보관 설정. 액세스 키·시크릿은 화면으로 주고받지 않는다.
#[derive(Serialize, serde::Deserialize)]
struct S3Settings {
    bucket: String,
    region: String,
    prefix: String,
    endpoint: String,
    profile: String,
    /// 설정 파일에 액세스 키가 직접 적혀 있는지 (값은 보내지 않는다)
    #[serde(default, skip_deserializing)]
    key_in_file: bool,
}

#[tauri::command]
fn s3_settings(app: AppHandle) -> Result<S3Settings, String> {
    let s3 = load_config(&app)?.s3;
    Ok(S3Settings {
        key_in_file: !s3.access_key_id.trim().is_empty(),
        bucket: s3.bucket,
        region: s3.region,
        prefix: s3.prefix,
        endpoint: s3.endpoint,
        profile: s3.profile,
    })
}

fn check_s3_settings(s: &S3Settings) -> Result<(), String> {
    let plain = |v: &str, extra: &str| v.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    if !s.bucket.is_empty() && !(3..=63).contains(&s.bucket.len()) || !plain(&s.bucket, ".-") || s.bucket.chars().any(|c| c.is_ascii_uppercase()) {
        return Err("버킷 이름은 영문 소문자·숫자·점·하이픈 3~63자입니다.".into());
    }
    if s.region.is_empty() || !plain(&s.region, "-") {
        return Err("리전을 입력해 주세요 (예: ap-northeast-2).".into());
    }
    if s.prefix.len() > 200 || !plain(&s.prefix, "-_./") || s.prefix.split('/').any(|part| part == "..") {
        return Err("보관 경로(prefix)는 영문·숫자와 - _ . / 만 쓸 수 있습니다.".into());
    }
    if !s.endpoint.is_empty() {
        // 결과 파일과 서명된 요청이 평문으로 나가지 않도록 https 만 받는다 (이 PC 에서 띄운 시험용 서버만 예외)
        let ok = url::Url::parse(&s.endpoint)
            .map(|u| match (u.scheme(), u.host_str()) {
                ("https", Some(_)) => true,
                ("http", Some(host)) => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
                _ => false,
            })
            .unwrap_or(false);
        if !ok {
            return Err("엔드포인트는 https://… 형식의 주소여야 합니다.".into());
        }
    }
    if s.profile.len() > 64 || !plain(&s.profile, "-_.@") {
        return Err("프로필 이름은 영문·숫자와 - _ . @ 만 쓸 수 있습니다.".into());
    }
    Ok(())
}

/// S3 보관 위치를 설정 파일의 [s3] 에 저장한다. 버킷을 비우면 S3 보관을 쓰지 않는다.
/// 설정 파일에 직접 적어 둔 액세스 키는 건드리지 않는다.
#[tauri::command]
fn save_s3_settings(app: AppHandle, settings: S3Settings) -> Result<S3Settings, String> {
    use toml_edit::value;
    let trim = |v: &str| v.trim().to_string();
    let s = S3Settings {
        bucket: trim(&settings.bucket),
        region: trim(&settings.region),
        prefix: settings.prefix.trim().trim_matches('/').to_string(),
        endpoint: trim(&settings.endpoint),
        profile: trim(&settings.profile),
        key_in_file: false,
    };
    check_s3_settings(&s)?;
    edit_config(&app, "s3", |section| {
        section.insert("region", value(&s.region));
        section.insert("prefix", value(&s.prefix));
        for (name, v) in [("bucket", &s.bucket), ("endpoint", &s.endpoint), ("profile", &s.profile)] {
            if v.is_empty() {
                section.remove(name);
            } else {
                section.insert(name, value(v));
            }
        }
    })?;
    s3_settings(app)
}

/// 저장된 설정으로 버킷에 연결해 본다 (목록 조회만 한다).
#[tauri::command]
async fn s3_test(app: AppHandle) -> Result<String, String> {
    let cfg = load_config(&app)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        let store = storage::S3Store::new(&cfg.s3).map_err(err)?;
        let count = store.list().map_err(err)?.len();
        Ok(format!("연결했습니다: {} · 보관된 결과 {count}건 · 자격증명: {}", store.location(), store.cred_source))
    })
    .await
    .map_err(err)?
}

/// S3 작업 이력 1건 (앱 데이터 폴더의 s3-history.jsonl 에 한 줄씩 쌓는다)
#[derive(Serialize, serde::Deserialize)]
struct S3Event {
    at: String,
    /// push | pull
    direction: String,
    location: String,
    new: usize,
    skipped: usize,
    /// 함께 옮긴 보고서 수
    #[serde(default)]
    reports_new: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// 보고서 1건을 이루는 파일과 S3 에 올릴 때의 이름. 보고서는 평문이므로 공개키로 암호화해서만 올린다.
/// meta 는 결과 파일 이름 규칙(.json.age)에 걸리지 않도록 meta.age 로 둔다.
const REPORT_FILES: [(&str, &str); 4] =
    [("report.html", "report.html.age"), ("summary.csv", "summary.csv.age"), ("items.csv", "items.csv.age"), ("meta.json", "meta.age")];

fn valid_report_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_digit() || c == '-')
}

/// S3 에 있는 보고서: ID → 올라가 있는 파일 이름들
fn remote_reports(store: &storage::S3Store) -> Result<std::collections::BTreeMap<String, Vec<String>>, String> {
    let root = store.sub_key(storage::REPORTS_DIR);
    let mut out: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for key in store.list_prefix(&root).map_err(err)? {
        let Some(rest) = key.strip_prefix(&format!("{root}/")) else { continue };
        if let Some((id, name)) = rest.split_once('/') {
            if valid_report_id(id) && REPORT_FILES.iter().any(|(_, remote)| *remote == name) {
                out.entry(id.to_string()).or_default().push(name.to_string());
            }
        }
    }
    Ok(out)
}

/// 이 PC 에 있는 보고서 ID (meta.json 이 있는 폴더)
fn local_report_ids(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut ids: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().join("meta.json").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|id| valid_report_id(id))
        .collect();
    ids.sort();
    ids
}

/// 이 PC 의 보고서 중 S3 에 없는 파일을 암호화해 올린다. 올린 보고서 수를 돌려준다.
fn push_reports(store: &storage::S3Store, dir: &Path, key: &age::pq::Identity) -> Result<usize, String> {
    let remote = remote_reports(store)?;
    let recipient = crypto::recipient_of(key);
    let mut sent = 0;
    for id in local_report_ids(dir) {
        let have = remote.get(&id);
        let mut any = false;
        for (local, name) in REPORT_FILES {
            let path = dir.join(&id).join(local);
            if have.is_some_and(|v| v.iter().any(|n| n == name)) || !path.is_file() {
                continue;
            }
            let cipher = crypto::encrypt(&std::fs::read(&path).map_err(err)?, &recipient).map_err(err)?;
            store.put(&store.sub_key(&format!("{}/{id}/{name}", storage::REPORTS_DIR)), &cipher).map_err(err)?;
            any = true;
        }
        sent += any as usize;
    }
    Ok(sent)
}

/// S3 에만 있는 보고서를 내려받아 복호화해 보고서 폴더에 둔다. 받은 보고서 수를 돌려준다.
fn pull_reports(store: &storage::S3Store, dir: &Path, key: &age::pq::Identity) -> Result<usize, String> {
    let local = local_report_ids(dir);
    let mut got = 0;
    for (id, names) in remote_reports(store)? {
        // meta 가 없는 것은 올리다 만 보고서이므로 받지 않는다
        if local.contains(&id) || !names.iter().any(|n| n == "meta.age") {
            continue;
        }
        let mut files = Vec::new();
        for (local_name, name) in REPORT_FILES {
            if names.iter().any(|n| n == name) {
                let cipher = store.get(&store.sub_key(&format!("{}/{id}/{name}", storage::REPORTS_DIR))).map_err(err)?;
                files.push((local_name, crypto::decrypt(&cipher, key).map_err(err)?));
            }
        }
        // 전부 복호화된 뒤에만 폴더를 만든다 (다른 키로 암호화된 보고서가 반쪽만 남지 않게)
        let out = dir.join(&id);
        std::fs::create_dir_all(&out).map_err(err)?;
        for (name, plain) in files {
            std::fs::write(out.join(name), plain).map_err(err)?;
        }
        got += 1;
    }
    Ok(got)
}

fn history_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(data_dir(app)?.join("s3-history.jsonl"))
}

fn record_s3_event(app: &AppHandle, event: &S3Event) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(history_path(app)?).map_err(err)?;
    writeln!(file, "{}", serde_json::to_string(event).map_err(err)?).map_err(err)
}

/// S3 작업 이력 (최근 것부터, 최대 200건)
#[tauri::command]
fn s3_history(app: AppHandle) -> Result<Vec<S3Event>, String> {
    ensure_unlocked(&app)?;
    let path = history_path(&app)?;
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&path).map_err(err)?;
    Ok(text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(200).collect())
}

fn s3_location(cfg: &Config) -> String {
    format!("s3://{}/{}", cfg.s3.bucket.trim(), cfg.s3.prefix.trim_matches('/'))
}

/// push = 결과 폴더 → S3, pull = S3 → 결과 폴더. 성공·실패 모두 작업 이력에 남긴다.
#[tauri::command]
async fn s3_sync(app: AppHandle, direction: String) -> Result<String, String> {
    if direction != "push" && direction != "pull" {
        return Err(format!("알 수 없는 동작: {direction}"));
    }
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let id = key(&app)?;
    let location = s3_location(&cfg);
    let push = direction == "push";
    let report_dir = reports_dir(&app)?;
    let outcome = tauri::async_runtime::spawn_blocking(move || -> Result<(usize, usize, Option<usize>), String> {
        let store = storage::S3Store::new(&cfg.s3).map_err(err)?;
        let (new, skipped) = if push { collect::push(&store, &dir, id.as_ref()) } else { collect::pull(&store, &dir) }.map_err(err)?;
        // 보고서는 암호화 키가 있을 때만 옮긴다 (평문으로는 올리지 않는다)
        let reports = match &id {
            Some(key) => Some(if push { push_reports(&store, &report_dir, key)? } else { pull_reports(&store, &report_dir, key)? }),
            None => None,
        };
        Ok((new, skipped, reports))
    })
    .await
    .map_err(err)?;
    let (new, skipped, reports) = *outcome.as_ref().unwrap_or(&(0, 0, None));
    record_s3_event(
        &app,
        &S3Event {
            at: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
            direction,
            location: location.clone(),
            new,
            skipped,
            reports_new: reports.unwrap_or(0),
            error: outcome.as_ref().err().cloned(),
        },
    )?;
    outcome?;
    let report_note = match reports {
        Some(n) => format!("보고서 {n}건"),
        None => "보고서는 암호화 키가 없어 옮기지 않음".to_string(),
    };
    Ok(if push {
        format!("S3 보관 완료: 결과 신규 {new}건, 기존 {skipped}건 · {report_note} → {location}")
    } else {
        format!("S3 내려받기 완료: 결과 신규 {new}건, 기존 {skipped}건 · {report_note}")
    })
}

#[derive(Serialize)]
struct S3File {
    name: String,
    user: String,
    hostname: String,
    diagnosed_at: String,
    /// synced = 이 PC 와 S3 양쪽에 있음, local = 이 PC 에만 있음(미보관), remote = S3 에만 있음
    state: &'static str,
}

#[derive(Serialize)]
struct S3Status {
    location: String,
    files: Vec<S3File>,
}

/// 결과 폴더와 S3 버킷을 비교한다 (목록 조회만 한다).
#[tauri::command]
async fn s3_status(app: AppHandle) -> Result<S3Status, String> {
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let id = key(&app)?;
    let report_dir = reports_dir(&app)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<S3Status, String> {
        let store = storage::S3Store::new(&cfg.s3).map_err(err)?;
        let mut remote: std::collections::BTreeSet<String> = store.list().map_err(err)?.into_iter().collect();
        let (local, _) = storage::load_local_detailed(&dir, id.as_ref()).map_err(err)?;
        let mut files = Vec::new();
        for (path, r) in local {
            let encrypted = path.to_string_lossy().ends_with(crypto::ENC_EXT);
            let object = store.key_for(&r, encrypted);
            files.push(S3File {
                name: object.rsplit('/').next().unwrap_or(&object).to_string(),
                user: r.subject.user_name.clone(),
                hostname: r.device.hostname.clone(),
                diagnosed_at: r.diagnosed_at.clone(),
                state: if remote.remove(&object) { "synced" } else { "local" },
            });
        }
        files.extend(remote.into_iter().map(|object| S3File {
            name: object.rsplit('/').next().unwrap_or(&object).to_string(),
            user: String::new(),
            hostname: String::new(),
            diagnosed_at: String::new(),
            state: "remote",
        }));
        // 보고서: 필요한 파일이 모두 올라가 있어야 보관된 것으로 본다
        let mut remote_reports = remote_reports(&store)?;
        for rid in local_report_ids(&report_dir) {
            let meta: Option<ReportMeta> = std::fs::read(report_dir.join(&rid).join("meta.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
            let up = remote_reports.remove(&rid).unwrap_or_default();
            let complete = REPORT_FILES.iter().all(|(local, name)| !report_dir.join(&rid).join(local).is_file() || up.iter().any(|n| n == name));
            files.push(S3File {
                name: format!("보고서 {rid}"),
                user: meta.as_ref().map(|m| m.title.clone()).unwrap_or_default(),
                hostname: String::new(),
                diagnosed_at: meta.map(|m| m.created_at).unwrap_or_default(),
                state: if complete { "synced" } else { "local" },
            });
        }
        files.extend(remote_reports.into_keys().map(|rid| S3File {
            name: format!("보고서 {rid}"),
            user: String::new(),
            hostname: String::new(),
            diagnosed_at: String::new(),
            state: "remote",
        }));
        // 조치가 필요한 것(미보관 → S3 에만 있음)부터, 같은 상태 안에서는 최근 진단부터
        let rank = |s: &str| match s { "local" => 0, "remote" => 1, _ => 2 };
        files.sort_by(|a, b| rank(a.state).cmp(&rank(b.state)).then(b.diagnosed_at.cmp(&a.diagnosed_at)).then(a.name.cmp(&b.name)));
        Ok(S3Status { location: store.location(), files })
    })
    .await
    .map_err(err)?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Lock::default())
        .invoke_handler(tauri::generate_handler![
            overview,
            import_paths,
            pick_and_import,
            make_report,
            report_history,
            open_report,
            delete_report,
            open_results_dir,
            open_config_dir,
            generate_key,
            software_policy,
            save_software_policy,
            save_software_rules,
            policy,
            save_policy,
            export_client_config,
            s3_sync,
            s3_settings,
            save_s3_settings,
            s3_test,
            s3_history,
            s3_status,
            lock_state,
            unlock,
            lock_now,
            set_password,
            remove_results,
            open_archive_dir
        ])
        .run(tauri::generate_context!())
        .expect("앱 실행 실패");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_check_uses_locked_key_or_marker() {
        let dir = std::env::temp_dir().join(format!("isms-admin-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (key_file, lock_file) = (dir.join(crypto::KEY_FILE), dir.join(LOCK_FILE));

        // 키가 없을 때: 확인용 파일로 확인
        write_private(&lock_file, &crypto::encrypt_with_passphrase(LOCK_MARKER, "password-1").unwrap()).unwrap();
        assert_eq!(check_password(&key_file, &lock_file, "password-1").unwrap(), None);
        assert!(check_password(&key_file, &lock_file, "password-2").is_err());

        // 키를 잠그면 그 파일이 기준이 된다 (확인용 파일이 예전 비밀번호의 것이어도)
        let public = crypto::generate_key(&key_file).unwrap();
        assert!(!key_is_locked(&key_file));
        let text = std::fs::read_to_string(&key_file).unwrap();
        write_private(&key_file, &crypto::encrypt_with_passphrase(text.as_bytes(), "password-2").unwrap()).unwrap();
        assert!(key_is_locked(&key_file));
        assert!(check_password(&key_file, &lock_file, "password-1").is_err());
        let opened = check_password(&key_file, &lock_file, "password-2").unwrap().unwrap();
        assert_eq!(crypto::public_key(&crypto::parse_identity(&opened).unwrap()), public);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
