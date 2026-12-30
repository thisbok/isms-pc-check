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
use tauri::{AppHandle, Manager};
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

fn key(app: &AppHandle) -> Result<Option<age::pq::Identity>, String> {
    crypto::load_identity(&key_path(app)?).map_err(err)
}

fn load_config(app: &AppHandle) -> Result<Config, String> {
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
            .then(|| format!("s3://{}/{}", cfg.s3.bucket.trim(), cfg.s3.prefix.trim_matches('/'))),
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

#[derive(Serialize)]
struct ReportFiles {
    count: usize,
    dir: String,
}

/// summary.csv / items.csv / report.html 생성 후 보고서를 연다.
#[tauri::command]
fn make_report(app: AppHandle, all: bool) -> Result<ReportFiles, String> {
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let loaded: Vec<Report> = storage::load_local(&dir, key(&app)?.as_ref()).map_err(err)?.into_iter().map(|(_, r)| rejudged(r, &cfg)).collect();
    if loaded.is_empty() {
        return Err("진단 결과가 없습니다. 먼저 제출받은 결과를 가져오세요.".into());
    }
    let reports = if all { loaded } else { report::latest_per_device(loaded) };
    let out = dir.join("_report");
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let written = report::write_all(&reports, &out, &now, &report::basis(&cfg.policy, &cfg.software)).map_err(err)?;
    open_in_os(&written.html)?;
    Ok(ReportFiles { count: reports.len(), dir: out.display().to_string() })
}

#[tauri::command]
fn open_results_dir(app: AppHandle) -> Result<(), String> {
    let cfg = load_config(&app)?;
    open_in_os(&results_dir(&app, &cfg)?)
}

#[tauri::command]
fn open_config_dir(app: AppHandle) -> Result<(), String> {
    open_in_os(&data_dir(&app)?)
}

/// 암호화 키 쌍을 만들고 공개키를 돌려준다. 기존 키가 있으면 거부한다.
#[tauri::command]
fn generate_key(app: AppHandle) -> Result<String, String> {
    crypto::generate_key(&key_path(&app)?).map_err(err)
}

/// 비인가 소프트웨어(PC-17) 감시 목록: 기본 목록 + 추가 − 제외
#[derive(Serialize)]
struct SoftwarePolicy {
    /// 기본 목록 (설정의 watch_keywords, 지정하지 않았으면 내장 기본값)
    base: Vec<String>,
    add: Vec<String>,
    exclude: Vec<String>,
}

fn software_policy_of(cfg: &Config) -> SoftwarePolicy {
    SoftwarePolicy {
        base: cfg.software.watch_keywords.clone(),
        add: cfg.software.watch_add.clone(),
        exclude: cfg.software.watch_exclude.clone(),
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
    std::fs::write(&path, doc.to_string()).map_err(err)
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

/// push = 결과 폴더 → S3, pull = S3 → 결과 폴더
#[tauri::command]
async fn s3_sync(app: AppHandle, direction: String) -> Result<String, String> {
    let cfg = load_config(&app)?;
    let dir = results_dir(&app, &cfg)?;
    let id = key(&app)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        let store = storage::S3Store::new(&cfg.s3).map_err(err)?;
        match direction.as_str() {
            "push" => {
                let (sent, skipped) = collect::push(&store, &dir, id.as_ref()).map_err(err)?;
                Ok(format!("S3 보관 완료: 신규 {sent}건, 기존 {skipped}건 → {}", store.location()))
            }
            "pull" => {
                let (new, skipped) = collect::pull(&store, &dir).map_err(err)?;
                Ok(format!("S3 내려받기 완료: 신규 {new}건, 기존 {skipped}건"))
            }
            other => Err(format!("알 수 없는 동작: {other}")),
        }
    })
    .await
    .map_err(err)?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            overview,
            import_paths,
            pick_and_import,
            make_report,
            open_results_dir,
            open_config_dir,
            generate_key,
            software_policy,
            save_software_policy,
            policy,
            save_policy,
            export_client_config,
            s3_sync
        ])
        .run(tauri::generate_context!())
        .expect("앱 실행 실패");
}
