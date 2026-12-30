//! 관리자 앱: 제출받은 진단 결과(JSON) 취합 → 현황 조회 → 보고서 생성 → S3 보관
//!
//! 취합 로직은 공통 라이브러리(isms-pc-check)를 그대로 사용한다 (콘솔판 isms-admin 과 동일).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use isms_pc_check::collect::{self, ImportStats};
use isms_pc_check::config::{Config, CONFIG_FILE};
use isms_pc_check::model::Report;
use isms_pc_check::{crypto, report, storage};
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
    let loaded: Vec<Report> = loaded.into_iter().map(|(_, r)| r).collect();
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
    let loaded: Vec<Report> = storage::load_local(&dir, key(&app)?.as_ref()).map_err(err)?.into_iter().map(|(_, r)| r).collect();
    if loaded.is_empty() {
        return Err("진단 결과가 없습니다. 먼저 제출받은 결과를 가져오세요.".into());
    }
    let reports = if all { loaded } else { report::latest_per_device(loaded) };
    let out = dir.join("_report");
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let written = report::write_all(&reports, &out, &now).map_err(err)?;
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
            s3_sync
        ])
        .run(tauri::generate_context!())
        .expect("앱 실행 실패");
}
