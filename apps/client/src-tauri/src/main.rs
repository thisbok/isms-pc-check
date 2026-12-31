//! 클라이언트 앱: 이름·이메일·IP 입력 → 진단 → JSON 파일 저장
//!
//! 진단·판정 로직은 공통 라이브러리(isms-pc-check)를 그대로 사용한다.
//! 진단은 조회만 한다. 설정 변경은 사용자가 조치 항목을 고르고 관리자 권한을
//! 승인했을 때만 일어난다. 어디에도 전송하지 않는다.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use isms_pc_check::checks::{self, Diagnosis};
use isms_pc_check::config::{Config, CONFIG_FILE};
use isms_pc_check::model::{Report, Summary};
use isms_pc_check::remediate::{self, Action, Elevation, RemediationRecord};
use isms_pc_check::util;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

#[derive(Default)]
struct AppState {
    /// 마지막 진단 결과. 저장 시 화면에서 되돌려 받지 않고 이 값을 쓴다.
    diagnosis: Mutex<Option<Diagnosis>>,
    /// 이 실행에서 수행한 조치 이력 (저장 시 JSON 에 포함)
    remediations: Mutex<Vec<RemediationRecord>>,
    last_saved: Mutex<Option<PathBuf>>,
}

/// 불러온 판정 기준 파일이 놓이는 곳 (앱 설정 폴더)
fn imported_config_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path().app_config_dir().map(|d| d.join(CONFIG_FILE)).map_err(|e| e.to_string())
}

/// 설정 탐색: 불러온 판정 기준 파일 → 배포본에 들어 있는 설정 → 실행 파일 폴더 → 기본값.
/// 최종 판정은 관리자가 제출된 조회값으로 다시 하므로, 여기 기준은 화면 표시와 조치 안내에만 쓰인다.
fn load_config(app: &AppHandle) -> Result<Config, String> {
    let shipped = Config::embedded().map_err(|e| format!("{e:#}"))?;
    let imported = imported_config_path(app)?;
    if imported.is_file() {
        let (mut cfg, _) = Config::load(Some(&imported)).map_err(|e| format!("{e:#}"))?;
        // 불러온 파일에 공개키가 없으면 배포본의 공개키를 그대로 쓴다 (결과가 평문으로 저장되지 않게)
        if cfg.encryption.recipient.trim().is_empty() {
            if let Some(shipped) = shipped {
                cfg.encryption = shipped.encryption;
            }
        }
        return Ok(cfg);
    }
    match shipped {
        Some(cfg) => Ok(cfg),
        None => Config::load(None).map(|(c, _)| c).map_err(|e| format!("{e:#}")),
    }
}

#[derive(Serialize)]
struct DiagnoseResult {
    diagnosis: Diagnosis,
    summary: Summary,
    /// 취약/수동 항목에 대해 할 수 있는 조치
    actions: Vec<Action>,
    remediations: Vec<RemediationRecord>,
}

fn result_of(cfg: &Config, diagnosis: Diagnosis, remediations: Vec<RemediationRecord>) -> DiagnoseResult {
    DiagnoseResult {
        summary: Summary::from_items(&diagnosis.items),
        actions: remediate::plan(&diagnosis.device.os_family, &diagnosis.items, &cfg.policy),
        diagnosis,
        remediations,
    }
}

#[derive(Serialize)]
struct Imported {
    /// 이미 진단한 결과가 있으면 새 기준으로 바로 다시 판정한 결과
    result: Option<DiagnoseResult>,
}

/// 보안 담당자에게 받은 판정 기준 파일을 불러온다. 취소하면 None.
/// 진단한 결과가 있으면 PC 를 다시 조회하지 않고 가지고 있는 조회값을 새 기준·비인가 목록으로 바로 다시 판정한다.
#[tauri::command]
async fn import_config(app: AppHandle, state: State<'_, AppState>) -> Result<Option<Imported>, String> {
    let Some(picked) = app.dialog().file().add_filter("판정 기준 파일", &["toml"]).blocking_pick_file() else {
        return Ok(None);
    };
    let src = picked.into_path().map_err(|e| e.to_string())?;
    // 형식이 올바른 파일만 받는다
    Config::load(Some(&src)).map_err(|e| format!("{e:#}"))?;
    let dest = imported_config_path(&app)?;
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::copy(&src, &dest).map_err(|e| format!("판정 기준 파일을 저장할 수 없습니다: {e}"))?;

    let cfg = load_config(&app)?;
    let rejudged = {
        let mut slot = state.diagnosis.lock().unwrap();
        match slot.as_mut() {
            Some(diag) => {
                let today = chrono::Local::now().date_naive();
                if let Some(items) = checks::evaluate(&diag.device.os_family, &diag.facts, &cfg.policy, &cfg.software, today) {
                    diag.items = items;
                }
                Some(diag.clone())
            }
            None => None,
        }
    };
    let done = state.remediations.lock().unwrap().clone();
    Ok(Some(Imported { result: rejudged.map(|d| result_of(&cfg, d, done)) }))
}

#[tauri::command]
async fn diagnose(app: AppHandle, state: State<'_, AppState>) -> Result<DiagnoseResult, String> {
    let cfg = load_config(&app)?;
    let run_cfg = cfg.clone();
    let diagnosis = tauri::async_runtime::spawn_blocking(move || checks::run(&run_cfg.policy, &run_cfg.software))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{e:#}"))?;
    *state.diagnosis.lock().unwrap() = Some(diagnosis.clone());
    let done = state.remediations.lock().unwrap().clone();
    Ok(result_of(&cfg, diagnosis, done))
}

/// 선택한 자동 조치를 실행하고 재진단한다. 관리자 권한 승인 창이 뜬다.
#[tauri::command]
async fn remediate_selected(app: AppHandle, state: State<'_, AppState>, ids: Vec<String>) -> Result<DiagnoseResult, String> {
    let cfg = load_config(&app)?;
    let before = state.diagnosis.lock().unwrap().clone().ok_or("먼저 진단을 실행해 주세요.")?;
    // 화면이 보낸 ID 는 현재 진단 결과로 만든 조치 목록에 있는 자동 조치만 받는다
    let plan = remediate::plan(&before.device.os_family, &before.items, &cfg.policy);
    let chosen: Vec<Action> = plan.into_iter().filter(|a| a.auto && ids.contains(&a.id)).collect();
    if chosen.is_empty() || chosen.len() != ids.len() {
        return Err("조치할 항목을 다시 선택해 주세요.".into());
    }
    let run_cfg = cfg.clone();
    let device = before.device.clone();
    let chosen_ids: Vec<String> = chosen.iter().map(|a| a.id.clone()).collect();
    let after = tauri::async_runtime::spawn_blocking(move || -> Result<Diagnosis, String> {
        remediate::apply(&chosen_ids, &run_cfg.policy, &run_cfg.software.unnecessary_services, &device, Elevation::Gui).map_err(|e| format!("{e:#}"))?;
        checks::run(&run_cfg.policy, &run_cfg.software).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())??;

    let new_records = remediate::records(&chosen, &before.items, &after.items);
    let all = {
        let mut log = state.remediations.lock().unwrap();
        log.extend(new_records);
        log.clone()
    };
    *state.diagnosis.lock().unwrap() = Some(after.clone());
    Ok(result_of(&cfg, after, all))
}

/// 직접 조치가 필요한 항목의 설정 화면을 연다.
#[tauri::command]
fn open_settings(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let os = state.diagnosis.lock().unwrap().as_ref().map(|d| d.device.os_family.clone()).ok_or("먼저 진단을 실행해 주세요.")?;
    remediate::open_settings(&os, &id).map_err(|e| format!("{e:#}"))
}

#[derive(Serialize)]
struct Saved {
    path: String,
    file_name: String,
    encrypted: bool,
}

/// 저장 위치를 물어본 뒤 진단 결과 JSON 을 쓴다. 사용자가 취소하면 None.
#[tauri::command]
async fn save(app: AppHandle, state: State<'_, AppState>, name: String, email: String, ip: String) -> Result<Option<Saved>, String> {
    if name.trim().is_empty() {
        return Err("사용자 이름을 입력해 주세요.".into());
    }
    if !util::valid_email(email.trim()) {
        return Err("이메일 형식이 올바르지 않습니다. (예: hong@example.com)".into());
    }
    if !util::valid_ip(ip.trim()) {
        return Err("IP 형식이 올바르지 않습니다. (예: 192.168.0.10)".into());
    }
    let diag = state.diagnosis.lock().unwrap().clone().ok_or("먼저 진단을 실행해 주세요.")?;
    let mut report = Report::build(&name, &email, &ip, diag);
    report.remediations = state.remediations.lock().unwrap().clone();
    // 공개키가 설정돼 있으면 암호화해서 저장한다
    let recipient = load_config(&app)?.recipient().map_err(|e| format!("{e:#}"))?;
    let (file_name, bytes) = isms_pc_check::storage::encode(&report, recipient.as_ref()).map_err(|e| format!("{e:#}"))?;

    let mut dialog = app.dialog().file().set_file_name(&file_name);
    dialog = if recipient.is_some() { dialog.add_filter("암호화된 진단 결과", &["age"]) } else { dialog.add_filter("JSON", &["json"]) };
    let Some(picked) = dialog.blocking_save_file() else { return Ok(None) };
    let path = picked.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&path, bytes).map_err(|e| format!("저장 실패: {e}"))?;
    *state.last_saved.lock().unwrap() = Some(path.clone());
    Ok(Some(Saved { path: path.display().to_string(), file_name, encrypted: recipient.is_some() }))
}

/// 방금 저장한 파일을 파인더/탐색기에서 보여 준다.
#[tauri::command]
fn reveal_saved(state: State<'_, AppState>) -> Result<(), String> {
    let path = state.last_saved.lock().unwrap().clone().ok_or("저장된 파일이 없습니다.")?;
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg("-R").arg(&path);
        c
    } else {
        let mut c = std::process::Command::new("explorer");
        c.arg(format!("/select,{}", path.display()));
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![diagnose, remediate_selected, open_settings, save, reveal_saved, import_config])
        .run(tauri::generate_context!())
        .expect("앱 실행 실패");
}
