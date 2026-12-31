//! Windows 진단 (조회 전용)
//!
//! 내장 PowerShell 수집기(collect.ps1)가 설정값을 JSON 으로 모으고,
//! 판정은 이 모듈의 `evaluate` 가 수행한다. 판정 로직은 OS 에 의존하지 않으므로
//! macOS 에서도 단위 테스트로 검증할 수 있다.
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use super::{item, software_item, Diagnosis};
use crate::config::{Policy, Software};
use crate::model::{CheckItem, Device, Verdict};
use chrono::NaiveDate;
use serde_json::Value;

const COLLECTOR: &str = include_str!("collect.ps1");

/// Windows 11 빌드별 서비스 종료일 (에디션 중 가장 늦은 날짜 기준)
const WIN11_EOS: &[(i64, &str, &str)] = &[
    (22000, "21H2", "2024-10-08"),
    (22621, "22H2", "2025-10-14"),
    (22631, "23H2", "2026-11-10"),
    (26100, "24H2", "2027-10-12"),
    (26200, "25H2", "2028-10-10"),
];

#[cfg(target_os = "windows")]
pub fn diagnose(p: &Policy, sw: &Software) -> anyhow::Result<Diagnosis> {
    use anyhow::{anyhow, Context};
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let script = COLLECTOR;

    let path = std::env::temp_dir().join(format!("isms-pc-check-{}.ps1", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("임시 파일 생성 실패: {}", path.display()))?;
        // Windows PowerShell 5.1 이 UTF-8 로 읽도록 BOM 을 붙인다
        f.write_all(b"\xef\xbb\xbf")?;
        f.write_all(script.as_bytes())?;
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let ps = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = Command::new(&ps)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&path)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW) // GUI 앱에서 실행해도 콘솔 창이 뜨지 않게
        .output();
    let _ = std::fs::remove_file(&path);
    let out = out.with_context(|| format!("PowerShell 실행 실패: {ps}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = match (stdout.find('{'), stdout.rfind('}')) {
        (Some(a), Some(b)) if b > a => &stdout[a..=b],
        _ => {
            let err: String = String::from_utf8_lossy(&out.stderr).chars().take(400).collect();
            return Err(anyhow!("진단 정보 수집 실패 (PowerShell 출력 없음). {err}"));
        }
    };
    let facts: Value = serde_json::from_str(json).context("진단 정보(JSON) 해석 실패")?;
    let mut diagnosis = evaluate(&facts, p, sw, chrono::Local::now().date_naive());
    if p.internal_checks {
        diagnosis.items.extend(super::internal::evaluate("windows", &facts, p, sw));
    }
    Ok(diagnosis)
}

// ---------------------------------------------------------------------------
// JSON 접근 도우미 (PowerShell 출력은 타입이 느슨하므로 관대하게 읽는다)
// ---------------------------------------------------------------------------

fn at<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(v, |cur, k| cur.get(*k).unwrap_or(&Value::Null))
}

fn s(v: &Value, path: &[&str]) -> String {
    match at(v, path) {
        Value::String(x) => x.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn n(v: &Value, path: &[&str]) -> Option<i64> {
    match at(v, path) {
        Value::Number(x) => x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)),
        Value::String(x) => x.trim().parse().ok(),
        _ => None,
    }
}

fn b(v: &Value, path: &[&str]) -> Option<bool> {
    at(v, path).as_bool()
}

fn arr<'a>(v: &'a Value, path: &[&str]) -> Vec<&'a Value> {
    match at(v, path) {
        Value::Array(a) => a.iter().filter(|x| !x.is_null()).collect(),
        Value::Null => vec![],
        single => vec![single], // PowerShell 이 원소 1개짜리 배열을 풀어버린 경우
    }
}

fn strs(v: &Value, path: &[&str]) -> Vec<String> {
    arr(v, path).iter().filter_map(|x| x.as_str().map(|t| t.trim().to_string())).filter(|t| !t.is_empty()).collect()
}

fn or_unset(v: &str) -> &str {
    if v.is_empty() { "미설정" } else { v }
}

// ---------------------------------------------------------------------------
// 판정
// ---------------------------------------------------------------------------

pub fn evaluate(f: &Value, p: &Policy, sw: &Software, today: NaiveDate) -> Diagnosis {
    Diagnosis {
        device: device_info(f, b(f, &["elevated"]).unwrap_or(false)),
        items: evaluate_items(f, p, sw, today),
        facts: f.clone(),
    }
}

/// 조회값을 판정 기준에 따라 판정한다. 시스템을 조회하지 않으므로 관리자 앱에서도 그대로 쓴다.
pub fn evaluate_items(f: &Value, p: &Policy, sw: &Software, today: NaiveDate) -> Vec<CheckItem> {
    let elevated = b(f, &["elevated"]).unwrap_or(false);
    let admin_hint = if elevated { "" } else { " (관리자 권한으로 실행하면 정확히 확인됩니다)" };
    let mut items: Vec<CheckItem> = Vec::new();

    // ---- PC-01 : 패스워드 최대 사용 기간 --------------------------------
    let pol_src = s(f, &["password_policy", "source"]);
    let never_expires = b(f, &["local_user", "found"]) == Some(true) && s(f, &["local_user", "password_expires"]).is_empty();
    let fix = "로컬 보안 정책(secpol.msc) > 계정 정책 > 암호 정책 > '최대 암호 사용 기간' 설정, 계정 속성의 '암호 사용 기간 제한 없음' 해제";
    items.push(match n(f, &["password_policy", "MaximumPasswordAge"]) {
        None => item(p, "PC-01", Verdict::Manual, format!("암호 정책 확인 불가{admin_hint}"), fix),
        Some(days) => {
            let mut cur = if days > 0 { format!("최대 암호 사용 기간: {days}일") } else { "최대 암호 사용 기간: 제한 없음".into() };
            if never_expires {
                cur.push_str("\n로그인 계정: '암호 사용 기간 제한 없음' 설정됨");
            } else {
                let exp = s(f, &["local_user", "password_expires"]);
                if !exp.is_empty() {
                    cur.push_str(&format!("\n암호 만료 예정일: {exp}"));
                }
            }
            cur.push_str(&format!("\n(확인 방법: {pol_src})"));
            let ok = days > 0 && days <= p.max_password_age_days && !never_expires;
            item(p, "PC-01", if ok { Verdict::Pass } else { Verdict::Fail }, cur, fix)
        }
    });

    // ---- PC-02 : 최소 길이 / 복잡도 -------------------------------------
    let fix = "로컬 보안 정책(secpol.msc) > 계정 정책 > 암호 정책 > '최소 암호 길이' 8 이상, '암호는 복잡성을 만족해야 함' 사용";
    let complexity = n(f, &["password_policy", "PasswordComplexity"]);
    items.push(match n(f, &["password_policy", "MinimumPasswordLength"]) {
        None => item(p, "PC-02", Verdict::Manual, format!("암호 정책 확인 불가{admin_hint}"), fix),
        Some(len) => {
            let cx = match complexity {
                Some(1) => "사용",
                Some(_) => "사용 안 함",
                None => "확인 불가 (관리자 권한 실행 필요)",
            };
            let cur = format!("최소 암호 길이: {len}자\n암호 복잡성: {cx}");
            let v = if len < p.min_password_length || matches!(complexity, Some(c) if c != 1) {
                Verdict::Fail
            } else if complexity.is_none() {
                Verdict::Manual
            } else {
                Verdict::Pass
            };
            item(p, "PC-02", v, cur, fix)
        }
    });

    // ---- PC-03 : 계정 잠금 임계값 ---------------------------------------
    let fix = "로컬 보안 정책(secpol.msc) > 계정 정책 > 계정 잠금 정책 > '계정 잠금 임계값' 5회 이하";
    items.push(match n(f, &["password_policy", "LockoutBadCount"]) {
        None => item(p, "PC-03", Verdict::Manual, format!("계정 잠금 정책 확인 불가{admin_hint}"), fix),
        Some(c) if c > 0 && c <= p.lockout_threshold => item(p, "PC-03", Verdict::Pass, format!("계정 잠금 임계값: {c}회"), fix),
        Some(c) if c > 0 => item(p, "PC-03", Verdict::Fail, format!("계정 잠금 임계값: {c}회"), fix),
        Some(_) => item(p, "PC-03", Verdict::Fail, "계정 잠금 임계값: 미설정 (잠기지 않음)", fix),
    });

    // ---- PC-04 : Guest 계정 ---------------------------------------------
    let fix = "컴퓨터 관리 > 로컬 사용자 및 그룹 > 사용자 > Guest > '계정 사용 안 함' 체크";
    items.push(match b(f, &["guest", "enabled"]) {
        Some(false) => item(p, "PC-04", Verdict::Pass, format!("Guest 계정({}): 사용 안 함", s(f, &["guest", "name"])), fix),
        Some(true) => item(p, "PC-04", Verdict::Fail, format!("Guest 계정({}): 사용 중", s(f, &["guest", "name"])), fix),
        None => item(p, "PC-04", Verdict::Manual, "Guest 계정 상태 확인 불가", fix),
    });

    // ---- PC-05 : 자동 로그인 --------------------------------------------
    let auto = s(f, &["autologon", "auto_admin_logon"]) == "1";
    let cur = if auto {
        format!(
            "자동 로그온(AutoAdminLogon): 사용 (계정: {})\n레지스트리 평문 암호 저장: {}",
            s(f, &["autologon", "default_user"]),
            if b(f, &["autologon", "default_password_present"]) == Some(true) { "있음" } else { "없음" }
        )
    } else {
        "자동 로그온(AutoAdminLogon): 사용 안 함".into()
    };
    items.push(item(p, "PC-05", if auto { Verdict::Fail } else { Verdict::Pass }, cur,
        "netplwiz 실행 > '사용자 이름과 암호를 입력해야 이 컴퓨터를 사용할 수 있음' 체크, Winlogon 레지스트리의 AutoAdminLogon=0 및 DefaultPassword 삭제"));

    // ---- PC-06 : 화면보호기 ---------------------------------------------
    items.push(check_screensaver(f, p));

    // ---- PC-07 : 공유 폴더 ----------------------------------------------
    let shares = arr(f, &["shares"]);
    let (mut custom, mut default) = (Vec::new(), Vec::new());
    for sh in &shares {
        let label = format!("{} ({})", s(sh, &["name"]), or_unset(&s(sh, &["path"])));
        if n(sh, &["type"]) == Some(0) { custom.push(label) } else { default.push(s(sh, &["name"])) }
    }
    let cur = format!(
        "사용자 공유 폴더: {}\n기본(관리) 공유: {}\nAutoShareWks: {}",
        if custom.is_empty() { "없음".into() } else { custom.join(", ") },
        if default.is_empty() { "없음".into() } else { default.join(", ") },
        or_unset(&s(f, &["auto_share_wks"]))
    );
    // 기본 공유는 AutoShareWks=0 으로 꺼야 재부팅 후에도 다시 생기지 않는다
    let default_left = p.check_default_shares && default.iter().any(|d| d != "IPC$") && s(f, &["auto_share_wks"]) != "0";
    items.push(item(p, "PC-07", if custom.is_empty() && !default_left { Verdict::Pass } else { Verdict::Fail }, cur,
        "컴퓨터 관리 > 공유 폴더 > 공유에서 불필요한 공유 중지 (Everyone 권한 제거), 기본 공유는 레지스트리 LanmanServer\\Parameters 의 AutoShareWks=0 설정 후 재시작"));

    // ---- PC-08 : 원격 접속 ----------------------------------------------
    let rdp_deny = s(f, &["remote", "rdp_deny"]);
    let sshd = s(f, &["remote", "sshd_status"]);
    let rdp_on = rdp_deny == "0";
    let ssh_on = sshd.eq_ignore_ascii_case("running");
    let cur = format!(
        "원격 데스크톱(RDP): {}{}\nOpenSSH 서버: {}\n원격 지원: {}",
        match rdp_deny.as_str() { "0" => "사용", "1" => "사용 안 함", _ => "확인 불가" },
        if rdp_on { format!(" (네트워크 수준 인증: {})", if s(f, &["remote", "rdp_nla"]) == "1" { "사용" } else { "사용 안 함" }) } else { String::new() },
        if sshd.is_empty() { "미설치".to_string() } else { sshd.clone() },
        if s(f, &["remote", "remote_assistance"]) == "1" { "허용" } else { "허용 안 함" }
    );
    let v = if rdp_on || ssh_on { Verdict::Fail } else if rdp_deny.is_empty() { Verdict::Manual } else { Verdict::Pass };
    items.push(item(p, "PC-08", v, cur,
        "설정 > 시스템 > 원격 데스크톱 > 끔, OpenSSH 서버 서비스 중지 (업무상 필요 시 접속 IP 제한·NLA 적용 및 승인 근거 확보)"));

    // ---- PC-09 : 방화벽 -------------------------------------------------
    let profiles = arr(f, &["firewall"]);
    let off: Vec<String> = profiles.iter().filter(|x| b(x, &["enabled"]) != Some(true)).map(|x| s(x, &["name"])).collect();
    let third = strs(f, &["firewall_products"]);
    let mut cur = if profiles.is_empty() {
        "Windows 방화벽 상태 확인 불가".to_string()
    } else {
        profiles.iter().map(|x| format!("{}: {}", s(x, &["name"]), if b(x, &["enabled"]) == Some(true) { "사용" } else { "사용 안 함" })).collect::<Vec<_>>().join("\n")
    };
    if !third.is_empty() {
        cur.push_str(&format!("\n타사 방화벽 제품: {}", third.join(", ")));
    }
    let v = if profiles.is_empty() {
        Verdict::Manual
    } else if off.is_empty() {
        Verdict::Pass
    } else if !third.is_empty() {
        Verdict::Manual // 타사 방화벽이 대신 동작 중일 수 있음
    } else {
        Verdict::Fail
    };
    items.push(item(p, "PC-09", v, cur, "Windows 보안 > 방화벽 및 네트워크 보호 > 도메인/개인/공용 네트워크 모두 '켬'"));

    // ---- PC-10 : 백신 ---------------------------------------------------
    let [av_update, av_realtime] = check_antivirus(f, p);
    items.push(av_update);

    // ---- PC-11 : 보안패치 -----------------------------------------------
    let last = s(f, &["updates", "last_hotfix_date"]);
    let age = NaiveDate::parse_from_str(&last, "%Y-%m-%d").ok().map(|d| (today - d).num_days());
    let blocked = s(f, &["updates", "no_auto_update"]) == "1" || s(f, &["updates", "wuauserv_start"]).eq_ignore_ascii_case("disabled");
    let cur = format!(
        "마지막 보안패치: {} ({}){}\n설치된 패치 수: {}\n자동 업데이트: {}",
        or_unset(&s(f, &["updates", "last_hotfix_id"])),
        or_unset(&last),
        age.map(|a| format!(", {a}일 경과")).unwrap_or_default(),
        s(f, &["updates", "hotfix_count"]),
        if blocked { "차단됨 (정책 또는 서비스 사용 안 함)" } else { "차단되지 않음" }
    );
    let v = match age {
        _ if blocked => Verdict::Fail,
        Some(a) if a <= p.patch_max_age_days => Verdict::Pass,
        Some(_) => Verdict::Fail,
        None => Verdict::Manual,
    };
    items.push(item(p, "PC-11", v, cur, "설정 > Windows 업데이트 > 업데이트 확인 후 전부 설치, 자동 업데이트 사용"));

    // ---- PC-12 : OS 지원 여부 -------------------------------------------
    items.push(check_os_support(f, p, today));

    // ---- PC-13 : 디스크 암호화 ------------------------------------------
    let drive = s(f, &["bitlocker", "drive"]);
    let fix = "제어판 > BitLocker 드라이브 암호화 > 시스템 드라이브 BitLocker 켜기 (복구 키는 보안 담당자에게 제출)";
    items.push(match s(f, &["bitlocker", "source"]).as_str() {
        "Get-BitLockerVolume" => {
            let prot = s(f, &["bitlocker", "protection"]);
            let cur = format!("{drive} BitLocker 보호: {prot} / 상태: {} / 암호화율: {}%", s(f, &["bitlocker", "volume_status"]), s(f, &["bitlocker", "percent"]));
            item(p, "PC-13", if prot == "On" { Verdict::Pass } else { Verdict::Fail }, cur, fix)
        }
        "shell" => {
            let code = n(f, &["bitlocker", "shell_code"]).unwrap_or(-1);
            let (txt, v) = match code {
                1 | 6 => ("켜짐", Verdict::Pass),
                2 => ("꺼짐", Verdict::Fail),
                3 => ("암호화 진행 중", Verdict::Manual),
                4 => ("암호 해독 진행 중", Verdict::Fail),
                5 => ("일시 중단됨", Verdict::Fail),
                _ => ("확인 불가", Verdict::Manual),
            };
            item(p, "PC-13", v, format!("{drive} BitLocker 보호: {txt} (상태 코드 {code})"), fix)
        }
        _ => item(p, "PC-13", Verdict::Manual, format!("BitLocker 상태 확인 불가{admin_hint}"), fix),
    });

    // ---- PC-14 : 자동실행 방지 ------------------------------------------
    let m = n(f, &["autorun", "machine_no_drive_type_autorun"]);
    let u = n(f, &["autorun", "user_no_drive_type_autorun"]);
    let autoplay_off = s(f, &["autorun", "disable_autoplay"]) == "1";
    let all_blocked = |x: Option<i64>| matches!(x, Some(val) if val & 0xFF == 0xFF);
    let show = |x: Option<i64>| x.map(|val| format!("0x{val:X}")).unwrap_or_else(|| "미설정".into());
    let cur = format!(
        "NoDriveTypeAutoRun(컴퓨터): {}\nNoDriveTypeAutoRun(사용자): {}\n자동 실행 사용 안 함(DisableAutoplay): {}",
        show(m), show(u), if autoplay_off { "설정" } else { "미설정" }
    );
    let ok = all_blocked(m) || all_blocked(u) || autoplay_off;
    items.push(item(p, "PC-14", if ok { Verdict::Pass } else { Verdict::Fail }, cur,
        "설정 > Bluetooth 및 장치 > 자동 실행 > 끔, 또는 그룹 정책 '자동 실행 끄기' 를 '모든 드라이브' 로 설정"));

    // ---- PC-15 : OS 보호 기능 -------------------------------------------
    let lua = s(f, &["protection", "enable_lua"]);
    let ss = s(f, &["protection", "smartscreen"]);
    let ss_pol = s(f, &["protection", "smartscreen_policy"]);
    let ss_off = ss.eq_ignore_ascii_case("off") || ss_pol == "0";
    let cur = format!(
        "사용자 계정 컨트롤(UAC): {}\nSmartScreen: {}",
        match lua.as_str() { "1" => "사용", "0" => "사용 안 함", _ => "확인 불가" },
        if ss_off { "사용 안 함".to_string() } else if ss.is_empty() { "기본값(사용)".to_string() } else { ss.clone() }
    );
    let v = if lua == "0" || ss_off { Verdict::Fail } else if lua.is_empty() { Verdict::Manual } else { Verdict::Pass };
    items.push(item(p, "PC-15", v, cur,
        "제어판 > 사용자 계정 컨트롤 설정 변경 > 기본값 이상, Windows 보안 > 앱 및 브라우저 컨트롤 > 평판 기반 보호 켬"));

    // ---- PC-16 : 관리자 계정 --------------------------------------------
    let admins = strs(f, &["admins"]);
    let login_short = s(f, &["login_user_short"]).to_lowercase();
    let is_admin = admins.iter().any(|a| a.rsplit('\\').next().unwrap_or("").to_lowercase() == login_short);
    let cur = if admins.is_empty() {
        "관리자 그룹 구성원 확인 불가".to_string()
    } else {
        format!("Administrators 그룹: {}\n로그인 계정({login_short})의 관리자 권한: {}", admins.join(", "), if is_admin { "있음" } else { "없음" })
    };
    items.push(item(p, "PC-16", Verdict::Manual, cur,
        "업무상 관리자 권한이 필요한지 확인하고, 불필요하면 표준 사용자로 전환"));

    // ---- PC-17 : 비인가 소프트웨어 --------------------------------------
    let installed = strs(f, &["installed_software"]);
    items.push(software_item(p, &installed, sw));

    // ---- PC-18 : 복구 콘솔 자동 로그온 (KISA PC-03) --------------------
    let level = s(f, &["recovery_console_security_level"]);
    items.push(item(
        p,
        "PC-18",
        if level == "1" { Verdict::Fail } else { Verdict::Pass },
        format!("복구 콘솔: 자동 관리 로그온 허용 = {}", match level.as_str() { "1" => "사용", "0" => "사용 안 함", _ => "사용 안 함 (미설정 기본값)" }),
        "로컬 보안 정책(secpol.msc) > 로컬 정책 > 보안 옵션 > '복구 콘솔: 자동 관리 로그온 허용' 을 '사용 안 함' 으로 설정",
    ));

    // ---- PC-19 : 불필요한 서비스 (KISA PC-05) ---------------------------
    // 수집기는 전체 서비스를 싣는다. 점검 대상은 설정의 목록으로 고른다
    let services = arr(f, &["services"]);
    let running: Vec<String> = services
        .iter()
        .filter(|x| sw.unnecessary_services.iter().any(|n| n.eq_ignore_ascii_case(&s(x, &["name"]))))
        .filter(|x| s(x, &["status"]).eq_ignore_ascii_case("running"))
        .map(|x| format!("{} ({})", s(x, &["display"]), s(x, &["name"])))
        .collect();
    let cur = format!(
        "실행 중인 불필요 서비스: {}\n점검 대상: {}\n(가이드 목록 중 OS 동작에 필수인 DHCP Client, DNS Client, Cryptographic Services, Automatic Updates, Print Spooler 등은 점검 대상에서 제외)",
        if running.is_empty() { "없음".into() } else { running.join(", ") },
        sw.unnecessary_services.join(", ")
    );
    items.push(item(p, "PC-19", if running.is_empty() { Verdict::Pass } else { Verdict::Fail }, cur,
        "서비스(services.msc)에서 해당 서비스를 중지하고 시작 유형을 '사용 안 함' 으로 설정"));

    // ---- PC-20 : NTFS (KISA PC-07) --------------------------------------
    let volumes = arr(f, &["volumes"]);
    let bad: Vec<String> = volumes
        .iter()
        .filter(|v| !matches!(s(v, &["fs"]).to_uppercase().as_str(), "NTFS" | "REFS"))
        .map(|v| format!("{} {}", s(v, &["drive"]), or_unset(&s(v, &["fs"]))))
        .collect();
    let cur = if volumes.is_empty() {
        "디스크 볼륨 확인 불가".to_string()
    } else {
        volumes.iter().map(|v| format!("{} {}", s(v, &["drive"]), or_unset(&s(v, &["fs"])))).collect::<Vec<_>>().join(", ")
    };
    let v = if volumes.is_empty() { Verdict::Manual } else if bad.is_empty() { Verdict::Pass } else { Verdict::Fail };
    items.push(item(p, "PC-20", v, cur, "FAT 계열 볼륨을 NTFS 로 변환 (convert <드라이브>: /fs:ntfs), 변환 전 데이터 백업"));

    // ---- PC-21 : 멀티 부팅 (KISA PC-08) ---------------------------------
    let fix = "시스템 구성(msconfig) > 부팅 탭에서 사용하지 않는 OS 항목 삭제";
    items.push(match n(f, &["boot_entries"]) {
        // 부팅 관리자 1개 + OS 로더 개수
        Some(c) if c <= 2 => item(p, "PC-21", Verdict::Pass, format!("부팅 항목(OS): {}개", (c - 1).max(0)), fix),
        Some(c) => item(p, "PC-21", Verdict::Fail, format!("부팅 항목(OS): {}개", c - 1), fix),
        None => item(p, "PC-21", Verdict::Manual, format!("부팅 구성 확인 불가{admin_hint}"), fix),
    });

    // ---- PC-22 : 브라우저 임시 파일 (KISA PC-09) -------------------------
    let pol = s(f, &["browser", "cache_persistent_policy"]);
    let user = s(f, &["browser", "cache_persistent"]);
    let effective = if pol.is_empty() { user.clone() } else { pol.clone() };
    let edge = s(f, &["browser", "edge_clear_on_exit"]) == "1";
    let cur = format!(
        "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기: {}{}\nEdge 종료 시 검색 데이터 삭제 정책: {}",
        if effective == "0" { "사용" } else { "사용 안 함" },
        if pol.is_empty() { "" } else { " (그룹 정책)" },
        if edge { "사용" } else { "미설정" }
    );
    items.push(item(p, "PC-22", if effective == "0" || edge { Verdict::Pass } else { Verdict::Fail }, cur,
        "인터넷 옵션(inetcpl.cpl) > 고급 > '브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기' 체크"));

    // ---- PC-23 : 원격 지원 (KISA PC-18) ---------------------------------
    let ra_pol = s(f, &["remote", "remote_assistance_policy"]);
    let ra = if ra_pol.is_empty() { s(f, &["remote", "remote_assistance"]) } else { ra_pol.clone() };
    let offer = s(f, &["remote", "remote_assistance_offer"]) == "1";
    let cur = format!(
        "원격 지원 연결 허용: {}{}\n원격 지원 제공 정책: {}",
        if ra == "1" { "사용" } else { "사용 안 함" },
        if ra_pol.is_empty() { "" } else { " (그룹 정책)" },
        if offer { "사용" } else { "사용 안 함" }
    );
    items.push(item(p, "PC-23", if ra == "1" || offer { Verdict::Fail } else { Verdict::Pass }, cur,
        "시스템 속성 > 원격 > '이 컴퓨터에 대한 원격 지원 연결 허용' 해제, 그룹 정책 '원격 지원 제공 구성' 사용 안 함"));

    // ---- PC-24 : 백신 실시간 감시 (KISA PC-14) --------------------------
    items.push(av_realtime);

    items
}

fn device_info(f: &Value, elevated: bool) -> Device {
    let adapters = arr(f, &["adapters"]);
    let is_v4 = |ip: &String| !ip.contains(':');
    let ip_candidates: Vec<String> = adapters.iter().flat_map(|a| strs(a, &["ips"])).filter(is_v4).collect();
    // 기본 게이트웨이가 있는 어댑터를 우선한다
    let with_gw = adapters.iter().find(|a| !strs(a, &["gw"]).is_empty());
    let ip = crate::util::primary_ip()
        .filter(|ip| ip_candidates.contains(ip))
        .or_else(|| with_gw.and_then(|a| strs(a, &["ips"]).into_iter().find(is_v4)))
        .or_else(|| ip_candidates.first().cloned())
        .unwrap_or_default();
    let mac = adapters
        .iter()
        .find(|a| strs(a, &["ips"]).contains(&ip))
        .map(|a| s(a, &["mac"]))
        .unwrap_or_default();
    let console = s(f, &["console_user"]);
    let build = s(f, &["os_build"]);
    let (ubr, disp) = (s(f, &["ubr"]), s(f, &["display_version"]));
    Device {
        hostname: s(f, &["hostname"]),
        os_family: "windows".into(),
        os_name: s(f, &["os_caption"]),
        os_version: if disp.is_empty() { s(f, &["os_version"]) } else { format!("{disp} ({})", s(f, &["os_version"])) },
        os_build: if ubr.is_empty() { build } else { format!("{build}.{ubr}") },
        login_account: if console.is_empty() { s(f, &["process_user"]) } else { console },
        ip_address: ip,
        ip_candidates,
        mac_address: mac,
        serial_number: s(f, &["serial"]),
        model: s(f, &["model"]),
        elevated,
    }
}

fn check_screensaver(f: &Value, p: &Policy) -> CheckItem {
    // 그룹 정책 값이 있으면 사용자 설정보다 우선한다
    let pick = |pol: &str, user: &str| {
        let v = s(f, &["screensaver", pol]);
        if v.is_empty() { s(f, &["screensaver", user]) } else { v }
    };
    let active = pick("pol_active", "active") == "1";
    let secure = pick("pol_secure", "secure") == "1";
    let timeout = pick("pol_timeout", "timeout").parse::<i64>().unwrap_or(0);
    let has_exe = !pick("pol_exe", "exe").is_empty();
    let inactivity = n(f, &["screensaver", "inactivity_timeout_secs"]).unwrap_or(0);

    let saver_ok = active && secure && has_exe && timeout > 0 && timeout <= p.screen_lock_seconds;
    let policy_ok = inactivity > 0 && inactivity <= p.screen_lock_seconds;
    let cur = format!(
        "화면 보호기: {}\n대기 시간: {}\n다시 시작할 때 로그온 화면 표시: {}\n컴퓨터 비활성 잠금 정책(InactivityTimeoutSecs): {}",
        if active && has_exe { "사용" } else { "사용 안 함" },
        if timeout > 0 { format!("{}분 ({timeout}초)", timeout / 60) } else { "미설정".into() },
        if secure { "사용" } else { "사용 안 함" },
        if inactivity > 0 { format!("{inactivity}초") } else { "미설정".into() }
    );
    item(
        p,
        "PC-06",
        if saver_ok || policy_ok { Verdict::Pass } else { Verdict::Fail },
        cur,
        "설정 > 개인 설정 > 잠금 화면 > 화면 보호기: 화면 보호기 선택, 대기 10분 이하, '다시 시작할 때 로그온 화면 표시' 체크",
    )
}

/// PC-10 (설치·업데이트) 와 PC-24 (실시간 감시)
fn check_antivirus(f: &Value, p: &Policy) -> [CheckItem; 2] {
    let fix_update = "회사 표준 백신 설치 및 엔진/패턴 최신 업데이트 (Windows 보안 > 바이러스 및 위협 방지 > 보호 업데이트)";
    let fix_realtime = "백신의 실시간 감시 켬 (Windows 보안 > 바이러스 및 위협 방지 > 설정 관리 > 실시간 보호)";
    let products = arr(f, &["antivirus"]);
    let (mut lines, mut any_fresh, mut any_on) = (Vec::new(), false, false);
    for pr in &products {
        // productState: 0x00RRSSUU → SS(0x10/0x11=실시간 감시 켜짐), UU(0x00=최신)
        let state = n(pr, &["state"]).unwrap_or(0);
        let on = matches!((state >> 8) & 0xFF, 0x10 | 0x11);
        let fresh = state & 0xFF == 0;
        any_fresh |= fresh;
        any_on |= on;
        lines.push(format!(
            "{}: 실시간 감시 {} / 엔진 {}",
            s(pr, &["name"]),
            if on { "켜짐" } else { "꺼짐" },
            if fresh { "최신" } else { "업데이트 필요" }
        ));
    }
    let defender = at(f, &["defender"]);
    if !defender.is_null() {
        lines.push(format!(
            "Microsoft Defender 상세: 실시간 보호 {} / 정의 파일 {} ({}일 경과)",
            if b(defender, &["realtime_enabled"]) == Some(true) { "켜짐" } else { "꺼짐" },
            or_unset(&s(defender, &["signature_date"])),
            s(defender, &["signature_age"])
        ));
    }
    let (update, realtime) = if products.is_empty() {
        // 보안 센터를 조회할 수 없는 환경: Defender 상태로만 판단
        if defender.is_null() {
            lines.push("설치된 백신 확인 불가 (Windows 보안 센터 조회 실패)".into());
            (Verdict::Manual, Verdict::Manual)
        } else {
            let fresh = n(defender, &["signature_age"]).unwrap_or(99) <= 7;
            let on = b(defender, &["realtime_enabled"]) == Some(true);
            (if fresh { Verdict::Pass } else { Verdict::Fail }, if on { Verdict::Pass } else { Verdict::Fail })
        }
    } else {
        (if any_fresh { Verdict::Pass } else { Verdict::Fail }, if any_on { Verdict::Pass } else { Verdict::Fail })
    };
    let cur = lines.join("\n");
    [item(p, "PC-10", update, cur.clone(), fix_update), item(p, "PC-24", realtime, cur, fix_realtime)]
}

fn check_os_support(f: &Value, p: &Policy, today: NaiveDate) -> CheckItem {
    let build = n(f, &["os_build"]).unwrap_or(0);
    let name = format!("{} {} (빌드 {build})", s(f, &["os_caption"]), s(f, &["display_version"]));
    let fix = "지원 중인 Windows 11 최신 버전으로 업그레이드 (업그레이드 불가 기종은 교체 또는 ESU 가입)";
    if build == 0 {
        return item(p, "PC-12", Verdict::Manual, "OS 빌드 확인 불가", fix);
    }
    if build < 22000 {
        return item(p, "PC-12", Verdict::Fail, format!("{name}\nWindows 10 이하: 2025-10-14 기술지원 종료 (ESU 가입 시 예외 근거 확인)"), fix);
    }
    // 알려진 빌드 중 현재 빌드 이하에서 가장 가까운 것
    match WIN11_EOS.iter().rev().find(|(b0, _, _)| build >= *b0) {
        Some((b0, ver, eos)) if build < b0 + 1000 => {
            let expired = NaiveDate::parse_from_str(eos, "%Y-%m-%d").map(|d| today > d).unwrap_or(false);
            item(
                p,
                "PC-12",
                if expired { Verdict::Fail } else { Verdict::Pass },
                format!("{name}\nWindows 11 {ver} 서비스 종료일: {eos}{}", if expired { " (종료됨)" } else { "" }),
                fix,
            )
        }
        _ => item(p, "PC-12", Verdict::Pass, format!("{name}\n최신 릴리스 (서비스 종료일 미등록)"), fix),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn find<'a>(d: &'a Diagnosis, code: &str) -> &'a CheckItem {
        d.items.iter().find(|i| i.code == code).unwrap()
    }

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 30).unwrap()
    }

    #[test]
    fn hardened_pc_passes() {
        let f = json!({
            "elevated": true, "hostname": "PC-01", "console_user": "CORP\\kim", "os_caption": "Microsoft Windows 11 Pro",
            "os_version": "10.0.26100", "os_build": 26100, "display_version": "24H2", "ubr": "2314",
            "adapters": [{"desc": "eth", "mac": "AA:BB", "ips": ["10.0.0.5", "fe80::1"], "gw": ["10.0.0.1"]}],
            "password_policy": {"source": "secedit", "MaximumPasswordAge": 90, "MinimumPasswordLength": 8, "PasswordComplexity": 1, "LockoutBadCount": 5},
            "local_user": {"found": true, "password_expires": "2027-02-01"},
            "guest": {"name": "Guest", "enabled": false},
            "autologon": {"auto_admin_logon": "0"},
            "screensaver": {"active": "1", "secure": "1", "timeout": "600", "exe": "C:\\Windows\\system32\\scrnsave.scr"},
            "shares": [{"name": "C$", "path": "C:\\", "type": 2147483648.0}, {"name": "IPC$", "path": "", "type": 2147483651.0}],
            "auto_share_wks": "0", "recovery_console_security_level": "0",
            "services": [{"name": "RemoteRegistry", "display": "Remote Registry", "status": "Stopped", "start": "Disabled"}, {"name": "Dhcp", "display": "DHCP Client", "status": "Running", "start": "Automatic"}],
            "volumes": [{"drive": "C:", "fs": "NTFS"}], "boot_entries": 2,
            "browser": {"cache_persistent": "0"},
            "remote": {"rdp_deny": "1", "sshd_status": "", "remote_assistance": "0"},
            "firewall": [{"name": "Domain", "enabled": true}, {"name": "Private", "enabled": true}, {"name": "Public", "enabled": true}],
            "antivirus": [{"name": "V3", "state": 266240.0}],
            "updates": {"hotfix_count": 6, "last_hotfix_id": "KB5", "last_hotfix_date": "2026-12-10"},
            "bitlocker": {"source": "Get-BitLockerVolume", "drive": "C:", "protection": "On", "volume_status": "FullyEncrypted", "percent": 100},
            "autorun": {"machine_no_drive_type_autorun": "255"},
            "protection": {"enable_lua": "1", "smartscreen": "Warn"},
            "admins": ["PC-01\\Administrator", "CORP\\kim"], "login_user_short": "kim",
            "installed_software": ["Microsoft Edge"]
        });
        let d = evaluate(&f, &Policy::default(), &Software::default(), today());
        assert_eq!(d.items.len(), 24);
        for i in &d.items {
            let want = if i.code == "PC-16" { Verdict::Manual } else { Verdict::Pass };
            assert_eq!(i.result, want, "{} {}", i.code, i.current);
        }
        assert_eq!(d.device.ip_candidates, vec!["10.0.0.5"]);
        assert!(find(&d, "PC-16").current.contains("있음"));
    }

    #[test]
    fn weak_pc_fails_and_non_admin_is_manual() {
        let f = json!({
            "elevated": false, "os_build": 19045, "os_caption": "Microsoft Windows 10 Pro",
            "password_policy": {"source": "net accounts", "MaximumPasswordAge": -1, "MinimumPasswordLength": 8, "LockoutBadCount": -1},
            "guest": {"name": "Guest", "enabled": true},
            "autologon": {"auto_admin_logon": "1", "default_user": "kim", "default_password_present": true},
            "screensaver": {"active": "1", "secure": "0", "timeout": "900"},
            "shares": {"name": "Share", "path": "D:\\Share", "type": 0},
            "remote": {"rdp_deny": "0", "rdp_nla": "1", "remote_assistance": "1"},
            "recovery_console_security_level": "1",
            "services": [{"name": "RemoteRegistry", "display": "Remote Registry", "status": "Running", "start": "Automatic"}],
            "volumes": [{"drive": "C:", "fs": "NTFS"}, {"drive": "D:", "fs": "FAT32"}], "boot_entries": 3,
            "firewall": [{"name": "Public", "enabled": false}],
            "antivirus": [{"name": "Windows Defender", "state": 393472.0}],
            "updates": {"last_hotfix_date": "2026-06-01"},
            "bitlocker": {"source": "shell", "drive": "C:", "shell_code": 2},
            "autorun": {}, "protection": {"enable_lua": "0"},
            "installed_software": ["KakaoTalk", "Outline"]
        });
        let d = evaluate(&f, &Policy::default(), &Software::default(), today());
        for code in ["PC-01", "PC-03", "PC-04", "PC-05", "PC-06", "PC-07", "PC-08", "PC-09", "PC-11", "PC-12", "PC-13", "PC-14", "PC-15", "PC-18", "PC-19", "PC-20", "PC-21", "PC-22", "PC-23", "PC-24"] {
            assert_eq!(find(&d, code).result, Verdict::Fail, "{code}");
        }
        // Defender: 정의 파일은 최신(양호)이지만 실시간 감시가 꺼져 있음
        assert_eq!(find(&d, "PC-10").result, Verdict::Pass);
        // 길이는 충족하지만 복잡도는 관리자 권한 없이는 알 수 없음
        assert_eq!(find(&d, "PC-02").result, Verdict::Manual);
        // "Outline" 은 짧은 키워드 "LINE" 에 걸리면 안 된다
        let sw = find(&d, "PC-17");
        assert_eq!(sw.result, Verdict::Manual);
        assert!(sw.current.contains("KakaoTalk") && !sw.current.contains("Outline"));
    }

    #[test]
    fn default_admin_shares_fail_unless_autoshare_disabled() {
        let f = json!({"shares": [{"name": "C$", "path": "C:\\", "type": 2147483648.0}]});
        let d = evaluate(&f, &Policy::default(), &Software::default(), today());
        assert_eq!(find(&d, "PC-07").result, Verdict::Fail);
        let relaxed = Policy { check_default_shares: false, ..Policy::default() };
        let d = evaluate(&f, &relaxed, &Software::default(), today());
        assert_eq!(find(&d, "PC-07").result, Verdict::Pass);
        assert_eq!(find(&d, "PC-07").kisa, "PC-04");
    }

    #[test]
    fn empty_facts_do_not_panic() {
        let d = evaluate(&json!({}), &Policy::default(), &Software::default(), today());
        assert_eq!(d.items.len(), 24);
    }
}
