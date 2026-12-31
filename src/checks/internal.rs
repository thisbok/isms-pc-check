//! 내규용 추가 점검 항목 (IN-01 ~ IN-13)
//!
//! ISMS-P / KISA 가이드 항목(PC-01 ~ 24)에는 없지만 침해 사고에 자주 쓰이는 경로를 확인한다.
//! 다른 항목과 같이 조회값(`facts`)만으로 판정하므로 관리자 앱이 기준을 바꿔 다시 판정할 수 있다.
//! 조회값은 `facts.extra`(OS 별)와 `facts.installed_software` 에 있다. `extra` 가 없는 결과(이전 버전
//! 클라이언트)는 조회가 필요한 항목을 '해당없음' 으로 둔다.

use super::{item, match_keywords};
use crate::config::{Policy, Software};
use crate::model::{CheckItem, Verdict};
use serde_json::Value;

pub const CODES: [&str; 13] =
    ["IN-01", "IN-02", "IN-03", "IN-04", "IN-05", "IN-06", "IN-07", "IN-08", "IN-09", "IN-10", "IN-11", "IN-12", "IN-13"];

/// 개인용 클라우드 동기화 프로그램 (설치 여부만 본다)
const CLOUD_APPS: [&str; 8] = ["Dropbox", "Google Drive", "MEGAsync", "MEGA", "pCloud", "NAVER MYBOX", "네이버 MYBOX", "Box Drive"];

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(x)) => x.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn list<'a>(v: &'a Value, key: &str) -> Vec<&'a Value> {
    match v.get(key) {
        Some(Value::Array(a)) => a.iter().filter(|x| !x.is_null()).collect(),
        Some(Value::Null) | None => vec![],
        Some(single) => vec![single], // PowerShell 이 원소 1개짜리 배열을 풀어버린 경우
    }
}

/// "131.0.6778.86" 같은 버전을 숫자 묶음으로 바꾼다. 숫자가 아닌 글자는 구분자로 본다.
fn version_parts(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).filter_map(|p| p.parse().ok()).collect()
}

/// a < b 인지 (자릿수가 다르면 모자란 쪽을 0 으로 본다). 버전을 읽을 수 없으면 None.
fn version_lt(a: &str, b: &str) -> Option<bool> {
    let (mut x, mut y) = (version_parts(a), version_parts(b));
    if x.is_empty() || y.is_empty() {
        return None;
    }
    let n = x.len().max(y.len());
    x.resize(n, 0);
    y.resize(n, 0);
    Some(x < y)
}

/// 내규 항목을 판정한다. `os_family` 는 "windows" 또는 "macos".
pub fn evaluate(os_family: &str, facts: &Value, p: &Policy, sw: &Software) -> Vec<CheckItem> {
    let win = os_family == "windows";
    let installed: Vec<String> = list(facts, "installed_software").iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
    let extra = facts.get("extra").filter(|v| v.is_object());
    let old_client = "이 결과에는 조회값이 없습니다 (이전 버전 클라이언트로 진단). 새 클라이언트로 다시 진단하면 판정됩니다.";
    let mut items = Vec::new();

    // ---- IN-01 : 필수 보안 프로그램 ---------------------------------------
    let required: Vec<&String> = sw.required_keywords.iter().filter(|k| !k.trim().is_empty()).collect();
    items.push(if required.is_empty() {
        item(p, "IN-01", Verdict::Na, "필수 보안 프로그램 목록이 지정되지 않았습니다 (관리자 앱의 소프트웨어 탭에서 지정).", "")
    } else {
        let (mut found, mut missing) = (Vec::new(), Vec::new());
        for k in required {
            let hits = match_keywords(installed.iter().map(String::as_str), std::slice::from_ref(k));
            if hits.is_empty() { missing.push(k.clone()) } else { found.push(format!("{k}: {}", hits.join(", "))) }
        }
        let mut cur = String::new();
        if !missing.is_empty() {
            cur.push_str(&format!("설치되지 않은 필수 프로그램:\n{}\n", missing.join("\n")));
        }
        if !found.is_empty() {
            cur.push_str(&format!("설치 확인:\n{}", found.join("\n")));
        }
        item(p, "IN-01", if missing.is_empty() { Verdict::Pass } else { Verdict::Fail }, cur,
            "사내 지정 보안 프로그램(백신·EDR·DLP·매체제어 등)을 설치하고 정상 동작하는지 확인")
    });

    // ---- IN-02 : 주요 프로그램 최소 버전 -----------------------------------
    items.push(if sw.min_versions.is_empty() {
        item(p, "IN-02", Verdict::Na, "최소 버전 기준이 지정되지 않았습니다 (관리자 앱의 소프트웨어 탭에서 지정).", "")
    } else if extra.is_none() {
        item(p, "IN-02", Verdict::Na, old_client, "")
    } else {
        let versions: Vec<(String, String)> = list(extra.unwrap(), "software_versions")
            .iter()
            .map(|v| (text(v, "name"), text(v, "version")))
            .filter(|(n, _)| !n.is_empty())
            .collect();
        let (mut old, mut ok, mut unknown) = (Vec::new(), Vec::new(), Vec::new());
        for (keyword, min) in &sw.min_versions {
            let names = match_keywords(versions.iter().map(|(n, _)| n.as_str()), std::slice::from_ref(keyword));
            for name in names {
                let ver = versions.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str()).unwrap_or("");
                match version_lt(ver, min) {
                    Some(true) => old.push(format!("{name} {ver} (기준 {min} 이상)")),
                    Some(false) => ok.push(format!("{name} {ver}")),
                    None => unknown.push(format!("{name} (버전 확인 불가, 기준 {min} 이상)")),
                }
            }
        }
        let mut cur = String::new();
        for (title, rows) in [("기준보다 낮은 버전", &old), ("버전을 확인하지 못함", &unknown), ("기준 충족", &ok)] {
            if !rows.is_empty() {
                cur.push_str(&format!("{title}:\n{}\n", rows.join("\n")));
            }
        }
        if cur.is_empty() {
            cur.push_str("기준을 지정한 프로그램이 설치되어 있지 않습니다.");
        }
        let verdict = if !old.is_empty() { Verdict::Fail } else if !unknown.is_empty() { Verdict::Manual } else { Verdict::Pass };
        item(p, "IN-02", verdict, cur, "해당 프로그램을 최신 버전으로 업데이트 (자동 업데이트 사용 권장)")
    });

    let Some(x) = extra else {
        // 조회값이 필요한 나머지 항목은 판정할 수 없다. 설치 목록만으로 되는 IN-06 은 아래에서 따로 넣는다.
        for code in ["IN-03", "IN-04", "IN-05"] {
            items.push(item(p, code, Verdict::Na, old_client, ""));
        }
        items.push(cloud_item(p, &installed, &Value::Null, win));
        for code in ["IN-07", "IN-08", "IN-09", "IN-10", "IN-11", "IN-12", "IN-13"] {
            items.push(item(p, code, Verdict::Na, old_client, ""));
        }
        return items;
    };

    // ---- IN-03 : 패스워드 없이 쓸 수 있는 로컬 계정 --------------------------
    items.push(if win {
        let accounts = list(x, "local_accounts");
        let open: Vec<String> = accounts
            .iter()
            .filter(|a| a.get("enabled").and_then(Value::as_bool) == Some(true) && a.get("password_required").and_then(Value::as_bool) == Some(false))
            .map(|a| text(a, "name"))
            .collect();
        if accounts.is_empty() {
            item(p, "IN-03", Verdict::Manual, "로컬 계정 목록을 조회하지 못했습니다.", "사용 중인 로컬 계정에 패스워드가 설정되어 있는지 확인")
        } else if open.is_empty() {
            item(p, "IN-03", Verdict::Pass, format!("사용 중인 로컬 계정 {}개 모두 패스워드가 필요합니다.", accounts.iter().filter(|a| a.get("enabled").and_then(Value::as_bool) == Some(true)).count()), "")
        } else {
            item(p, "IN-03", Verdict::Fail, format!("패스워드 없이 쓸 수 있는 계정:\n{}", open.join("\n")),
                "해당 계정에 패스워드를 설정하거나 사용하지 않는 계정이면 비활성화 (net user <계정> /passwordreq:yes)")
        }
    } else {
        item(p, "IN-03", Verdict::Na, "macOS 는 자동 로그인 금지(PC-05)와 패스워드 정책(PC-02)으로 확인합니다.", "")
    });

    // ---- IN-04 : 취약한 파일 공유 프로토콜 (SMBv1) ---------------------------
    items.push(if win {
        let server = text(x, "smb1_server"); // 1 = 사용, 0 = 사용 안 함, 빈 값 = 미설정
        let client = text(x, "smb1_client_start"); // mrxsmb10 드라이버 시작 유형. 4 = 사용 안 함, 빈 값 = 드라이버 없음
        let server_on = server == "1";
        let client_on = !client.is_empty() && client != "4";
        let cur = format!(
            "SMBv1 서버: {}\nSMBv1 클라이언트 드라이버(mrxsmb10): {}",
            match server.as_str() { "1" => "사용", "0" => "사용 안 함", _ => "미설정 (Windows 기본값)" },
            if client.is_empty() { "없음 (기능 미설치)".to_string() } else if client == "4" { "사용 안 함".to_string() } else { format!("사용 (시작 유형 {client})") },
        );
        item(p, "IN-04", if server_on || client_on { Verdict::Fail } else { Verdict::Pass }, cur,
            "Windows 기능 켜기/끄기에서 'SMB 1.0/CIFS 파일 공유 지원' 을 해제 (워너크라이 등 랜섬웨어 전파 경로)")
    } else {
        item(p, "IN-04", Verdict::Na, "macOS 는 SMBv1 서버를 제공하지 않습니다.", "")
    });

    // ---- IN-05 : 근거리·무선 공유 -------------------------------------------
    items.push(if win {
        let near = text(x, "near_share"); // 0 끔, 1 내 디바이스만, 2 주변의 모든 사용자
        let hotspot = text(x, "hotspot_service").eq_ignore_ascii_case("running");
        let ics = text(x, "ics_service").eq_ignore_ascii_case("running");
        let cur = format!(
            "근거리 공유: {}\n모바일 핫스팟 서비스: {}\n인터넷 연결 공유(ICS) 서비스: {}",
            match near.as_str() { "2" => "주변의 모든 사용자", "1" => "내 디바이스만", "0" => "끔", _ => "미설정 (끔)" },
            if hotspot { "실행 중" } else { "중지" },
            if ics { "실행 중" } else { "중지" },
        );
        let verdict = if near == "2" { Verdict::Fail } else if hotspot || ics { Verdict::Manual } else { Verdict::Pass };
        item(p, "IN-05", verdict, cur, "설정 > 시스템 > 근거리 공유를 끄거나 '내 디바이스만' 으로 변경, 모바일 핫스팟·인터넷 연결 공유는 사용하지 않음")
    } else {
        let airdrop = text(x, "airdrop_mode");
        let nat_on = text(x, "internet_sharing").replace(' ', "").contains("Enabled=1");
        let bt = text(x, "bluetooth_sharing") == "1";
        let cur = format!(
            "AirDrop 수신: {}\n인터넷 공유: {}\nBluetooth 공유: {}",
            if airdrop.is_empty() { "미설정 (기본값: 연락처만)" } else { airdrop.as_str() },
            if nat_on { "켬" } else { "끔" },
            if bt { "켬" } else { "끔" },
        );
        let verdict = if airdrop.eq_ignore_ascii_case("Everyone") || nat_on { Verdict::Fail } else if bt { Verdict::Manual } else { Verdict::Pass };
        item(p, "IN-05", verdict, cur, "AirDrop 을 '연락처만' 또는 '수신 끔' 으로 변경하고, 시스템 설정 > 일반 > 공유에서 인터넷 공유·Bluetooth 공유를 끔")
    });

    // ---- IN-06 : 개인 클라우드 동기화 ----------------------------------------
    items.push(cloud_item(p, &installed, x, win));

    // ---- IN-07 : 이동식 저장매체 쓰기 통제 ------------------------------------
    items.push(if win {
        let (usbstor, deny_all, deny_write) = (text(x, "usbstor_start"), text(x, "removable_deny_all"), text(x, "removable_deny_write"));
        let blocked = usbstor == "4" || deny_all == "1" || deny_write == "1";
        let cur = format!(
            "USB 저장장치 드라이버(USBSTOR): {}\n이동식 저장소 모든 액세스 거부 정책: {}\n이동식 디스크 쓰기 거부 정책: {}",
            if usbstor == "4" { "사용 안 함" } else { "사용" },
            if deny_all == "1" { "적용" } else { "미적용" },
            if deny_write == "1" { "적용" } else { "미적용" },
        );
        // OS 정책이 없더라도 매체제어 솔루션이 막고 있을 수 있으므로 취약이 아니라 수동 확인으로 둔다
        item(p, "IN-07", if blocked { Verdict::Pass } else { Verdict::Manual }, cur,
            "매체제어(DLP) 솔루션으로 통제 중인지 확인. 아니면 그룹 정책 '이동식 디스크: 쓰기 권한 거부' 를 적용")
    } else {
        item(p, "IN-07", Verdict::Na, "macOS 는 OS 자체 설정으로 판정하지 않습니다 (MDM·매체제어 솔루션으로 통제).", "")
    });

    // ---- IN-08 : 부팅 보안 ---------------------------------------------------
    items.push(if win {
        let sb = text(x, "secure_boot");
        let (verdict, cur) = match sb.as_str() {
            "1" => (Verdict::Pass, "보안 부팅(Secure Boot): 사용"),
            "0" => (Verdict::Fail, "보안 부팅(Secure Boot): 사용 안 함"),
            _ => (Verdict::Manual, "보안 부팅 상태를 확인하지 못했습니다 (레거시 BIOS 부팅이거나 미지원 기기)."),
        };
        item(p, "IN-08", verdict, cur, "UEFI 설정에서 보안 부팅(Secure Boot)을 켬 (부트킷·루트킷 방지)")
    } else {
        let ssv = text(x, "authenticated_root").to_lowercase();
        let (verdict, cur) = if ssv.contains("enabled") {
            (Verdict::Pass, format!("서명된 시스템 볼륨: {}", text(x, "authenticated_root")))
        } else if ssv.contains("disabled") {
            (Verdict::Fail, format!("서명된 시스템 볼륨: {}", text(x, "authenticated_root")))
        } else {
            (Verdict::Manual, "서명된 시스템 볼륨 상태를 확인하지 못했습니다.".to_string())
        };
        item(p, "IN-08", verdict, cur, "복구 모드에서 `csrutil authenticated-root enable` 로 서명된 시스템 볼륨 보호를 다시 켬")
    });

    // ---- IN-09 : Office 매크로 실행 통제 --------------------------------------
    items.push(if win {
        // 앱별 [앱 이름, VBAWarnings, 인터넷 문서 매크로 차단]. VBAWarnings 1 = 모든 매크로 허용
        let apps = list(x, "office_macro");
        if apps.is_empty() {
            item(p, "IN-09", Verdict::Na, "Microsoft Office 설정이 없습니다 (미설치).", "")
        } else {
            let mut bad = false;
            let rows: Vec<String> = apps
                .iter()
                .map(|a| {
                    let (warn, block) = (text(a, "vba_warnings"), text(a, "block_internet"));
                    bad |= warn == "1" || block == "0";
                    format!(
                        "{}: 매크로 설정 {}, 인터넷에서 받은 문서의 매크로 {}",
                        text(a, "app"),
                        match warn.as_str() { "1" => "모든 매크로 허용", "2" => "알림 후 사용 안 함", "3" => "서명된 매크로만", "4" => "모두 사용 안 함", _ => "미설정 (기본값: 알림 후 사용 안 함)" },
                        match block.as_str() { "1" => "차단 (정책)", "0" => "허용 (정책으로 차단 해제)", _ => "미설정 (기본값: 차단)" },
                    )
                })
                .collect();
            item(p, "IN-09", if bad { Verdict::Fail } else { Verdict::Pass }, rows.join("\n"),
                "Office 보안 센터에서 매크로를 '알림이 포함된 VBA 매크로 사용 안 함' 이상으로 설정하고 인터넷에서 받은 문서의 매크로 차단을 유지")
        }
    } else {
        let state = text(x, "office_macro_state");
        if state.is_empty() {
            item(p, "IN-09", Verdict::Na, "Microsoft Office 설정이 없습니다 (미설치 또는 기본값).", "")
        } else {
            item(p, "IN-09", if state.eq_ignore_ascii_case("EnabledWithoutWarnings") { Verdict::Fail } else { Verdict::Pass },
                format!("매크로 실행 설정: {state}"), "Office 환경설정 > 보안에서 매크로를 '알림 후 사용 안 함' 이상으로 설정")
        }
    });

    // ---- IN-10 : 이름 확인 프로토콜 (LLMNR / NetBIOS) --------------------------
    items.push(if win {
        let llmnr_off = text(x, "llmnr_enable_multicast") == "0";
        let netbios: Vec<String> = list(x, "netbios_options").iter().filter_map(|v| v.as_i64().map(|n| n.to_string()).or_else(|| v.as_str().map(str::to_string))).collect();
        let netbios_off = !netbios.is_empty() && netbios.iter().all(|v| v == "2");
        let cur = format!(
            "LLMNR: {}\nNetBIOS over TCP/IP: {}",
            if llmnr_off { "사용 안 함 (정책)" } else { "사용 (Windows 기본값)" },
            if netbios.is_empty() { "확인 불가".to_string() } else if netbios_off { "모든 어댑터에서 사용 안 함".to_string() } else { "사용 중인 어댑터 있음".to_string() },
        );
        // Windows 기본값이 '사용' 이라 대부분의 PC 가 걸리므로 취약이 아니라 수동 확인으로 둔다
        item(p, "IN-10", if llmnr_off && netbios_off { Verdict::Pass } else { Verdict::Manual }, cur,
            "그룹 정책 '멀티캐스트 이름 확인 끄기' 를 적용하고 어댑터의 NetBIOS over TCP/IP 를 사용 안 함으로 설정 (같은 네트워크에서의 계정 정보 탈취 방지)")
    } else {
        item(p, "IN-10", Verdict::Na, "Windows 전용 항목입니다.", "")
    });

    // ---- IN-11 : 중앙 관리 등록 ------------------------------------------------
    items.push(if win {
        let (domain, aad, mdm) = (text(x, "domain_joined"), text(x, "azure_ad_joined"), text(x, "mdm_url"));
        let managed = domain.eq_ignore_ascii_case("true") || domain.eq_ignore_ascii_case("YES") || aad.eq_ignore_ascii_case("YES") || !mdm.is_empty();
        let cur = format!("도메인 가입: {}\nMicrosoft Entra(Azure AD) 가입: {}\nMDM: {}", or_no(&domain), or_no(&aad), if mdm.is_empty() { "미등록" } else { mdm.as_str() });
        item(p, "IN-11", if managed { Verdict::Pass } else { Verdict::Manual }, cur,
            "사내 도메인 또는 단말 관리(MDM)에 등록해 정책 배포·분실 시 원격 잠금이 가능하도록 조치 (다른 자산관리 도구로 관리 중이면 예외)")
    } else {
        let status = text(x, "mdm_enrollment");
        let enrolled = status.lines().any(|l| l.to_lowercase().contains("mdm enrollment") && l.to_lowercase().contains("yes"));
        if status.is_empty() {
            item(p, "IN-11", Verdict::Manual, "MDM 등록 상태를 확인하지 못했습니다.", "사내 단말 관리(MDM) 등록 여부 확인")
        } else {
            item(p, "IN-11", if enrolled { Verdict::Pass } else { Verdict::Manual }, status,
                "사내 단말 관리(MDM)에 등록해 정책 배포·분실 시 원격 잠금이 가능하도록 조치 (다른 자산관리 도구로 관리 중이면 예외)")
        }
    });

    // ---- IN-12 : 시간 동기화 ---------------------------------------------------
    items.push(if win {
        let (kind, start) = (text(x, "w32time_type"), text(x, "w32time_start"));
        let off = kind.eq_ignore_ascii_case("NoSync") || start.eq_ignore_ascii_case("Disabled");
        item(p, "IN-12", if off { Verdict::Fail } else { Verdict::Pass },
            format!("시간 동기화 방식: {}\nWindows Time 서비스 시작 유형: {}", if kind.is_empty() { "미설정" } else { kind.as_str() }, if start.is_empty() { "확인 불가" } else { start.as_str() }),
            "설정 > 시간 및 언어에서 '자동으로 시간 설정' 을 켬 (로그 시각의 신뢰성 확보)")
    } else {
        item(p, "IN-12", Verdict::Na, "macOS 는 관리자 권한 없이 시간 동기화 설정을 조회할 수 없습니다.", "")
    });

    // ---- IN-13 : 보안 이벤트 로그 보존 ------------------------------------------
    items.push(if win {
        let max_kb = text(x, "security_log_max_bytes").parse::<i64>().ok().map(|b| b / 1024);
        let service = text(x, "eventlog_service");
        match max_kb {
            None => item(p, "IN-13", Verdict::Manual, "보안 이벤트 로그 설정을 확인하지 못했습니다.", "이벤트 뷰어에서 보안 로그의 최대 크기 확인"),
            Some(kb) => {
                let ok = kb >= p.min_security_log_kb && !service.eq_ignore_ascii_case("Stopped");
                item(p, "IN-13", if ok { Verdict::Pass } else { Verdict::Fail },
                    format!("보안 로그 최대 크기: {kb} KB (기준 {} KB 이상)\n이벤트 로그 서비스: {}", p.min_security_log_kb, if service.is_empty() { "확인 불가" } else { service.as_str() }),
                    "이벤트 뷰어 > Windows 로그 > 보안 > 속성에서 최대 로그 크기를 기준 이상으로 늘림")
            }
        }
    } else {
        item(p, "IN-13", Verdict::Na, "macOS 는 통합 로그를 OS 가 관리합니다.", "")
    });

    items
}

fn or_no(v: &str) -> &str {
    if v.is_empty() { "확인 불가" } else { v }
}

fn cloud_item(p: &Policy, installed: &[String], x: &Value, win: bool) -> CheckItem {
    let keywords: Vec<String> = CLOUD_APPS.iter().map(|s| s.to_string()).collect();
    let apps = match_keywords(installed.iter().map(String::as_str), &keywords);
    let mut found = Vec::new();
    if win {
        let personal = text(x, "onedrive_personal");
        if !personal.is_empty() {
            found.push(format!("OneDrive 개인 계정 연결: {personal}"));
        }
    } else {
        if text(x, "icloud_desktop") == "1" || text(x, "icloud_documents") == "1" {
            found.push("iCloud Drive '데스크탑 및 문서 폴더' 동기화: 켬".to_string());
        }
    }
    if !apps.is_empty() {
        found.push(format!("설치된 클라우드 동기화 프로그램:\n{}", apps.join("\n")));
    }
    if found.is_empty() {
        item(p, "IN-06", Verdict::Pass, "개인 클라우드 동기화 미발견", "")
    } else {
        item(p, "IN-06", Verdict::Manual, found.join("\n"),
            "업무 자료가 개인 클라우드로 동기화되지 않도록 사내 허용 여부 확인 후 해제·삭제 (업무상 필요 시 예외 승인)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn result(items: &[CheckItem], code: &str) -> Verdict {
        items.iter().find(|i| i.code == code).unwrap().result
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(version_lt("9.5", "10.0"), Some(true));
        assert_eq!(version_lt("131.0.6778.86", "131.0"), Some(false));
        assert_eq!(version_lt("2.4", "2.4.1"), Some(true));
        assert_eq!(version_lt("", "1.0"), None);
    }

    #[test]
    fn windows_items() {
        let mut sw = Software::default();
        sw.required_keywords = vec!["V3".into(), "DLP Agent".into()];
        sw.min_versions.insert("Google Chrome".into(), "131.0".into());
        let weak = json!({
            "installed_software": ["AhnLab V3 Internet Security", "Google Chrome", "Dropbox"],
            "extra": {
                "software_versions": [{"name": "Google Chrome", "version": "120.0.1"}],
                "local_accounts": [{"name": "kim", "enabled": true, "password_required": false}, {"name": "Guest", "enabled": false, "password_required": false}],
                "smb1_server": "1", "smb1_client_start": "",
                "near_share": "2", "hotspot_service": "Stopped", "ics_service": "Stopped",
                "onedrive_personal": "", "usbstor_start": "3", "removable_deny_all": "", "removable_deny_write": "",
                "secure_boot": "0",
                "office_macro": [{"app": "Excel", "vba_warnings": "1", "block_internet": ""}],
                "llmnr_enable_multicast": "", "netbios_options": [0, 2],
                "domain_joined": "NO", "azure_ad_joined": "NO", "mdm_url": "",
                "w32time_type": "NoSync", "w32time_start": "Manual",
                "security_log_max_bytes": "1048576", "eventlog_service": "Running"
            }
        });
        let items = evaluate("windows", &weak, &Policy::default(), &sw);
        assert_eq!(items.len(), CODES.len());
        assert_eq!(result(&items, "IN-01"), Verdict::Fail); // DLP Agent 없음
        assert_eq!(result(&items, "IN-02"), Verdict::Fail);
        assert_eq!(result(&items, "IN-03"), Verdict::Fail);
        assert_eq!(result(&items, "IN-04"), Verdict::Fail);
        assert_eq!(result(&items, "IN-05"), Verdict::Fail);
        assert_eq!(result(&items, "IN-06"), Verdict::Manual);
        assert_eq!(result(&items, "IN-07"), Verdict::Manual);
        assert_eq!(result(&items, "IN-08"), Verdict::Fail);
        assert_eq!(result(&items, "IN-09"), Verdict::Fail);
        assert_eq!(result(&items, "IN-10"), Verdict::Manual);
        assert_eq!(result(&items, "IN-11"), Verdict::Manual);
        assert_eq!(result(&items, "IN-12"), Verdict::Fail);
        assert_eq!(result(&items, "IN-13"), Verdict::Fail);

        let hardened = json!({
            "installed_software": ["AhnLab V3 Internet Security", "DLP Agent", "Google Chrome"],
            "extra": {
                "software_versions": {"name": "Google Chrome", "version": "131.0.6778.86"},
                "local_accounts": [{"name": "kim", "enabled": true, "password_required": true}],
                "smb1_server": "", "smb1_client_start": "4",
                "near_share": "", "hotspot_service": "Stopped", "ics_service": "",
                "onedrive_personal": "", "usbstor_start": "3", "removable_deny_write": "1",
                "secure_boot": "1",
                "office_macro": {"app": "Word", "vba_warnings": "", "block_internet": "1"},
                "llmnr_enable_multicast": "0", "netbios_options": [2, 2],
                "domain_joined": "YES", "azure_ad_joined": "NO", "mdm_url": "",
                "w32time_type": "NT5DS", "w32time_start": "Automatic",
                "security_log_max_bytes": "20971520", "eventlog_service": "Running"
            }
        });
        let items = evaluate("windows", &hardened, &Policy::default(), &sw);
        for code in CODES {
            assert_eq!(result(&items, code), Verdict::Pass, "{code}");
        }
    }

    #[test]
    fn macos_items_and_old_results() {
        let f = json!({
            "installed_software": ["Google Drive"],
            "extra": {"airdrop_mode": "Everyone", "internet_sharing": "", "bluetooth_sharing": "0",
                      "icloud_desktop": "1", "authenticated_root": "Authenticated Root status: enabled", "software_versions": []}
        });
        let items = evaluate("macos", &f, &Policy::default(), &Software::default());
        assert_eq!(result(&items, "IN-01"), Verdict::Na); // 목록 미지정
        assert_eq!(result(&items, "IN-03"), Verdict::Na);
        assert_eq!(result(&items, "IN-05"), Verdict::Fail);
        assert_eq!(result(&items, "IN-06"), Verdict::Manual);
        assert_eq!(result(&items, "IN-08"), Verdict::Pass);

        // 조회값이 없는 이전 결과: 판정할 수 없는 항목은 해당없음, 설치 목록으로 되는 것은 판정
        let old = json!({"installed_software": ["Dropbox"]});
        let items = evaluate("macos", &old, &Policy::default(), &Software::default());
        assert_eq!(items.len(), CODES.len());
        assert_eq!(result(&items, "IN-05"), Verdict::Na);
        assert_eq!(result(&items, "IN-06"), Verdict::Manual);
    }
}
