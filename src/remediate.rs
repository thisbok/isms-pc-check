//! 취약 항목 조치
//!
//! - 자동 조치: 사용자가 고른 항목만, 관리자 권한 승인(macOS 암호 창 / Windows UAC)을 거쳐 설정을 변경한다.
//! - 수동 조치: 자동으로 바꾸기에 위험하거나 불가능한 항목은 해당 설정 화면을 열어 준다.
//!
//! 조치 성공 여부는 스크립트의 출력이 아니라 **조치 후 재진단 결과**로 판단한다.

use crate::config::Policy;
use crate::model::{CheckItem, Device, Verdict};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// 사용자에게 제시하는 조치 1건
#[derive(Serialize, Clone, Debug)]
pub struct Action {
    /// 조치 ID ("PW" 또는 항목 코드)
    pub id: String,
    /// 이 조치가 해결하는 항목 코드
    pub codes: Vec<String>,
    pub title: String,
    /// 실제로 바뀌는 내용
    pub detail: String,
    /// true: 프로그램이 직접 조치 / false: 설정 화면을 열어 안내
    pub auto: bool,
    /// 기본 선택 여부 (업무 영향이 클 수 있는 조치는 꺼 둔다)
    pub default_selected: bool,
    /// 조치 전 알아야 할 영향
    pub warning: String,
}

/// 조치 이력 (진단 결과 JSON 에 함께 기록되는 증적)
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RemediationRecord {
    pub code: String,
    pub title: String,
    pub action: String,
    pub applied_at: String,
    /// 조치 전 / 후 판정 (PASS, FAIL, MANUAL, NA)
    pub before: Verdict,
    pub after: Verdict,
    pub before_current: String,
}

/// 관리자 권한을 얻는 방법
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Elevation {
    /// GUI 앱: macOS 는 시스템 암호 창, Windows 는 UAC
    Gui,
    /// 콘솔: macOS 는 sudo
    Terminal,
}

struct Def {
    id: &'static str,
    codes: &'static [&'static str],
    title: &'static str,
    detail: String,
    auto: bool,
    default_selected: bool,
    warning: &'static str,
}

fn catalog(os_family: &str, p: &Policy) -> Vec<Def> {
    let mins = p.screen_lock_seconds / 60;
    let expiry = if p.max_password_age_days > 0 { format!(", 최대 사용 기간 {}일", p.max_password_age_days) } else { String::new() };
    let pw_detail = format!(
        "패스워드 정책 적용: 최소 {}자, 영문·숫자·특수문자 조합, {}회 실패 시 잠금{expiry}",
        p.min_password_length, p.lockout_threshold
    );
    let d = |id, codes, title, detail: String, auto, default_selected, warning| Def { id, codes, title, detail, auto, default_selected, warning };
    if os_family == "windows" {
        vec![
            d("PW", &["PC-01", "PC-02", "PC-03"], "패스워드 정책 적용", format!("{pw_detail}, 복잡성 사용, 로그인 계정의 '암호 사용 기간 제한 없음' 해제"), true, true,
                "현재 암호가 정책에 맞지 않거나 오래된 경우 다음 로그인 때 암호 변경을 요구할 수 있습니다. 도메인 가입 PC 는 도메인 정책이 우선합니다."),
            d("PC-04", &["PC-04"], "Guest 계정 사용 안 함", "Guest 계정을 비활성화".into(), true, true, ""),
            d("PC-05", &["PC-05"], "자동 로그온 해제", "AutoAdminLogon 을 끄고 레지스트리에 저장된 암호를 삭제".into(), true, true,
                "다음 부팅부터 로그인 암호를 입력해야 합니다."),
            d("PC-06", &["PC-06"], "화면 보호기 설정", format!("화면 보호기 사용, 대기 {mins}분, 다시 시작할 때 로그온 화면 표시"), true, true, ""),
            d("PC-07", &["PC-07"], "공유 폴더 정리", "공유 폴더 관리 화면을 엽니다. 불필요한 공유를 직접 중지하세요.".into(), false, false, ""),
            d("SHARE", &["PC-07"], "기본 공유 제거", "기본(관리) 공유가 다시 생기지 않도록 AutoShareWks = 0 설정".into(), true, false,
                "PC 를 다시 시작해야 적용됩니다. 중앙관리 도구(자산관리, 백신 관리 서버 등)가 C$·ADMIN$ 공유를 쓰고 있다면 동작하지 않을 수 있습니다."),
            d("PC-08", &["PC-08"], "원격 접속 서비스 끄기", "원격 데스크톱(RDP)을 끄고 OpenSSH 서버를 중지".into(), true, false,
                "IT 부서의 원격 지원이나 재택 접속에 쓰고 있다면 더 이상 접속할 수 없습니다."),
            d("PC-09", &["PC-09"], "Windows 방화벽 켜기", "도메인·개인·공용 프로필의 방화벽을 모두 켬".into(), true, true,
                "방화벽 예외가 등록되지 않은 프로그램의 수신 연결이 차단될 수 있습니다."),
            d("PC-10", &["PC-10"], "백신 확인", "Windows 보안 화면을 엽니다. 회사 표준 백신 설치·실시간 감시·업데이트를 확인하세요.".into(), false, false, ""),
            d("PC-11", &["PC-11"], "Windows 업데이트", "Windows 업데이트 화면을 엽니다. 업데이트를 모두 설치하세요.".into(), false, false, ""),
            d("PC-13", &["PC-13"], "BitLocker 켜기", "BitLocker 관리 화면을 엽니다. 복구 키는 보안 담당자에게 제출하세요.".into(), false, false, ""),
            d("PC-14", &["PC-14"], "자동 실행 끄기", "모든 드라이브의 자동 실행을 끔 (NoDriveTypeAutoRun = 255)".into(), true, true, ""),
            d("PC-15", &["PC-15"], "UAC · SmartScreen 켜기", "사용자 계정 컨트롤(UAC)을 켜고, 꺼져 있는 SmartScreen 을 '경고' 로 설정".into(), true, true,
                "UAC 변경은 PC 를 다시 시작해야 적용됩니다."),
            d("PC-16", &["PC-16"], "관리자 계정 확인", "계정 설정 화면을 엽니다. 불필요한 관리자 권한을 회수하세요.".into(), false, false, ""),
            d("PC-17", &["PC-17"], "비인가 소프트웨어 삭제", "설치된 앱 화면을 엽니다. 비인가 소프트웨어를 직접 삭제하세요.".into(), false, false, ""),
            d("PC-18", &["PC-18"], "복구 콘솔 자동 로그온 금지", "'복구 콘솔: 자동 관리 로그온 허용' 을 사용 안 함으로 설정".into(), true, true, ""),
            d("PC-19", &["PC-19"], "불필요한 서비스 중지", "점검 대상 중 실행 중인 서비스를 중지하고 시작 유형을 '사용 안 함' 으로 설정".into(), true, false,
                "해당 서비스를 쓰는 기능(원격 레지스트리 관리, UPnP 장치 검색 등)이 동작하지 않게 됩니다."),
            d("PC-20", &["PC-20"], "NTFS 변환", "디스크 관리 화면을 엽니다. FAT 계열 볼륨은 백업 후 NTFS 로 변환하세요.".into(), false, false, ""),
            d("PC-21", &["PC-21"], "멀티 부팅 제거", "시스템 구성 화면을 엽니다. 부팅 탭에서 사용하지 않는 OS 를 삭제하세요.".into(), false, false, ""),
            d("PC-22", &["PC-22"], "브라우저 임시 파일 자동 삭제", "'브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기' 를 사용으로 설정".into(), true, true, ""),
            d("PC-23", &["PC-23"], "원격 지원 끄기", "'이 컴퓨터에 대한 원격 지원 연결 허용' 을 해제".into(), true, false,
                "IT 부서가 Windows 원격 지원으로 PC 를 지원하고 있다면 더 이상 연결할 수 없습니다."),
            d("PC-24", &["PC-24"], "백신 실시간 감시 켜기", "Windows 보안 화면을 엽니다. 실시간 보호를 켜세요.".into(), false, false, ""),
        ]
    } else {
        vec![
            d("PW", &["PC-01", "PC-02", "PC-03"], "패스워드 정책 적용", format!("로그인 계정에 {pw_detail}"), true, true,
                "현재 암호가 정책에 맞지 않거나 오래된 경우 다음 로그인 때 암호 변경을 요구할 수 있습니다. 기존에 적용된 계정 정책은 이 정책으로 대체됩니다."),
            d("PC-04", &["PC-04"], "게스트 사용자 끄기", "게스트 로그인을 비활성화".into(), true, true, ""),
            d("PC-05", &["PC-05"], "자동 로그인 해제", "자동 로그인을 끔".into(), true, true, "다음 부팅부터 로그인 암호를 입력해야 합니다."),
            d("PC-06", &["PC-06"], "화면 잠금 시간 설정", format!("화면 보호기 시작과 디스플레이 끄기를 {mins}분으로 설정"), true, true,
                "'암호 요구: 즉시' 는 본인 암호 입력이 필요해 자동으로 바꿀 수 없습니다. 조치 후에도 취약이면 잠금 화면 설정에서 직접 바꾸세요."),
            d("PC-07", &["PC-07"], "파일 공유 끄기", "공유 설정 화면을 엽니다. '파일 공유' 를 끄세요.".into(), false, false, ""),
            d("PC-08", &["PC-08"], "원격 접속 끄기", "공유 설정 화면을 엽니다. '원격 로그인', '화면 공유', '원격 관리' 를 끄세요.".into(), false, false, ""),
            d("PC-09", &["PC-09"], "방화벽 켜기", "macOS 방화벽을 켬".into(), true, true, ""),
            d("PC-10", &["PC-10"], "백신 확인", "로그인 항목 및 확장 프로그램 화면을 엽니다. 백신의 보안 확장을 허용하세요.".into(), false, false, ""),
            d("PC-11", &["PC-11"], "소프트웨어 업데이트", "소프트웨어 업데이트 화면을 엽니다. 업데이트를 모두 설치하세요.".into(), false, false, ""),
            d("PC-13", &["PC-13"], "FileVault 켜기", "개인정보 보호 및 보안 화면을 엽니다. FileVault 를 켜고 복구 키를 보안 담당자에게 제출하세요.".into(), false, false, ""),
            d("PC-15", &["PC-15"], "Gatekeeper · SIP 확인", "개인정보 보호 및 보안 화면을 엽니다. SIP 는 복구 모드에서만 켤 수 있습니다.".into(), false, false, ""),
            d("PC-16", &["PC-16"], "관리자 계정 확인", "사용자 및 그룹 화면을 엽니다. 불필요한 관리자 권한을 회수하세요.".into(), false, false, ""),
            d("PC-17", &["PC-17"], "비인가 소프트웨어 삭제", "응용 프로그램 폴더를 엽니다. 비인가 소프트웨어를 직접 삭제하세요.".into(), false, false, ""),
            d("PC-24", &["PC-24"], "백신 실시간 감시 켜기", "로그인 항목 및 확장 프로그램 화면을 엽니다. 백신의 보안 확장을 허용하세요.".into(), false, false, ""),
        ]
    }
}

/// 진단 결과에서 취약/수동 항목에 해당하는 조치 목록을 만든다.
pub fn plan(os_family: &str, items: &[CheckItem], p: &Policy) -> Vec<Action> {
    // 취약 항목과, 자동 판정하지 못해 사람이 확인해야 하는 항목(수동)이 조치 대상이다
    let needs = |code: &str| items.iter().any(|i| i.code == code && matches!(i.result, Verdict::Fail | Verdict::Manual));
    catalog(os_family, p)
        .into_iter()
        .filter_map(|def| {
            let codes: Vec<String> = def.codes.iter().filter(|c| needs(c)).map(|c| c.to_string()).collect();
            (!codes.is_empty()).then(|| Action {
                id: def.id.into(),
                codes,
                title: def.title.into(),
                detail: def.detail,
                auto: def.auto,
                default_selected: def.default_selected,
                warning: def.warning.into(),
            })
        })
        .collect()
}

/// 조치 전/후 진단 결과를 비교해 이력을 만든다.
pub fn records(applied: &[Action], before: &[CheckItem], after: &[CheckItem]) -> Vec<RemediationRecord> {
    let now = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
    let mut out = Vec::new();
    for a in applied {
        for code in &a.codes {
            let (Some(b), Some(n)) = (before.iter().find(|i| &i.code == code), after.iter().find(|i| &i.code == code)) else { continue };
            out.push(RemediationRecord {
                code: code.clone(),
                title: b.title.clone(),
                action: a.detail.clone(),
                applied_at: now.clone(),
                before: b.result,
                after: n.result,
                before_current: b.current.clone(),
            });
        }
    }
    out
}

/// 선택한 자동 조치를 실행한다. 목록에 없는 ID 나 수동 조치 ID 는 거부한다.
pub fn apply(ids: &[String], p: &Policy, services: &[String], device: &Device, elevation: Elevation) -> Result<()> {
    let cat = catalog(&device.os_family, p);
    for id in ids {
        match cat.iter().find(|d| d.id == id) {
            Some(d) if d.auto => {}
            _ => bail!("자동 조치할 수 없는 항목입니다: {id}"),
        }
    }
    if ids.is_empty() {
        bail!("조치할 항목을 선택해 주세요.");
    }
    #[cfg(target_os = "macos")]
    {
        let _ = services;
        mac::apply(ids, p, device, elevation)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = elevation;
        win::apply(ids, p, services, device)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (elevation, services);
        bail!("지원하지 않는 OS 입니다")
    }
}

/// 수동 조치용 설정 화면 주소 (고정 목록. 화면에서 임의의 주소를 넘겨받지 않는다)
pub fn settings_target(os_family: &str, id: &str) -> Option<&'static str> {
    if os_family == "windows" {
        Some(match id {
            "PW" => "secpol.msc",
            "PC-04" | "PC-16" => "ms-settings:otherusers",
            "PC-05" => "netplwiz.exe",
            "PC-06" => "ms-settings:lockscreen",
            "PC-07" | "SHARE" => "fsmgmt.msc",
            "PC-18" => "secpol.msc",
            "PC-19" => "services.msc",
            "PC-20" => "diskmgmt.msc",
            "PC-21" => "msconfig.exe",
            "PC-22" => "inetcpl.cpl",
            "PC-23" => "SystemPropertiesRemote.exe",
            "PC-24" => "windowsdefender:",
            "PC-08" => "ms-settings:remotedesktop",
            "PC-09" | "PC-10" | "PC-15" => "windowsdefender:",
            "PC-11" => "ms-settings:windowsupdate",
            "PC-13" => "ms-settings:deviceencryption",
            "PC-14" => "ms-settings:autoplay",
            "PC-17" => "ms-settings:appsfeatures",
            _ => return None,
        })
    } else {
        Some(match id {
            "PW" | "PC-04" | "PC-05" | "PC-16" => "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension",
            "PC-06" => "x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension",
            "PC-07" | "PC-08" => "x-apple.systempreferences:com.apple.Sharing-Settings.extension",
            "PC-09" => "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall",
            "PC-10" | "PC-24" => "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
            "PC-11" => "x-apple.systempreferences:com.apple.Software-Update-Settings.extension",
            "PC-13" | "PC-15" => "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension",
            "PC-17" => "/Applications",
            _ => return None,
        })
    }
}

/// 해당 조치의 설정 화면을 연다.
pub fn open_settings(os_family: &str, id: &str) -> Result<()> {
    let Some(target) = settings_target(os_family, id) else { bail!("열 수 있는 설정 화면이 없습니다: {id}") };
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(target);
        c
    } else if target.ends_with(".msc") {
        let mut c = std::process::Command::new("mmc.exe");
        c.arg(target);
        c
    } else if target.ends_with(".cpl") {
        let mut c = std::process::Command::new("control.exe");
        c.arg(target);
        c
    } else if target.ends_with(".exe") {
        std::process::Command::new(target)
    } else {
        let mut c = std::process::Command::new("explorer.exe");
        c.arg(target);
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| anyhow::anyhow!("설정 화면을 열 수 없습니다: {e}"))
}

// ---------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------

/// 로그인 계정에 적용할 계정 정책(plist). 저장소의 setup-password-policy*.sh 와 같은 형식이다.
pub fn mac_password_policy_plist(p: &Policy) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n",
    );
    let entry = |content: &str, id: &str, params: &[(&str, i64)]| {
        let mut e = format!("<dict>\n<key>policyContent</key>\n<string>{content}</string>\n<key>policyIdentifier</key>\n<string>{id}</string>\n");
        if !params.is_empty() {
            e.push_str("<key>policyParameters</key>\n<dict>\n");
            for (k, v) in params {
                e.push_str(&format!("<key>{k}</key>\n<integer>{v}</integer>\n"));
            }
            e.push_str("</dict>\n");
        }
        e.push_str("</dict>\n");
        e
    };
    s.push_str("<key>policyCategoryPasswordContent</key>\n<array>\n");
    s.push_str(&entry(&format!("policyAttributePassword matches '.{{{},}}'", p.min_password_length), "ISMS - Minimum Length", &[("minimumLength", p.min_password_length)]));
    s.push_str(&entry("policyAttributePassword matches '.*[A-Za-z].*'", "ISMS - Require Letter", &[]));
    s.push_str(&entry("policyAttributePassword matches '.*[0-9].*'", "ISMS - Require Number", &[]));
    // KISA PC-02: 3종 이상 조합이면 8자, 2종이면 10자 → 영문·숫자·특수문자 3종을 요구한다
    s.push_str(&entry("policyAttributePassword matches '.*[^A-Za-z0-9].*'", "ISMS - Require Special Character", &[]));
    s.push_str("</array>\n");
    if p.max_password_age_days > 0 {
        s.push_str("<key>policyCategoryPasswordChange</key>\n<array>\n");
        s.push_str(&entry(
            "policyAttributeCurrentTime &gt; policyAttributeLastPasswordChangeTime + (policyAttributeExpiresEveryNDays * 24 * 60 * 60)",
            "ISMS - Password Expiration",
            &[("policyAttributeExpiresEveryNDays", p.max_password_age_days)],
        ));
        s.push_str("</array>\n");
    }
    s.push_str("<key>policyCategoryAuthentication</key>\n<array>\n");
    s.push_str(&entry(
        "policyAttributeFailedAuthentications &lt; policyAttributeMaximumFailedAuthentications",
        "ISMS - Account Lockout",
        &[("policyAttributeMaximumFailedAuthentications", p.lockout_threshold), ("autoEnableInSeconds", 900)],
    ));
    s.push_str("</array>\n</dict>\n</plist>\n");
    s
}

/// AppleScript 문자열 리터럴 안에 넣을 수 있도록 이스케이프한다.
pub fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// (로그인 사용자 권한으로 실행할 명령들, root 로 실행할 한 줄 스크립트)
pub fn mac_commands(ids: &[String], p: &Policy, user: &str) -> (Vec<Vec<String>>, String) {
    let mut user_cmds: Vec<Vec<String>> = Vec::new();
    let mut root: Vec<String> = Vec::new();
    for id in ids {
        match id.as_str() {
            "PW" => {
                let b64 = crate::util::base64(mac_password_policy_plist(p).as_bytes());
                root.push(format!(
                    "F=$(/usr/bin/mktemp /tmp/isms-pw.XXXXXX) && echo {b64} | /usr/bin/base64 -D > \"$F\" && /usr/bin/pwpolicy -u {user} -setaccountpolicies \"$F\"; /bin/rm -f \"$F\""
                ));
            }
            "PC-04" => {
                root.push("/usr/sbin/sysadminctl -guestAccount off".into());
                root.push("/usr/bin/defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false".into());
            }
            "PC-05" => {
                root.push("/usr/bin/defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser".into());
                root.push("/bin/rm -f /etc/kcpassword".into());
            }
            "PC-06" => {
                user_cmds.push(
                    ["/usr/bin/defaults", "-currentHost", "write", "com.apple.screensaver", "idleTime", "-int", &p.screen_lock_seconds.to_string()]
                        .iter().map(|s| s.to_string()).collect(),
                );
                root.push(format!("/usr/bin/pmset -a displaysleep {}", (p.screen_lock_seconds / 60).max(1)));
            }
            "PC-09" => root.push("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on".into()),
            _ => {}
        }
    }
    // 개별 명령이 실패해도 나머지를 계속 진행한다. 결과는 재진단으로 확인한다.
    let script = if root.is_empty() { String::new() } else { format!("{}; true", root.join("; ")) };
    (user_cmds, script)
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::process::{Command, Stdio};

    pub fn apply(ids: &[String], p: &Policy, device: &Device, elevation: Elevation) -> Result<()> {
        let user = device.login_account.as_str();
        // 스크립트에 끼워 넣는 값이므로 계정명 형식을 엄격히 확인한다
        if user.is_empty() || user == "root" || !user.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            bail!("로그인 계정을 확인할 수 없습니다: {user}");
        }
        let (user_cmds, script) = mac_commands(ids, p, user);
        let is_root = crate::util::run_out("id", &["-u"]) == "0";

        if !script.is_empty() {
            let status = if is_root {
                Command::new("/bin/sh").args(["-c", &script]).stdin(Stdio::null()).output()?
            } else if elevation == Elevation::Gui {
                let escaped = applescript_escape(&script);
                let apple = format!(
                    "do shell script \"{escaped}\" with prompt \"ISMS PC 진단이 선택한 보안 설정을 조치하려고 합니다.\" with administrator privileges"
                );
                Command::new("/usr/bin/osascript").args(["-e", &apple]).stdin(Stdio::null()).output()?
            } else {
                println!("  관리자 암호가 필요합니다 (sudo).");
                let st = Command::new("/usr/bin/sudo").args(["/bin/sh", "-c", &script]).status()?;
                std::process::Output { status: st, stdout: vec![], stderr: vec![] }
            };
            if !status.status.success() {
                let err = String::from_utf8_lossy(&status.stderr);
                if err.contains("-128") || err.to_lowercase().contains("cancel") {
                    bail!("관리자 권한 승인이 취소되어 조치하지 않았습니다.");
                }
                bail!("조치 실행 실패: {}", err.trim());
            }
        }
        for cmd in user_cmds {
            let (prog, args) = cmd.split_first().expect("빈 명령");
            let out = if is_root {
                Command::new("/usr/bin/sudo").args(["-u", user, prog.as_str()]).args(args).output()?
            } else {
                Command::new(prog).args(args).output()?
            };
            if !out.status.success() {
                bail!("조치 실행 실패: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/// 선택한 조치를 수행하는 PowerShell 스크립트 (ASCII 전용, 관리자 권한으로 실행됨)
pub fn win_script(ids: &[String], p: &Policy, services: &[String]) -> String {
    let mut s = String::from(
        "$ErrorActionPreference='SilentlyContinue'\n\
         $cs=Get-CimInstance Win32_ComputerSystem\n\
         $sid=$null\n\
         if($cs.UserName){try{$sid=(New-Object Security.Principal.NTAccount($cs.UserName)).Translate([Security.Principal.SecurityIdentifier]).Value}catch{}}\n\
         if(-not $sid){$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}\n\
         $hku=\"Registry::HKEY_USERS\\$sid\"\n\
         if(-not(Test-Path $hku)){$hku='HKCU:'}\n\
         $u=if($cs.UserName){($cs.UserName -split '\\\\')[-1]}else{$env:USERNAME}\n",
    );
    for id in ids {
        match id.as_str() {
            "PW" => {
                let mut net = format!("net accounts /minpwlen:{} /lockoutthreshold:{}", p.min_password_length, p.lockout_threshold);
                if p.max_password_age_days > 0 {
                    net.push_str(&format!(" /maxpwage:{}", p.max_password_age_days));
                }
                s.push_str(&format!("{net} | Out-Null\n"));
                s.push_str(
                    "$inf=Join-Path $env:TEMP \"isms_fix_$PID.inf\"; $db=Join-Path $env:TEMP \"isms_fix_$PID.sdb\"\n\
                     \"[Unicode]`r`nUnicode=yes`r`n[System Access]`r`nPasswordComplexity = 1`r`n[Version]`r`nsignature=`\"`$CHICAGO`$`\"`r`nRevision=1\" | Set-Content $inf -Encoding Unicode\n\
                     secedit /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null\n\
                     Remove-Item $inf,$db -Force\n",
                );
                if p.max_password_age_days > 0 {
                    s.push_str("Set-LocalUser -Name $u -PasswordNeverExpires $false\n");
                }
            }
            "PC-04" => s.push_str("Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } | Disable-LocalUser\n"),
            "PC-05" => s.push_str(
                "$wl='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'\n\
                 Set-ItemProperty $wl AutoAdminLogon '0'\n\
                 Remove-ItemProperty $wl DefaultPassword\n",
            ),
            "PC-06" => s.push_str(&format!(
                "$d=\"$hku\\Control Panel\\Desktop\"\n\
                 Set-ItemProperty $d ScreenSaveActive '1'\n\
                 Set-ItemProperty $d ScreenSaverIsSecure '1'\n\
                 Set-ItemProperty $d ScreenSaveTimeOut '{}'\n\
                 if(-not (Get-ItemProperty $d).'SCRNSAVE.EXE'){{Set-ItemProperty $d 'SCRNSAVE.EXE' \"$env:SystemRoot\\System32\\scrnsave.scr\"}}\n",
                p.screen_lock_seconds
            )),
            "PC-08" => s.push_str(
                "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 1\n\
                 if(Get-Service sshd){Stop-Service sshd -Force; Set-Service sshd -StartupType Disabled}\n",
            ),
            "PC-09" => s.push_str("Set-NetFirewallProfile -All -Enabled True\n"),
            "SHARE" => s.push_str(
                "New-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name AutoShareWks -Value 0 -PropertyType DWord -Force | Out-Null\n",
            ),
            "PC-18" => s.push_str(
                "$rc='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup\\RecoveryConsole'\n\
                 if(-not(Test-Path $rc)){New-Item $rc -Force | Out-Null}\n\
                 New-ItemProperty $rc -Name SecurityLevel -Value 0 -PropertyType DWord -Force | Out-Null\n",
            ),
            "PC-19" => {
                // 서비스 이름은 설정 파일에서 오므로 영문·숫자·일부 기호만 허용한다
                let names: Vec<String> = services
                    .iter()
                    .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$')))
                    .map(|n| format!("'{n}'"))
                    .collect();
                s.push_str(&format!(
                    "foreach($n in @({})){{$sv=Get-Service -Name $n; if($sv -and $sv.Status -eq 'Running'){{Stop-Service $n -Force; Set-Service $n -StartupType Disabled}}}}\n",
                    names.join(",")
                ));
            }
            "PC-22" => s.push_str(
                "$ic=\"$hku\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Cache\"\n\
                 if(-not(Test-Path $ic)){New-Item $ic -Force | Out-Null}\n\
                 New-ItemProperty $ic -Name Persistent -Value 0 -PropertyType DWord -Force | Out-Null\n",
            ),
            "PC-23" => s.push_str(
                "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Remote Assistance' fAllowToGetHelp 0\n",
            ),
            "PC-14" => s.push_str(
                "$ex='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer'\n\
                 if(-not(Test-Path $ex)){New-Item $ex -Force | Out-Null}\n\
                 New-ItemProperty $ex -Name NoDriveTypeAutoRun -Value 255 -PropertyType DWord -Force | Out-Null\n",
            ),
            "PC-15" => s.push_str(
                "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' EnableLUA 1\n\
                 $se='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer'\n\
                 if((Get-ItemProperty $se).SmartScreenEnabled -eq 'Off'){Set-ItemProperty $se SmartScreenEnabled 'Warn'}\n",
            ),
            _ => {}
        }
    }
    s.push_str("exit 0\n");
    s
}

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn apply(ids: &[String], p: &Policy, services: &[String], device: &Device) -> Result<()> {
        // 스크립트를 파일로 두지 않고 명령줄(-EncodedCommand)로 넘긴다.
        // 권한 상승 전에 다른 프로세스가 스크립트 파일을 바꿔치기할 여지를 없애기 위함이다.
        let utf16: Vec<u8> = win_script(ids, p, services).encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let b64 = crate::util::base64(&utf16);
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let ps = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut cmd = Command::new(&ps);
        if device.elevated {
            cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &b64]);
        } else {
            // UAC 승인 창을 띄워 관리자 권한으로 실행
            let launcher = format!(
                "try {{ $p = Start-Process -FilePath '{ps}' -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{b64}'; exit $p.ExitCode }} catch {{ exit 1223 }}"
            );
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", &launcher]);
        }
        let out = cmd.stdin(Stdio::null()).creation_flags(CREATE_NO_WINDOW).output()?;
        match out.status.code() {
            Some(0) => Ok(()),
            Some(1223) => bail!("관리자 권한 승인이 취소되어 조치하지 않았습니다."),
            code => bail!("조치 실행 실패 (종료 코드 {code:?}) {}", String::from_utf8_lossy(&out.stderr).trim()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::macos::parse_pwpolicy;

    fn it(code: &str, result: Verdict) -> CheckItem {
        CheckItem { code: code.into(), category: String::new(), title: code.into(), isms_p: String::new(), kisa: String::new(), criteria: String::new(), result, result_label: result.label().into(), current: "before".into(), remediation: String::new() }
    }

    #[test]
    fn generated_mac_policy_satisfies_our_own_check() {
        let p = Policy::default();
        let pw = parse_pwpolicy(&mac_password_policy_plist(&p));
        assert_eq!(pw.min_len, Some(8));
        assert!(pw.alpha && pw.digit && pw.symbol);
        assert_eq!(pw.kinds(), 3); // KISA PC-02: 3종 이상 8자
        assert_eq!(pw.expires_days, Some(90));
        assert_eq!(pw.max_failed, Some(5));
    }

    #[test]
    fn plan_only_lists_what_needs_fixing() {
        let items = vec![it("PC-01", Verdict::Fail), it("PC-02", Verdict::Pass), it("PC-09", Verdict::Fail), it("PC-13", Verdict::Pass), it("PC-16", Verdict::Manual), it("PC-11", Verdict::Fail)];
        let plan = plan("macos", &items, &Policy::default());
        let ids: Vec<&str> = plan.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["PW", "PC-09", "PC-11", "PC-16"]);
        assert_eq!(plan[0].codes, ["PC-01"]);
        assert!(plan[0].auto && plan[1].auto && !plan[2].auto && !plan[3].auto);
    }

    #[test]
    fn apply_rejects_guide_only_and_unknown_ids() {
        let dev = Device { os_family: "macos".into(), login_account: "tester".into(), ..Default::default() };
        for id in ["PC-11", "PC-99", "PW; rm -rf /"] {
            assert!(apply(&[id.to_string()], &Policy::default(), &[], &dev, Elevation::Terminal).is_err(), "{id}");
        }
        assert!(apply(&[], &Policy::default(), &[], &dev, Elevation::Terminal).is_err());
    }

    #[test]
    fn mac_commands_split_user_and_root() {
        let ids: Vec<String> = ["PW", "PC-06", "PC-09"].iter().map(|s| s.to_string()).collect();
        let (user, root) = mac_commands(&ids, &Policy::default(), "tester");
        assert_eq!(user.len(), 1);
        assert!(user[0].contains(&"idleTime".to_string()) && user[0].contains(&"600".to_string()));
        assert!(root.contains("pwpolicy -u tester -setaccountpolicies") && root.contains("pmset -a displaysleep 10") && root.contains("--setglobalstate on"));
        assert!(!root.contains('\n'));
    }

    /// 생성한 정책 파일과 root 스크립트를 시스템 도구로 문법 검사한다 (설정은 바꾸지 않음).
    #[cfg(target_os = "macos")]
    #[test]
    fn mac_outputs_pass_system_syntax_checks() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let b64 = crate::util::base64(mac_password_policy_plist(&Policy::default()).as_bytes());
        let mut sh = Command::new("/bin/sh")
            .args(["-c", "/usr/bin/base64 -D | /usr/bin/plutil -lint -"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        sh.stdin.take().unwrap().write_all(b64.as_bytes()).unwrap();
        let out = sh.wait_with_output().unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("OK"), "{:?}", out);

        let all: Vec<String> = ["PW", "PC-04", "PC-05", "PC-06", "PC-09"].iter().map(|s| s.to_string()).collect();
        let (_, root) = mac_commands(&all, &Policy::default(), "tester");
        assert!(Command::new("/bin/sh").args(["-n", "-c", &root]).status().unwrap().success());

        // 권한 상승 없이, AppleScript 문자열로 넘겼을 때 스크립트가 글자 그대로 전달되는지 확인
        let echo = Command::new("/usr/bin/osascript").args(["-e", &format!("return \"{}\"", applescript_escape(&root))]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&echo.stdout).trim_end(), root);
    }

    #[test]
    fn win_script_is_ascii_and_scoped() {
        let all: Vec<String> = ["PW", "PC-04", "PC-05", "PC-06", "PC-08", "PC-09", "PC-14", "PC-15", "SHARE", "PC-18", "PC-19", "PC-22", "PC-23"].iter().map(|s| s.to_string()).collect();
        let svc = crate::config::Software::default().unnecessary_services;
        let s = win_script(&all, &Policy::default(), &svc);
        assert!(s.contains("'RemoteRegistry'") && s.contains("AutoShareWks") && s.contains("fAllowToGetHelp 0"));
        // 설정 파일의 서비스 이름에 스크립트 조각이 섞여 있어도 걸러진다
        let evil = win_script(&["PC-19".to_string()], &Policy::default(), &["x'; Remove-Item C:\\ -Recurse #".to_string(), "Good_Svc".to_string()]);
        assert!(!evil.contains("Remove-Item C:") && evil.contains("'Good_Svc'"));
        assert!(s.is_ascii());
        assert!(s.contains("/minpwlen:8 /lockoutthreshold:5 /maxpwage:90") && s.contains("ScreenSaveTimeOut '600'"));
        // 선택하지 않은 조치는 스크립트에 들어가지 않는다
        let only_fw = win_script(&["PC-09".to_string()], &Policy::default(), &svc);
        assert!(only_fw.contains("Set-NetFirewallProfile") && !only_fw.contains("fDenyTSConnections") && !only_fw.contains("net accounts"));
        // -EncodedCommand 로 넘기므로 명령줄 한도(약 32K) 안이어야 한다
        assert!(s.encode_utf16().count() * 2 * 4 / 3 < 24_000);
    }

    #[test]
    fn records_compare_before_and_after() {
        let plan = plan("macos", &[it("PC-09", Verdict::Fail)], &Policy::default());
        let r = records(&plan, &[it("PC-09", Verdict::Fail)], &[it("PC-09", Verdict::Pass)]);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].before, r[0].after), (Verdict::Fail, Verdict::Pass));
    }
}
