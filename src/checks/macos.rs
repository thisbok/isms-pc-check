//! macOS 진단 (조회 전용). 일반 사용자 권한으로 실행해도 전 항목이 동작한다.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::{item, software_item, Diagnosis};
use crate::config::{Policy, Software};
use crate::model::{CheckItem, Device, Verdict};
use crate::util::{first_int, primary_ip, run, run_out};
use serde::{Deserialize, Serialize};

const SU_PREFS: &str = "/Library/Preferences/com.apple.SoftwareUpdate";
const LOGIN_PREFS: &str = "/Library/Preferences/com.apple.loginwindow";

/// 백신/EDR 제품 식별 키워드 (소문자)
const AV_KEYWORDS: &[&str] = &[
    "ahnlab", "alyac", "estsoft", "exosphere", "crowdstrike", "falcon", "sentinelone",
    "microsoft defender", "com.microsoft.wdav", "jamf protect", "jamfprotect", "sophos", "eset cyber",
    "eset endpoint", "com.eset", "bitdefender", "norton", "kaspersky", "trend micro", "trendmicro",
    "avast", "avg antivirus", "intego", "malwarebytes", "mcafee", "symantec", "clamxav", "antivirus",
];

struct Ctx {
    user: String,
    root: bool,
}

impl Ctx {
    /// 로그인 사용자 컨텍스트에서 실행해야 하는 명령 (sudo 로 실행된 경우 대비)
    fn user_cmd(&self, cmd: &str, args: &[&str]) -> String {
        if self.root && self.user != "root" && !self.user.is_empty() {
            let mut a = vec!["-u", self.user.as_str(), cmd];
            a.extend_from_slice(args);
            run("sudo", &a)
        } else {
            run(cmd, args)
        }
    }
}

/// 진단 시점의 조회값 (명령 출력 원본). 결과 파일에 그대로 실리고,
/// 클라이언트와 관리자 앱이 같은 `evaluate` 로 판정한다.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Facts {
    /// 콘솔 로그인 계정
    pub login_user: String,
    pub os_version: String,
    pub os_build: String,
    /// `pwpolicy -getaccountpolicies` (전역 + 로그인 계정)
    pub pwpolicy: String,
    /// loginwindow GuestEnabled
    pub guest_enabled: String,
    /// `sysadminctl -guestAccount status`
    pub guest_status: String,
    /// loginwindow autoLoginUser
    pub auto_login_user: String,
    /// com.apple.screensaver idleTime (초)
    pub screensaver_idle: String,
    /// `pmset -g custom`
    pub pmset_custom: String,
    /// `sysadminctl -screenLock status`
    pub screen_lock_status: String,
    /// `netstat -anp tcp` 의 LISTEN 행
    pub tcp_listen: Vec<String>,
    /// `sharing -l`
    pub sharing_list: String,
    /// `socketfilterfw --getglobalstate`
    pub firewall_state: String,
    /// /Applications, ~/Applications 의 앱 이름
    pub installed_software: Vec<String>,
    /// `systemextensionsctl list`
    pub system_extensions: String,
    pub xprotect_version: String,
    pub software_update: SoftwareUpdate,
    /// `fdesetup status`
    pub filevault_status: String,
    /// `csrutil status`
    pub sip_status: String,
    /// `spctl --status`
    pub gatekeeper_status: String,
    /// `dscl . -read /Groups/admin GroupMembership`
    pub admin_group: String,
    /// 내규용 추가 항목(IN-xx)의 조회값. 이전 버전 클라이언트의 결과에는 없다.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<Extra>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Extra {
    /// com.apple.sharingd DiscoverableMode (Off / Contacts Only / Everyone)
    pub airdrop_mode: String,
    /// `defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT`
    pub internet_sharing: String,
    /// com.apple.Bluetooth PrefKeyServicesEnabled
    pub bluetooth_sharing: String,
    /// com.apple.finder FXICloudDriveDesktop / FXICloudDriveDocuments
    pub icloud_desktop: String,
    pub icloud_documents: String,
    /// `csrutil authenticated-root status`
    pub authenticated_root: String,
    /// 설치된 앱의 버전 (CFBundleShortVersionString)
    pub software_versions: Vec<AppVersion>,
    /// com.microsoft.office VisualBasicMacroExecutionState
    pub office_macro_state: String,
    /// `profiles status -type enrollment`
    pub mdm_enrollment: String,
    /// 자동 시작 항목 (LaunchAgents / LaunchDaemons 의 파일 이름). 판정하지 않고 현황만 싣는다.
    pub startup_items: Vec<String>,
    /// 브라우저 확장 ("브라우저: 이름 (ID)"). 판정하지 않고 현황만 싣는다.
    pub browser_extensions: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct AppVersion {
    pub name: String,
    pub version: String,
}

/// /Library/Preferences/com.apple.SoftwareUpdate 의 값 (`defaults read` 출력 그대로, 키가 없으면 빈 값)
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct SoftwareUpdate {
    pub automatic_check_enabled: String,
    pub automatic_download: String,
    pub critical_update_install: String,
    pub automatically_install_macos_updates: String,
    pub recommended_updates: String,
    pub last_full_successful_date: String,
}

pub fn diagnose(p: &Policy, sw: &Software) -> Diagnosis {
    let ctx = Ctx {
        user: run_out("stat", &["-f", "%Su", "/dev/console"]),
        root: run_out("id", &["-u"]) == "0",
    };
    let device = device_info(&ctx);
    let facts = collect(&ctx, &device);
    let mut items = evaluate(&facts, p, sw);
    let raw = serde_json::to_value(&facts).unwrap_or_default();
    if p.internal_checks {
        items.extend(super::internal::evaluate("macos", &raw, p, sw));
    }
    Diagnosis { device, items, facts: raw }
}

/// 조회만 한다. 판정은 하지 않는다.
fn collect(ctx: &Ctx, device: &Device) -> Facts {
    let mut pwpolicy = run_out("pwpolicy", &["-getaccountpolicies"]);
    if !ctx.user.is_empty() {
        pwpolicy.push('\n');
        pwpolicy.push_str(&run_out("pwpolicy", &["-u", &ctx.user, "-getaccountpolicies"]));
    }
    let su = |key: &str| run_out("defaults", &["read", SU_PREFS, key]);
    Facts {
        login_user: ctx.user.clone(),
        os_version: device.os_version.clone(),
        os_build: device.os_build.clone(),
        pwpolicy,
        guest_enabled: run_out("defaults", &["read", LOGIN_PREFS, "GuestEnabled"]),
        guest_status: run("sysadminctl", &["-guestAccount", "status"]),
        auto_login_user: run_out("defaults", &["read", LOGIN_PREFS, "autoLoginUser"]),
        screensaver_idle: ctx.user_cmd("defaults", &["-currentHost", "read", "com.apple.screensaver", "idleTime"]),
        pmset_custom: run_out("pmset", &["-g", "custom"]),
        screen_lock_status: ctx.user_cmd("sysadminctl", &["-screenLock", "status"]),
        tcp_listen: run_out("netstat", &["-anp", "tcp"]).lines().filter(|l| l.contains("LISTEN")).map(|l| l.trim().to_string()).collect(),
        sharing_list: run_out("sharing", &["-l"]),
        firewall_state: run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]),
        installed_software: installed_apps(&ctx.user),
        system_extensions: run_out("systemextensionsctl", &["list"]),
        xprotect_version: run_out(
            "defaults",
            &["read", "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info", "CFBundleShortVersionString"],
        ),
        software_update: SoftwareUpdate {
            automatic_check_enabled: su("AutomaticCheckEnabled"),
            automatic_download: su("AutomaticDownload"),
            critical_update_install: su("CriticalUpdateInstall"),
            automatically_install_macos_updates: su("AutomaticallyInstallMacOSUpdates"),
            recommended_updates: su("RecommendedUpdates"),
            last_full_successful_date: su("LastFullSuccessfulDate"),
        },
        filevault_status: run("fdesetup", &["status"]),
        sip_status: run("csrutil", &["status"]),
        gatekeeper_status: run("spctl", &["--status"]),
        admin_group: run_out("dscl", &[".", "-read", "/Groups/admin", "GroupMembership"]),
        extra: Some(Extra {
            airdrop_mode: user_default(ctx, &["read", "com.apple.sharingd", "DiscoverableMode"]),
            internet_sharing: run_out("defaults", &["read", "/Library/Preferences/SystemConfiguration/com.apple.nat", "NAT"]),
            bluetooth_sharing: user_default(ctx, &["-currentHost", "read", "com.apple.Bluetooth", "PrefKeyServicesEnabled"]),
            icloud_desktop: user_default(ctx, &["read", "com.apple.finder", "FXICloudDriveDesktop"]),
            icloud_documents: user_default(ctx, &["read", "com.apple.finder", "FXICloudDriveDocuments"]),
            authenticated_root: run("csrutil", &["authenticated-root", "status"]),
            software_versions: app_versions(&ctx.user),
            office_macro_state: user_default(ctx, &["read", "com.microsoft.office", "VisualBasicMacroExecutionState"]),
            mdm_enrollment: run_out("profiles", &["status", "-type", "enrollment"]),
            startup_items: startup_items(&ctx.user),
            browser_extensions: browser_extensions(&ctx.user),
        }),
    }
}

/// 조회값을 판정 기준에 따라 판정한다. 시스템을 조회하지 않으므로 관리자 앱에서도 그대로 쓴다.
pub fn evaluate(f: &Facts, p: &Policy, sw: &Software) -> Vec<CheckItem> {
    let mut items = Vec::new();

    // ---- PC-01 ~ 03 : 패스워드 정책 ------------------------------------
    let pw = parse_pwpolicy(&f.pwpolicy);
    let pw_fix = "이 프로그램의 '패스워드 정책 적용' 조치 또는 MDM 프로파일로 패스워드 정책을 적용";

    items.push(match pw.expires_days {
        Some(n) if n > 0 && n <= p.max_password_age_days => item(p, "PC-01", Verdict::Pass, format!("최대 사용 기간: {n}일"), pw_fix),
        Some(n) => item(p, "PC-01", Verdict::Fail, format!("최대 사용 기간: {n}일"), pw_fix),
        None => item(p, "PC-01", Verdict::Fail, "패스워드 만료 정책 미설정 (무기한 사용 가능)", pw_fix),
    });

    let len_txt = pw.min_len.map(|n| format!("{n}자")).unwrap_or_else(|| "미설정".into());
    let yn = |b: bool| if b { "요구" } else { "미요구" };
    let kinds = pw.kinds();
    let cur = format!(
        "최소 길이: {len_txt}\n영문: {} / 숫자: {} / 특수문자: {}\n강제되는 문자 종류: {kinds}종",
        yn(pw.alpha), yn(pw.digit), yn(pw.symbol)
    );
    // KISA PC-02: 3종 이상 8자 또는 2종 이상 10자
    let len = pw.min_len.unwrap_or(0);
    let ok = (kinds >= 3 && len >= p.min_password_length) || (kinds >= 2 && len >= p.min_password_length.max(10));
    items.push(item(p, "PC-02", if ok { Verdict::Pass } else { Verdict::Fail }, cur, pw_fix));

    items.push(match pw.max_failed {
        Some(n) if n > 0 && n <= p.lockout_threshold => item(p, "PC-03", Verdict::Pass, format!("계정 잠금 임계값: {n}회"), pw_fix),
        Some(n) => item(p, "PC-03", Verdict::Fail, format!("계정 잠금 임계값: {n}회"), pw_fix),
        None => item(p, "PC-03", Verdict::Fail, "계정 잠금 정책 미설정", pw_fix),
    });

    // ---- PC-04 : 게스트 계정 --------------------------------------------
    let guest_on = f.guest_enabled == "1" || f.guest_status.to_lowercase().contains("guest account enabled");
    items.push(item(
        p,
        "PC-04",
        if guest_on { Verdict::Fail } else { Verdict::Pass },
        format!("게스트 사용자: {}", if guest_on { "활성화" } else { "비활성화" }),
        "시스템 설정 > 사용자 및 그룹 > 게스트 사용자 > '게스트가 이 컴퓨터에 로그인하도록 허용' 끔",
    ));

    // ---- PC-05 : 자동 로그인 --------------------------------------------
    let auto = &f.auto_login_user;
    items.push(if auto.is_empty() {
        item(p, "PC-05", Verdict::Pass, "자동 로그인: 사용 안 함", "")
    } else {
        item(p, "PC-05", Verdict::Fail, format!("자동 로그인 계정: {auto}"),
            "시스템 설정 > 사용자 및 그룹 > '다음으로 자동 로그인' 을 '끔' 으로 변경")
    });

    // ---- PC-06 : 화면 잠금 ----------------------------------------------
    items.push(check_screen_lock(p, f));

    // ---- PC-07 : 공유 폴더 ----------------------------------------------
    let ports = listening_ports(&f.tcp_listen);
    let shares: Vec<String> = f
        .sharing_list
        .lines()
        .filter_map(|l| l.trim().strip_prefix("name:").map(|v| v.trim().to_string()))
        .collect();
    let smb = ports.contains(&445);
    let afp = ports.contains(&548);
    let cur = format!(
        "파일 공유(SMB 445): {}\n파일 공유(AFP 548): {}\n공유 지점: {}",
        on_off(smb), on_off(afp),
        if shares.is_empty() { "없음".into() } else { shares.join(", ") }
    );
    items.push(item(
        p,
        "PC-07",
        if smb || afp || !shares.is_empty() { Verdict::Fail } else { Verdict::Pass },
        cur,
        "시스템 설정 > 일반 > 공유 > '파일 공유' 끔, 불필요한 공유 폴더 삭제",
    ));

    // ---- PC-08 : 원격 접속 ----------------------------------------------
    let (ssh, vnc, ard) = (ports.contains(&22), ports.contains(&5900), ports.contains(&3283));
    items.push(item(
        p,
        "PC-08",
        if ssh || vnc || ard { Verdict::Fail } else { Verdict::Pass },
        format!("원격 로그인(SSH 22): {}\n화면 공유(VNC 5900): {}\n원격 관리(ARD 3283): {}", on_off(ssh), on_off(vnc), on_off(ard)),
        "시스템 설정 > 일반 > 공유 > '원격 로그인', '화면 공유', '원격 관리' 끔",
    ));

    // ---- PC-09 : 방화벽 -------------------------------------------------
    let fw = f.firewall_state.clone();
    let fw_on = fw.to_lowercase().contains("enabled") || fw.contains("State = 1") || fw.contains("State = 2");
    items.push(item(
        p,
        "PC-09",
        if fw_on { Verdict::Pass } else { Verdict::Fail },
        if fw.is_empty() { "방화벽 상태 확인 불가".to_string() } else { fw },
        "시스템 설정 > 네트워크 > 방화벽 > 켬",
    ));

    // ---- PC-10 : 백신 ---------------------------------------------------
    let [av_install, av_realtime] = check_antivirus(p, f);
    items.push(av_install);

    // ---- PC-11 : 보안패치 -----------------------------------------------
    items.push(check_updates(p, f));

    // ---- PC-12 : OS 지원 여부 -------------------------------------------
    let major = first_int(&f.os_version).unwrap_or(0);
    items.push(item(
        p,
        "PC-12",
        if major >= p.min_macos_major { Verdict::Pass } else { Verdict::Fail },
        format!("macOS {} (빌드 {}) / 지원 기준: macOS {} 이상", f.os_version, f.os_build, p.min_macos_major),
        "보안 업데이트가 제공되는 macOS 버전으로 업그레이드 (업그레이드 불가 기종은 교체 계획 수립)",
    ));

    // ---- PC-13 : 디스크 암호화 ------------------------------------------
    let fv = f.filevault_status.clone();
    items.push(item(
        p,
        "PC-13",
        if fv.contains("FileVault is On") { Verdict::Pass } else { Verdict::Fail },
        if fv.is_empty() { "FileVault 상태 확인 불가".to_string() } else { fv },
        "시스템 설정 > 개인정보 보호 및 보안 > FileVault > 켬 (복구 키는 보안 담당자에게 제출)",
    ));

    // ---- PC-14 : 미디어 자동실행 ----------------------------------------
    items.push(item(p, "PC-14", Verdict::Na, "macOS 는 이동식 미디어 자동실행(AutoRun) 기능을 제공하지 않음", ""));

    // ---- PC-15 : OS 보호 기능 -------------------------------------------
    let (sip, gk) = (&f.sip_status, &f.gatekeeper_status);
    let ok = sip.contains("enabled") && gk.contains("assessments enabled");
    items.push(item(
        p,
        "PC-15",
        if ok { Verdict::Pass } else { Verdict::Fail },
        format!("SIP: {}\nGatekeeper: {}", or_unknown(sip), or_unknown(gk)),
        "Gatekeeper: 'sudo spctl --master-enable' / SIP: 복구 모드 터미널에서 'csrutil enable'",
    ));

    // ---- PC-16 : 관리자 계정 --------------------------------------------
    let admins: Vec<String> = f
        .admin_group
        .split_whitespace()
        .skip(1)
        .filter(|u| *u != "root")
        .map(String::from)
        .collect();
    let is_admin = admins.iter().any(|a| *a == f.login_user);
    items.push(item(
        p,
        "PC-16",
        Verdict::Manual,
        format!(
            "관리자 그룹 계정: {}\n로그인 계정({})의 관리자 권한: {}",
            if admins.is_empty() { "없음".into() } else { admins.join(", ") },
            f.login_user,
            if is_admin { "있음" } else { "없음" }
        ),
        "업무상 관리자 권한이 필요한지 확인하고, 불필요하면 '표준' 사용자로 전환",
    ));

    // ---- PC-17 : 비인가 소프트웨어 --------------------------------------
    items.push(software_item(p, &f.installed_software, sw));

    // ---- PC-18 ~ 23 : Windows 전용 항목 (KISA PC-03, 05, 07, 08, 09, 18) ----
    for (code, why) in [
        ("PC-18", "macOS 에는 복구 콘솔 자동 로그온 기능이 없음"),
        ("PC-19", "Windows 서비스 목록 기준 항목 (macOS 의 공유·원격 서비스는 PC-07, PC-08 에서 점검)"),
        ("PC-20", "macOS 는 접근 권한을 지원하는 APFS 를 사용"),
        ("PC-21", "Apple 실리콘 Mac 은 다른 OS 멀티 부팅을 지원하지 않음 (Intel Mac 의 Boot Camp 는 수동 확인)"),
        ("PC-22", "Internet Explorer / Edge 인터넷 옵션 기준 항목"),
        ("PC-23", "Windows 원격 지원 기능 기준 항목 (macOS 의 화면 공유·원격 관리는 PC-08 에서 점검)"),
    ] {
        items.push(item(p, code, Verdict::Na, why, ""));
    }
    // ---- PC-24 : 백신 실시간 감시 ---------------------------------------
    items.push(av_realtime);

    items
}

fn on_off(b: bool) -> &'static str {
    if b { "사용 중" } else { "사용 안 함" }
}

fn or_unknown(s: &str) -> &str {
    if s.is_empty() { "확인 불가" } else { s }
}

fn device_info(ctx: &Ctx) -> Device {
    let iface = run_out("route", &["-n", "get", "default"])
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:").map(|v| v.trim().to_string()))
        .unwrap_or_default();
    let ip_candidates: Vec<String> = run_out("ifconfig", &[])
        .lines()
        .filter_map(|l| l.trim().strip_prefix("inet ").and_then(|r| r.split_whitespace().next().map(String::from)))
        .filter(|ip| !ip.starts_with("127."))
        .collect();
    let mut ip = primary_ip().unwrap_or_default();
    if ip.is_empty() && !iface.is_empty() {
        ip = run_out("ipconfig", &["getifaddr", &iface]);
    }
    if ip.is_empty() {
        ip = ip_candidates.first().cloned().unwrap_or_default();
    }
    let mac = if iface.is_empty() {
        String::new()
    } else {
        run_out("ifconfig", &[&iface])
            .lines()
            .find_map(|l| l.trim().strip_prefix("ether ").map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };
    let serial = run_out("ioreg", &["-c", "IOPlatformExpertDevice", "-d", "2"])
        .lines()
        .find(|l| l.contains("IOPlatformSerialNumber"))
        .and_then(|l| l.split('"').nth(3).map(String::from))
        .unwrap_or_default();
    let mut hostname = run_out("scutil", &["--get", "ComputerName"]);
    if hostname.is_empty() {
        hostname = run_out("hostname", &[]);
    }
    Device {
        hostname,
        os_family: "macos".into(),
        os_name: "macOS".into(),
        os_version: run_out("sw_vers", &["-productVersion"]),
        os_build: run_out("sw_vers", &["-buildVersion"]),
        login_account: ctx.user.clone(),
        ip_address: ip,
        ip_candidates,
        mac_address: mac,
        serial_number: serial,
        model: run_out("sysctl", &["-n", "hw.model"]),
        elevated: ctx.root,
    }
}

#[derive(Default, Debug, PartialEq)]
pub struct PwPolicy {
    pub min_len: Option<i64>,
    /// 영문 대문자 / 소문자를 각각 따로 요구하는지
    pub upper: bool,
    pub lower: bool,
    pub alpha: bool,
    pub digit: bool,
    pub symbol: bool,
    pub expires_days: Option<i64>,
    pub max_failed: Option<i64>,
}

impl PwPolicy {
    /// 강제되는 문자 종류 수 (영문 대문자, 영문 소문자, 숫자, 특수문자)
    pub fn kinds(&self) -> usize {
        let letters = if self.upper && self.lower { 2 } else { usize::from(self.alpha) };
        letters + usize::from(self.digit) + usize::from(self.symbol)
    }
}

/// `pwpolicy -getaccountpolicies` 출력(XML plist)에서 정책 값을 추출한다.
pub fn parse_pwpolicy(xml: &str) -> PwPolicy {
    let mut out = PwPolicy::default();
    let mut pending_key: Option<&str> = None;
    for raw in xml.lines() {
        let line = raw.trim().replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
        if let Some(key) = pending_key.take() {
            if let Some(n) = line.strip_prefix("<integer>").and_then(first_int) {
                match key {
                    "expires" => out.expires_days = Some(n),
                    _ => out.max_failed = Some(n),
                }
            }
        }
        if line.contains("<key>policyAttributeExpiresEveryNDays</key>") {
            pending_key = Some("expires");
        } else if line.contains("<key>policyAttributeMaximumFailedAuthentications</key>") {
            pending_key = Some("failed");
        }
        if !line.starts_with("<string>") {
            continue;
        }
        if line.contains("policyAttributePassword matches") {
            if let Some(n) = line.find(".{").and_then(|i| first_int(&line[i..])) {
                out.min_len = Some(out.min_len.map_or(n, |m| m.max(n)));
            }
            if ["[A-Z]", "[a-z]", "[A-Za-z]", "[a-zA-Z]"].iter().any(|k| line.contains(k)) {
                out.alpha = true;
            }
            out.upper |= line.contains("[A-Z]");
            out.lower |= line.contains("[a-z]");
            if line.contains("[0-9]") || line.contains("\\d") {
                out.digit = true;
            }
            if line.contains("[^") || line.contains("[!@#") {
                out.symbol = true;
            }
        } else if let Some(i) = line.find("policyAttributeFailedAuthentications <") {
            // 임계값을 변수 없이 숫자로 직접 쓴 정책
            let rest = line[i..].split('<').nth(1).unwrap_or("").trim_start_matches('=').trim();
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                out.max_failed = first_int(rest);
            }
        }
    }
    out
}

fn check_screen_lock(p: &Policy, f: &Facts) -> CheckItem {
    // 화면 보호기 시작 시간(초). 미설정이면 빈 값
    let idle = f.screensaver_idle.trim().parse::<i64>().ok().filter(|n| *n > 0);
    // 디스플레이 끄기(분). 전원 프로필(배터리/어댑터) 중 가장 긴 값, 하나라도 '안 함'(0)이면 무제한
    let ds: Vec<i64> = f
        .pmset_custom
        .lines()
        .filter(|l| l.trim_start().starts_with("displaysleep"))
        .filter_map(first_int)
        .collect();
    let display = if ds.is_empty() || ds.contains(&0) { None } else { ds.iter().max().map(|m| m * 60) };
    let effective = match (idle, display) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    // 잠금 해제 시 암호 요구 지연 시간
    let lock_txt = f.screen_lock_status.rsplit("screenLock").next().unwrap_or("").trim().to_string();
    let lock_delay = if lock_txt.contains("immediate") {
        Some(0)
    } else if lock_txt.contains("seconds") {
        first_int(&lock_txt)
    } else {
        None
    };
    let fmt = |v: Option<i64>| v.map(|s| format!("{}분", s / 60)).unwrap_or_else(|| "설정 안 됨".into());
    let cur = format!(
        "화면 보호기 시작: {}\n디스플레이 끄기: {}\n암호 요구: {}",
        fmt(idle),
        fmt(display),
        match lock_delay {
            Some(0) => "즉시".to_string(),
            Some(n) => format!("{n}초 후"),
            None => format!("사용 안 함 또는 확인 불가 ({lock_txt})"),
        }
    );
    let ok = matches!(effective, Some(s) if s <= p.screen_lock_seconds) && matches!(lock_delay, Some(d) if d <= 5);
    item(
        p,
        "PC-06",
        if ok { Verdict::Pass } else { Verdict::Fail },
        cur,
        "시스템 설정 > 잠금 화면 > 화면 보호기 시작 및 디스플레이 끄기(배터리/전원 어댑터 모두)를 10분 이하로, '암호 요구' 를 '즉시' 로 설정",
    )
}

/// 외부에서 접근 가능한(루프백 제외) TCP 리슨 포트. 입력은 `netstat -anp tcp` 의 LISTEN 행
fn listening_ports(lines: &[String]) -> Vec<u16> {
    let mut ports: Vec<u16> = lines
        .iter()
        .filter_map(|l| l.split_whitespace().nth(3))
        .filter_map(|addr| addr.rsplit_once('.'))
        .filter(|(host, _)| *host != "127.0.0.1" && *host != "::1")
        .filter_map(|(_, port)| port.parse().ok())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// /Applications, ~/Applications (하위 1단계 폴더 포함)의 앱 이름
/// 로그인 사용자의 `defaults` 값. 키가 없으면(오류 메시지가 나오면) 빈 값.
fn user_default(ctx: &Ctx, args: &[&str]) -> String {
    let out = ctx.user_cmd("defaults", args);
    if out.contains("does not exist") || out.contains("not found") || out.contains("Could not find") { String::new() } else { out }
}

fn startup_items(user: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (label, dir) in [
        ("LaunchDaemons", "/Library/LaunchDaemons".to_string()),
        ("LaunchAgents", "/Library/LaunchAgents".to_string()),
        ("사용자 LaunchAgents", format!("/Users/{user}/Library/LaunchAgents")),
    ] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(stem) = name.strip_suffix(".plist") {
                out.push(format!("{label}: {stem}"));
            }
        }
    }
    out.sort();
    out
}

/// Chromium 계열 브라우저의 확장 (프로필별 Extensions/<ID>/<버전>/manifest.json)
fn browser_extensions(user: &str) -> Vec<String> {
    let base = format!("/Users/{user}/Library/Application Support");
    let mut out = Vec::new();
    for (browser, dir) in [("Chrome", "Google/Chrome"), ("Edge", "Microsoft Edge"), ("Brave", "BraveSoftware/Brave-Browser"), ("Whale", "Naver/Whale")] {
        let Ok(profiles) = std::fs::read_dir(format!("{base}/{dir}")) else { continue };
        for profile in profiles.flatten() {
            let Ok(exts) = std::fs::read_dir(profile.path().join("Extensions")) else { continue };
            for ext in exts.flatten() {
                let id = ext.file_name().to_string_lossy().into_owned();
                let Some(version_dir) = std::fs::read_dir(ext.path()).ok().and_then(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).max()) else { continue };
                let name = extension_name(&version_dir).unwrap_or_else(|| "(이름 확인 불가)".into());
                out.push(format!("{browser}: {name} ({id})"));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// manifest.json 의 name. `__MSG_키__` 형태면 기본 로캘의 messages.json 에서 찾는다.
fn extension_name(dir: &std::path::Path) -> Option<String> {
    let read = |p: std::path::PathBuf| -> Option<serde_json::Value> {
        let bytes = std::fs::read(p).ok()?;
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).ok()
    };
    let manifest = read(dir.join("manifest.json"))?;
    let name = manifest.get("name")?.as_str()?.to_string();
    let Some(key) = name.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) else { return Some(name) };
    let locale = manifest.get("default_locale").and_then(|v| v.as_str()).unwrap_or("en");
    let messages = read(dir.join("_locales").join(locale).join("messages.json"))?;
    let messages = messages.as_object()?;
    // 키는 대소문자를 구분하지 않는다
    messages.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v.get("message")?.as_str().map(str::to_string))
}

/// 설치된 앱의 버전. 이름은 `installed_apps` 와 같은 표기(하위 폴더의 앱은 "폴더/앱")를 쓴다.
fn app_versions(user: &str) -> Vec<AppVersion> {
    let mut out = Vec::new();
    for name in installed_apps(user) {
        for root in ["/Applications".to_string(), format!("/Users/{user}/Applications")] {
            let plist = format!("{root}/{name}.app/Contents/Info");
            if !std::path::Path::new(&format!("{plist}.plist")).is_file() {
                continue;
            }
            let version = run_out("defaults", &["read", &plist, "CFBundleShortVersionString"]);
            if !version.is_empty() {
                out.push(AppVersion { name: name.clone(), version });
            }
            break;
        }
    }
    out
}

fn installed_apps(user: &str) -> Vec<String> {
    let mut roots = vec!["/Applications".to_string()];
    if !user.is_empty() {
        roots.push(format!("/Users/{user}/Applications"));
    }
    let mut apps = Vec::new();
    for root in roots {
        let Ok(rd) = std::fs::read_dir(&root) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(app) = name.strip_suffix(".app") {
                apps.push(app.to_string());
            } else if e.path().is_dir() {
                if let Ok(sub) = std::fs::read_dir(e.path()) {
                    for s in sub.flatten() {
                        let n = s.file_name().to_string_lossy().into_owned();
                        if let Some(app) = n.strip_suffix(".app") {
                            apps.push(format!("{name}/{app}"));
                        }
                    }
                }
            }
        }
    }
    apps.sort();
    apps.dedup();
    apps
}

/// PC-10 (설치·업데이트) 와 PC-24 (실시간 감시)
fn check_antivirus(p: &Policy, f: &Facts) -> [CheckItem; 2] {
    let is_av = |s: &str| {
        let low = s.to_lowercase();
        AV_KEYWORDS.iter().any(|k| low.contains(k))
    };
    let av_apps: Vec<&String> = f.installed_software.iter().filter(|a| is_av(a)).collect();
    // 시스템 확장: "*  *  TEAMID  bundleID (ver)  name  [activated enabled]"
    let av_exts: Vec<(String, bool)> = f
        .system_extensions
        .lines()
        .filter(|l| l.contains('[') && is_av(l))
        .map(|l| {
            let name = l.split('\t').find(|c| c.contains('.') && c.contains('(')).unwrap_or(l).trim().to_string();
            (name, l.contains("[activated enabled]"))
        })
        .collect();
    let active = av_exts.iter().any(|(_, on)| *on);
    let xprotect = &f.xprotect_version;
    let mut cur = String::new();
    if av_apps.is_empty() && av_exts.is_empty() {
        cur.push_str("설치된 백신: 없음\n");
    } else {
        if !av_apps.is_empty() {
            cur.push_str(&format!("설치된 백신: {}\n", av_apps.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        }
        for (name, on) in &av_exts {
            cur.push_str(&format!("보안 확장: {name} → {}\n", if *on { "동작 중" } else { "비활성" }));
        }
    }
    cur.push_str(&format!("macOS 기본 보호(XProtect) 버전: {}", or_unknown(xprotect)));
    let found = !av_apps.is_empty() || !av_exts.is_empty();
    // PC-10 설치·업데이트: 엔진 버전은 제품마다 달라 자동 확인할 수 없으므로 설치 여부로 판정한다
    let install = if found {
        item(p, "PC-10", Verdict::Pass, format!("{cur}\n(엔진 업데이트 상태는 백신 화면에서 확인)"),
            "회사 표준 백신을 설치하고 자동 업데이트를 활성화")
    } else {
        item(p, "PC-10", Verdict::Fail, cur.clone(), "회사 표준 백신을 설치하고 자동 업데이트를 활성화")
    };
    // PC-24 실시간 감시: 보안 확장이 동작 중이어야 양호. 제품은 있으나 확장이 꺼져 있으면 수동 확인
    let realtime = if active { Verdict::Pass } else if found { Verdict::Manual } else { Verdict::Fail };
    let realtime = item(p, "PC-24", realtime, cur,
        "백신의 실시간 감시를 켜고, 시스템 설정 > 일반 > 로그인 항목 및 확장 프로그램에서 백신의 보안 확장을 허용");
    [install, realtime]
}

fn check_updates(p: &Policy, f: &Facts) -> CheckItem {
    let su = &f.software_update;
    // 키가 없으면 macOS 기본값(켜짐)으로 본다
    let auto_check = su.automatic_check_enabled != "0";
    let auto_download = su.automatic_download != "0";
    let critical = su.critical_update_install != "0";
    let auto_os = su.automatically_install_macos_updates != "0";
    let pending: Vec<String> = su
        .recommended_updates
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"Display Name\" = "))
        .map(|v| unescape_defaults(v.trim_end_matches(';').trim_matches('"')))
        .collect();
    let last = &su.last_full_successful_date;
    let cur = format!(
        "현재 버전: macOS {} ({})\n미적용 업데이트: {}\n업데이트 자동 확인: {} / 자동 다운로드: {} / 보안 대응 자동 설치: {} / macOS 자동 설치: {}\n마지막 업데이트 확인: {}",
        f.os_version,
        f.os_build,
        if pending.is_empty() { "없음".into() } else { format!("{}건 ({})", pending.len(), pending.join(", ")) },
        on_off(auto_check), on_off(auto_download), on_off(critical), on_off(auto_os),
        or_unknown(last)
    );
    let ok = pending.is_empty() && auto_check && critical;
    item(
        p,
        "PC-11",
        if ok { Verdict::Pass } else { Verdict::Fail },
        cur,
        "시스템 설정 > 일반 > 소프트웨어 업데이트에서 최신 업데이트 설치, 자동 업데이트(보안 대응 및 시스템 파일 설치 포함) 켬",
    )
}

/// `defaults read` 가 비ASCII 문자를 표기하는 `\\Uxxxx` 를 원래 문자로 되돌린다.
fn unescape_defaults(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("\\U") {
        out.push_str(&rest[..i]);
        let hex = rest.get(i + 2..i + 6).unwrap_or("");
        match u32::from_str_radix(hex, 16).ok().and_then(char::from_u32) {
            Some(c) if hex.len() == 4 => {
                out.push(if c == '\u{a0}' { ' ' } else { c });
                rest = &rest[i + 6..];
            }
            _ => {
                out.push_str("\\U");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_repo_policy_format() {
        let xml = r#"
            <key>policyContent</key>
            <string>policyAttributePassword matches '.{9,}'</string>
            <string>policyAttributePassword matches '.*[A-Z].*'</string>
            <string>policyAttributePassword matches '.*[0-9].*'</string>
            <string>policyAttributePassword matches '.*[^a-zA-Z0-9].*'</string>
            <string>policyAttributeCurrentTime &gt; policyAttributeLastPasswordChangeTime + (policyAttributeExpiresEveryNDays * 24 * 60 * 60)</string>
            <key>policyAttributeExpiresEveryNDays</key>
            <integer>90</integer>
            <string>policyAttributeFailedAuthentications &lt; policyAttributeMaximumFailedAuthentications</string>
            <key>policyAttributeMaximumFailedAuthentications</key>
            <integer>5</integer>
        "#;
        let pw = parse_pwpolicy(xml);
        assert_eq!(pw, PwPolicy { min_len: Some(9), upper: true, lower: false, alpha: true, digit: true, symbol: true, expires_days: Some(90), max_failed: Some(5) });
        assert_eq!(pw.kinds(), 3);
    }

    #[test]
    fn default_macos_policy_is_weak() {
        let pw = parse_pwpolicy("<string>policyAttributePassword matches '.{4,}+'</string>");
        assert_eq!(pw.min_len, Some(4));
        assert!(!pw.alpha && !pw.digit && pw.expires_days.is_none() && pw.max_failed.is_none());
    }

    #[test]
    fn unescapes_defaults_output() {
        assert_eq!(unescape_defaults("macOS\\U00a027.3.1"), "macOS 27.3.1");
        assert_eq!(unescape_defaults("plain \\Uzz"), "plain \\Uzz");
    }

    #[test]
    fn literal_lockout_threshold() {
        let pw = parse_pwpolicy("<string>policyAttributeFailedAuthentications &lt; 5</string>");
        assert_eq!(pw.max_failed, Some(5));
    }

    #[test]
    fn empty_facts_do_not_panic() {
        let items = evaluate(&Facts::default(), &Policy::default(), &Software::default());
        assert_eq!(items.len(), 24);
    }

    #[test]
    fn judges_from_facts_with_given_policy() {
        let f = Facts {
            login_user: "kim".into(),
            os_version: "27.2".into(),
            screensaver_idle: "600".into(),
            pmset_custom: "Battery Power:\n displaysleep 5\nAC Power:\n displaysleep 10".into(),
            screen_lock_status: "2026-12-30 sysadminctl[1:2] screenLock delay is immediate".into(),
            tcp_listen: vec!["tcp4 0 0 *.22 *.* LISTEN".into(), "tcp4 0 0 127.0.0.1.5900 *.* LISTEN".into()],
            firewall_state: "Firewall is enabled. (State = 1)".into(),
            filevault_status: "FileVault is On.".into(),
            installed_software: vec!["KakaoTalk".into()],
            admin_group: "GroupMembership: root kim".into(),
            ..Facts::default()
        };
        let find = |items: &[CheckItem], code: &str| items.iter().find(|i| i.code == code).unwrap().result;
        let items = evaluate(&f, &Policy::default(), &Software::default());
        assert_eq!(find(&items, "PC-06"), Verdict::Pass);
        assert_eq!(find(&items, "PC-08"), Verdict::Fail); // SSH 는 외부에 열려 있고, 루프백의 5900 은 무시
        assert_eq!(find(&items, "PC-09"), Verdict::Pass);
        assert_eq!(find(&items, "PC-12"), Verdict::Pass);
        assert_eq!(find(&items, "PC-13"), Verdict::Pass);
        assert_eq!(find(&items, "PC-17"), Verdict::Manual);

        // 같은 조회값이라도 기준이 바뀌면 판정이 바뀐다
        let strict = Policy { screen_lock_seconds: 300, min_macos_major: 28, ..Policy::default() };
        let items = evaluate(&f, &strict, &Software::default());
        assert_eq!(find(&items, "PC-06"), Verdict::Fail);
        assert_eq!(find(&items, "PC-12"), Verdict::Fail);
    }
}
