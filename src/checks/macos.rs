//! macOS 진단 (조회 전용). 일반 사용자 권한으로 실행해도 전 항목이 동작한다.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::{item, match_keywords, Diagnosis};
use crate::config::{Policy, Software};
use crate::model::{Device, Verdict};
use crate::util::{first_int, primary_ip, run, run_out};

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

pub fn diagnose(p: &Policy, sw: &Software) -> Diagnosis {
    let ctx = Ctx {
        user: run_out("stat", &["-f", "%Su", "/dev/console"]),
        root: run_out("id", &["-u"]) == "0",
    };
    let device = device_info(&ctx);
    let mut items = Vec::new();

    // ---- PC-01 ~ 03 : 패스워드 정책 ------------------------------------
    let mut xml = run_out("pwpolicy", &["-getaccountpolicies"]);
    if !ctx.user.is_empty() {
        xml.push('\n');
        xml.push_str(&run_out("pwpolicy", &["-u", &ctx.user, "-getaccountpolicies"]));
    }
    let pw = parse_pwpolicy(&xml);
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
    let guest_pref = run_out("defaults", &["read", LOGIN_PREFS, "GuestEnabled"]);
    let guest_status = run("sysadminctl", &["-guestAccount", "status"]).to_lowercase();
    let guest_on = guest_pref == "1" || guest_status.contains("guest account enabled");
    items.push(item(
        p,
        "PC-04",
        if guest_on { Verdict::Fail } else { Verdict::Pass },
        format!("게스트 사용자: {}", if guest_on { "활성화" } else { "비활성화" }),
        "시스템 설정 > 사용자 및 그룹 > 게스트 사용자 > '게스트가 이 컴퓨터에 로그인하도록 허용' 끔",
    ));

    // ---- PC-05 : 자동 로그인 --------------------------------------------
    let auto = run_out("defaults", &["read", LOGIN_PREFS, "autoLoginUser"]);
    items.push(if auto.is_empty() {
        item(p, "PC-05", Verdict::Pass, "자동 로그인: 사용 안 함", "")
    } else {
        item(p, "PC-05", Verdict::Fail, format!("자동 로그인 계정: {auto}"),
            "시스템 설정 > 사용자 및 그룹 > '다음으로 자동 로그인' 을 '끔' 으로 변경")
    });

    // ---- PC-06 : 화면 잠금 ----------------------------------------------
    items.push(check_screen_lock(p, &ctx));

    // ---- PC-07 : 공유 폴더 ----------------------------------------------
    let ports = listening_ports();
    let shares: Vec<String> = run_out("sharing", &["-l"])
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
    let fw = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]);
    let fw_on = fw.to_lowercase().contains("enabled") || fw.contains("State = 1") || fw.contains("State = 2");
    items.push(item(
        p,
        "PC-09",
        if fw_on { Verdict::Pass } else { Verdict::Fail },
        if fw.is_empty() { "방화벽 상태 확인 불가".to_string() } else { fw },
        "시스템 설정 > 네트워크 > 방화벽 > 켬",
    ));

    // ---- PC-10 : 백신 ---------------------------------------------------
    let apps = installed_apps(&ctx.user);
    let [av_install, av_realtime] = check_antivirus(p, &apps);
    items.push(av_install);

    // ---- PC-11 : 보안패치 -----------------------------------------------
    items.push(check_updates(p, &device));

    // ---- PC-12 : OS 지원 여부 -------------------------------------------
    let major = first_int(&device.os_version).unwrap_or(0);
    items.push(item(
        p,
        "PC-12",
        if major >= p.min_macos_major { Verdict::Pass } else { Verdict::Fail },
        format!("macOS {} (빌드 {}) / 지원 기준: macOS {} 이상", device.os_version, device.os_build, p.min_macos_major),
        "보안 업데이트가 제공되는 macOS 버전으로 업그레이드 (업그레이드 불가 기종은 교체 계획 수립)",
    ));

    // ---- PC-13 : 디스크 암호화 ------------------------------------------
    let fv = run("fdesetup", &["status"]);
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
    let sip = run("csrutil", &["status"]);
    let gk = run("spctl", &["--status"]);
    let ok = sip.contains("enabled") && gk.contains("assessments enabled");
    items.push(item(
        p,
        "PC-15",
        if ok { Verdict::Pass } else { Verdict::Fail },
        format!("SIP: {}\nGatekeeper: {}", or_unknown(&sip), or_unknown(&gk)),
        "Gatekeeper: 'sudo spctl --master-enable' / SIP: 복구 모드 터미널에서 'csrutil enable'",
    ));

    // ---- PC-16 : 관리자 계정 --------------------------------------------
    let admins: Vec<String> = run_out("dscl", &[".", "-read", "/Groups/admin", "GroupMembership"])
        .split_whitespace()
        .skip(1)
        .filter(|u| *u != "root")
        .map(String::from)
        .collect();
    let is_admin = admins.iter().any(|a| *a == ctx.user);
    items.push(item(
        p,
        "PC-16",
        Verdict::Manual,
        format!(
            "관리자 그룹 계정: {}\n로그인 계정({})의 관리자 권한: {}",
            if admins.is_empty() { "없음".into() } else { admins.join(", ") },
            ctx.user,
            if is_admin { "있음" } else { "없음" }
        ),
        "업무상 관리자 권한이 필요한지 확인하고, 불필요하면 '표준' 사용자로 전환",
    ));

    // ---- PC-17 : 비인가 소프트웨어 --------------------------------------
    let hits = match_keywords(apps.iter().map(String::as_str), &sw.watch_keywords);
    items.push(if hits.is_empty() {
        item(p, "PC-17", Verdict::Pass, "감시 대상 소프트웨어 미발견", "")
    } else {
        item(p, "PC-17", Verdict::Manual, format!("설치 확인된 소프트웨어:\n{}", hits.join("\n")),
            "사내 허용 소프트웨어 여부 확인 후 비인가 소프트웨어 삭제 (업무상 필요 시 예외 승인)")
    });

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

    Diagnosis { device, items }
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

fn check_screen_lock(p: &Policy, ctx: &Ctx) -> crate::model::CheckItem {
    // 화면 보호기 시작 시간(초). 미설정이면 빈 값
    let idle = ctx
        .user_cmd("defaults", &["-currentHost", "read", "com.apple.screensaver", "idleTime"])
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0);
    // 디스플레이 끄기(분). 전원 프로필(배터리/어댑터) 중 가장 긴 값, 하나라도 '안 함'(0)이면 무제한
    let ds: Vec<i64> = run_out("pmset", &["-g", "custom"])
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
    let lock_raw = ctx.user_cmd("sysadminctl", &["-screenLock", "status"]);
    let lock_txt = lock_raw.rsplit("screenLock").next().unwrap_or("").trim().to_string();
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

/// 외부에서 접근 가능한(루프백 제외) TCP 리슨 포트
fn listening_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = run_out("netstat", &["-anp", "tcp"])
        .lines()
        .filter(|l| l.contains("LISTEN"))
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
fn check_antivirus(p: &Policy, apps: &[String]) -> [crate::model::CheckItem; 2] {
    let is_av = |s: &str| {
        let low = s.to_lowercase();
        AV_KEYWORDS.iter().any(|k| low.contains(k))
    };
    let av_apps: Vec<&String> = apps.iter().filter(|a| is_av(a)).collect();
    // 시스템 확장: "*  *  TEAMID  bundleID (ver)  name  [activated enabled]"
    let exts = run_out("systemextensionsctl", &["list"]);
    let av_exts: Vec<(String, bool)> = exts
        .lines()
        .filter(|l| l.contains('[') && is_av(l))
        .map(|l| {
            let name = l.split('\t').find(|c| c.contains('.') && c.contains('(')).unwrap_or(l).trim().to_string();
            (name, l.contains("[activated enabled]"))
        })
        .collect();
    let active = av_exts.iter().any(|(_, on)| *on);
    let xprotect = run_out(
        "defaults",
        &["read", "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info", "CFBundleShortVersionString"],
    );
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
    cur.push_str(&format!("macOS 기본 보호(XProtect) 버전: {}", or_unknown(&xprotect)));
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

fn check_updates(p: &Policy, device: &Device) -> crate::model::CheckItem {
    // 키가 없으면 macOS 기본값(켜짐)으로 본다
    let flag = |key: &str| run_out("defaults", &["read", SU_PREFS, key]) != "0";
    let auto_check = flag("AutomaticCheckEnabled");
    let auto_download = flag("AutomaticDownload");
    let critical = flag("CriticalUpdateInstall");
    let auto_os = flag("AutomaticallyInstallMacOSUpdates");
    let pending: Vec<String> = run_out("defaults", &["read", SU_PREFS, "RecommendedUpdates"])
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"Display Name\" = "))
        .map(|v| unescape_defaults(v.trim_end_matches(';').trim_matches('"')))
        .collect();
    let last = run_out("defaults", &["read", SU_PREFS, "LastFullSuccessfulDate"]);
    let cur = format!(
        "현재 버전: macOS {} ({})\n미적용 업데이트: {}\n업데이트 자동 확인: {} / 자동 다운로드: {} / 보안 대응 자동 설치: {} / macOS 자동 설치: {}\n마지막 업데이트 확인: {}",
        device.os_version,
        device.os_build,
        if pending.is_empty() { "없음".into() } else { format!("{}건 ({})", pending.len(), pending.join(", ")) },
        on_off(auto_check), on_off(auto_download), on_off(critical), on_off(auto_os),
        or_unknown(&last)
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
}
