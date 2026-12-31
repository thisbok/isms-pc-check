//! 진단 항목 정의(공통) 및 OS별 진단 실행
//!
//! 항목 코드·제목·판정 기준은 Windows / macOS 가 동일하게 공유하므로
//! 서로 다른 OS 의 결과를 하나의 표로 취합할 수 있다.

use crate::config::{Policy, Software};
use crate::model::{CheckItem, Device, Report, Summary, Verdict};

pub mod internal;
pub mod macos;
pub mod windows;

#[derive(serde::Serialize, Clone)]
pub struct Diagnosis {
    pub device: Device,
    pub items: Vec<CheckItem>,
    /// 조회값 원본. 결과 파일에 실어 관리자가 취합할 때 다시 판정한다 (화면으로는 보내지 않는다).
    #[serde(skip)]
    pub facts: serde_json::Value,
}

/// 현재 OS 에 맞는 진단을 수행한다 (조회 전용).
pub fn run(policy: &Policy, software: &Software) -> anyhow::Result<Diagnosis> {
    #[cfg(target_os = "macos")]
    {
        Ok(macos::diagnose(policy, software))
    }
    #[cfg(target_os = "windows")]
    {
        windows::diagnose(policy, software)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (policy, software);
        anyhow::bail!("지원하지 않는 OS 입니다 (Windows / macOS 전용)")
    }
}

/// (분류, 항목명, ISMS-P 인증기준, KISA 2026 PC 항목, 판정 기준)
fn spec(code: &str, p: &Policy) -> (&'static str, &'static str, &'static str, &'static str, String) {
    match code {
        "PC-01" => ("계정관리", "패스워드 최대 사용 기간 설정", "2.5.4", "PC-01",
            format!("패스워드 최대 사용 기간이 {}일 이하로 설정된 경우 양호", p.max_password_age_days)),
        "PC-02" => ("계정관리", "패스워드 최소 길이 및 복잡도 설정", "2.5.4", "PC-02",
            format!("영문 대·소문자, 숫자, 특수문자 중 3종 이상 조합 {}자 이상 또는 2종 이상 조합 10자 이상이 강제되는 경우 양호", p.min_password_length)),
        "PC-03" => ("계정관리", "계정 잠금 임계값 설정", "2.5.4", "-",
            format!("로그인 {}회 이하 연속 실패 시 계정이 잠기도록 설정된 경우 양호", p.lockout_threshold)),
        "PC-04" => ("계정관리", "Guest(게스트) 계정 비활성화", "2.5.1", "-",
            "Guest 계정이 비활성화된 경우 양호".into()),
        "PC-05" => ("계정관리", "자동 로그인 금지", "2.10.6", "PC-12",
            "부팅 시 암호 입력 없이 자동 로그인되지 않는 경우 양호".into()),
        "PC-06" => ("단말보안", "화면보호기(화면 잠금) 설정", "2.10.6", "PC-16",
            format!("미사용 {}분 이내에 화면이 잠기고 해제 시 암호를 요구하는 경우 양호", p.screen_lock_seconds / 60)),
        "PC-07" => ("서비스관리", "불필요한 공유 폴더 제거", "2.10.6", "PC-04",
            "불필요한 공유 폴더가 없고 기본 공유(C$, ADMIN$ 등)가 제거(AutoShareWks=0)된 경우 양호 (업무상 필요 시 접근권한·승인 근거 확인)".into()),
        "PC-08" => ("서비스관리", "원격 접속 서비스 통제", "2.6.6", "-",
            "원격 접속 서비스(원격 데스크톱·SSH·화면 공유)가 비활성화된 경우 양호 (업무상 필요 시 승인 근거 확인)".into()),
        "PC-09" => ("보안관리", "호스트 방화벽 활성화", "2.10.6", "PC-15",
            "OS 방화벽이 모든 네트워크 프로필에서 활성화되었거나 다른 방화벽 제품을 사용하는 경우 양호".into()),
        "PC-10" => ("보안관리", "백신 설치 및 주기적 업데이트", "2.10.9", "PC-13",
            "백신이 설치되어 있고 최신 업데이트가 적용된 경우 양호".into()),
        "PC-11" => ("패치관리", "최신 보안패치 적용 및 자동 업데이트", "2.10.8", "PC-10",
            "최신 보안패치가 적용되어 있고 자동 업데이트가 차단되지 않은 경우 양호".into()),
        "PC-12" => ("패치관리", "OS 기술지원 종료(EOS) 여부", "2.10.8", "PC-11",
            "제조사의 보안 업데이트가 제공되는 OS 버전(빌드)을 사용하는 경우 양호".into()),
        "PC-13" => ("보안관리", "디스크 암호화", "2.10.6", "-",
            "시스템 디스크가 암호화(BitLocker / FileVault)된 경우 양호".into()),
        "PC-14" => ("보안관리", "이동식 미디어 자동실행 방지", "2.10.7", "PC-17",
            "이동식 미디어 연결 시 자동 실행되지 않도록 설정된 경우 양호".into()),
        "PC-15" => ("보안관리", "OS 보호 기능 활성화", "2.10.9", "-",
            "OS 기본 보호 기능(Windows: UAC·SmartScreen / macOS: SIP·Gatekeeper)이 활성화된 경우 양호".into()),
        "PC-16" => ("계정관리", "관리자 권한 계정 현황", "2.5.5", "-",
            "관리자 권한이 업무상 필요한 계정에만 부여된 경우 양호 (수동 확인)".into()),
        "PC-17" => ("단말보안", "비인가 소프트웨어 설치 현황", "2.10.6", "PC-06",
            "비인가 소프트웨어(상용 메신저·P2P·원격제어 등)가 설치되어 있지 않은 경우 양호".into()),
        "PC-18" => ("계정관리", "복구 콘솔 자동 로그온 금지", "2.5.4", "PC-03",
            "'복구 콘솔: 자동 관리 로그온 허용' 이 '사용 안 함' 으로 설정된 경우 양호".into()),
        "PC-19" => ("서비스관리", "불필요한 서비스 제거", "2.10.6", "PC-05",
            "일반적으로 불필요한 서비스가 중지된 경우 양호".into()),
        "PC-20" => ("서비스관리", "NTFS 파일 시스템 사용", "2.10.6", "PC-07",
            "모든 디스크 볼륨의 파일 시스템이 NTFS 인 경우 양호".into()),
        "PC-21" => ("서비스관리", "멀티 부팅 금지", "2.10.6", "PC-08",
            "PC 내에 하나의 OS 만 설치된 경우 양호".into()),
        "PC-22" => ("서비스관리", "브라우저 종료 시 임시 인터넷 파일 삭제", "2.10.6", "PC-09",
            "'브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기' 가 사용으로 설정된 경우 양호".into()),
        "PC-23" => ("보안관리", "원격 지원 금지", "2.6.6", "PC-18",
            "원격 지원이 '사용 안 함' 으로 설정된 경우 양호".into()),
        "PC-24" => ("보안관리", "백신 실시간 감시 활성화", "2.10.9", "PC-14",
            "설치된 백신의 실시간 감시 기능이 활성화된 경우 양호".into()),
        // ---- 내규용 추가 항목 (ISMS-P/KISA 가이드에는 없는 항목) ----
        "IN-01" => ("내규", "필수 보안 프로그램 설치", "2.10.6", "-",
            "사내 지정 필수 보안 프로그램이 모두 설치된 경우 양호".into()),
        "IN-02" => ("내규", "주요 프로그램 최소 버전", "2.10.8", "-",
            "기준을 지정한 프로그램이 모두 기준 버전 이상인 경우 양호".into()),
        "IN-03" => ("내규", "패스워드 없는 로컬 계정", "2.5.4", "-",
            "사용 중인 로컬 계정이 모두 패스워드를 요구하는 경우 양호".into()),
        "IN-04" => ("내규", "취약한 공유 프로토콜(SMBv1) 사용", "2.10.6", "-",
            "SMBv1 서버·클라이언트가 사용되지 않는 경우 양호".into()),
        "IN-05" => ("내규", "근거리·무선 공유 통제", "2.10.6", "-",
            "근거리 공유(AirDrop)가 모든 사용자에게 열려 있지 않고 인터넷 공유·핫스팟을 쓰지 않는 경우 양호".into()),
        "IN-06" => ("내규", "개인 클라우드 동기화", "2.10.6", "-",
            "개인 클라우드 동기화(개인 OneDrive·iCloud 문서 동기화·Dropbox 등)를 쓰지 않는 경우 양호 (수동 확인)".into()),
        "IN-07" => ("내규", "이동식 저장매체 쓰기 통제", "2.10.7", "-",
            "이동식 저장매체 쓰기가 OS 정책으로 차단된 경우 양호 (매체제어 솔루션 사용 시 수동 확인)".into()),
        "IN-08" => ("내규", "부팅 보안", "2.10.6", "-",
            "보안 부팅(Windows Secure Boot / macOS 서명된 시스템 볼륨)이 켜져 있는 경우 양호".into()),
        "IN-09" => ("내규", "Office 매크로 실행 통제", "2.10.9", "-",
            "모든 매크로를 허용하지 않고 인터넷에서 받은 문서의 매크로가 차단되는 경우 양호".into()),
        "IN-10" => ("내규", "이름 확인 프로토콜(LLMNR·NetBIOS) 사용", "2.10.6", "-",
            "LLMNR 과 NetBIOS over TCP/IP 를 사용하지 않는 경우 양호 (수동 확인)".into()),
        "IN-11" => ("내규", "중앙 관리(도메인·MDM) 등록", "2.10.6", "-",
            "사내 도메인 또는 단말 관리(MDM)에 등록된 경우 양호 (수동 확인)".into()),
        "IN-12" => ("내규", "시간 동기화", "2.9.6", "-",
            "시스템 시간이 자동으로 동기화되는 경우 양호".into()),
        "IN-13" => ("내규", "보안 이벤트 로그 보존", "2.9.4", "-",
            format!("보안 이벤트 로그 최대 크기가 {} KB 이상인 경우 양호", p.min_security_log_kb)),
        _ => ("기타", "미정의 항목", "-", "-", String::new()),
    }
}

/// 진단 항목 1건 생성
pub(crate) fn item(p: &Policy, code: &str, result: Verdict, current: impl Into<String>, remediation: &str) -> CheckItem {
    let (category, title, isms_p, kisa, criteria) = spec(code, p);
    CheckItem {
        code: code.into(),
        category: category.into(),
        title: title.into(),
        isms_p: isms_p.into(),
        kisa: kisa.into(),
        criteria,
        result,
        result_label: result.label().into(),
        current: current.into().trim().to_string(),
        // 양호 항목에는 조치 방법을 싣지 않는다
        remediation: if result == Verdict::Pass || result == Verdict::Na { String::new() } else { remediation.into() },
    }
}

/// 이름 목록에서 감시 키워드에 걸리는 항목을 고른다 (대소문자 무시).
pub(crate) fn match_keywords<'a>(names: impl IntoIterator<Item = &'a str>, keywords: &[String]) -> Vec<String> {
    let kws: Vec<String> = keywords.iter().map(|k| k.to_lowercase()).filter(|k| !k.is_empty()).collect();
    let mut hits: Vec<String> = names
        .into_iter()
        .filter(|n| {
            let low = n.to_lowercase();
            kws.iter().any(|k| {
                // 짧은 영문 키워드(LINE 등)는 단어 단위로만 일치시켜 오탐을 줄인다
                if k.len() <= 4 && k.is_ascii() {
                    low.split(|c: char| !c.is_alphanumeric()).any(|w| w == k)
                } else {
                    low.contains(k.as_str())
                }
            })
        })
        .map(|s| s.to_string())
        .collect();
    hits.sort();
    hits.dedup();
    hits
}

const SOFTWARE_FIX: &str = "사내 허용 소프트웨어 여부 확인 후 비인가 소프트웨어 삭제 (업무상 필요 시 예외 승인)";

/// PC-17 판정: 설치된 프로그램 이름 중 감시 목록에 걸리는 것이 있는지
fn software_verdict(names: &[String], sw: &Software) -> (Verdict, String) {
    let hits = match_keywords(names.iter().map(String::as_str), &sw.effective_keywords());
    if hits.is_empty() {
        (Verdict::Pass, "감시 대상 소프트웨어 미발견".into())
    } else {
        (Verdict::Manual, format!("설치 확인된 소프트웨어:\n{}", hits.join("\n")))
    }
}

pub(crate) fn software_item(p: &Policy, names: &[String], sw: &Software) -> CheckItem {
    let (verdict, current) = software_verdict(names, sw);
    item(p, "PC-17", verdict, current, SOFTWARE_FIX)
}

/// 조회값을 판정한다 (시스템을 조회하지 않는다). 지원하지 않는 OS 면 None.
/// `today` 는 패치 경과 일수·지원 종료일 계산의 기준일이다.
pub fn evaluate(os_family: &str, facts: &serde_json::Value, policy: &Policy, software: &Software, today: chrono::NaiveDate) -> Option<Vec<CheckItem>> {
    let mut items = match os_family {
        "windows" => windows::evaluate_items(facts, policy, software, today),
        "macos" => {
            let typed: macos::Facts = serde_json::from_value(facts.clone()).unwrap_or_default();
            macos::evaluate(&typed, policy, software)
        }
        _ => return None,
    };
    if policy.internal_checks {
        items.extend(internal::evaluate(os_family, facts, policy, software));
    }
    Some(items)
}

/// 관리자용: 결과에 실린 조회값을 **현재** 판정 기준으로 다시 판정해 `items` 와 `summary` 를 바꾼다.
/// 기준일은 진단 일시이므로 언제 다시 판정해도 결과가 같다.
/// 조회값이 없는 결과(이전 형식 1.0)는 다시 판정할 수 없으므로 진단 당시 클라이언트의 판정을 그대로 둔다.
pub fn rejudge(report: &mut Report, policy: &Policy, software: &Software) {
    if !report.facts.is_object() {
        return;
    }
    let today = report
        .diagnosed_at
        .get(..10)
        .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
        .unwrap_or_else(|| chrono::Local::now().date_naive());
    if let Some(items) = evaluate(&report.device.os_family, &report.facts, policy, software, today) {
        report.items = items;
        report.summary = Summary::from_items(&report.items);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn result(r: &Report, code: &str) -> Verdict {
        r.items.iter().find(|i| i.code == code).unwrap().result
    }

    #[test]
    fn rejudge_applies_current_policy_and_list() {
        let facts = json!({
            "os_version": "27.2",
            "screensaver_idle": "600",
            "pmset_custom": "displaysleep 10",
            "screen_lock_status": "screenLock delay is immediate",
            "installed_software": ["Dropbox", "KakaoTalk"]
        });
        let device = Device { os_family: "macos".into(), ..Device::default() };
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 30).unwrap();
        let items = evaluate("macos", &facts, &Policy::default(), &Software::default(), today).unwrap();
        let mut r = Report::build("a", "a@example.com", "", Diagnosis { device, items, facts });
        assert_eq!((result(&r, "PC-06"), result(&r, "PC-17")), (Verdict::Pass, Verdict::Manual));

        // 화면 잠금 기준을 5분으로 강화, KakaoTalk 은 허용
        let policy = Policy { screen_lock_seconds: 300, ..Policy::default() };
        let mut sw = Software::default();
        sw.watch_exclude = vec!["KakaoTalk".into()];
        rejudge(&mut r, &policy, &sw);
        assert_eq!((result(&r, "PC-06"), result(&r, "PC-17")), (Verdict::Fail, Verdict::Pass));
        assert_eq!(r.summary.total, 24 + internal::CODES.len());

        // 조회값이 없는 이전 형식(1.0)의 결과도 읽을 수 있고, 진단 당시 판정을 그대로 둔다
        let mut old: serde_json::Value = serde_json::to_value(&r).unwrap();
        old.as_object_mut().unwrap().remove("facts");
        let mut old: Report = serde_json::from_value(old).unwrap();
        let before: Vec<Verdict> = old.items.iter().map(|i| i.result).collect();
        rejudge(&mut old, &Policy { screen_lock_seconds: 60, ..Policy::default() }, &Software::default());
        assert_eq!(old.items.iter().map(|i| i.result).collect::<Vec<_>>(), before);

        // Dropbox 추가 → 수동 확인
        sw.watch_add = vec!["dropbox".into()];
        rejudge(&mut r, &policy, &sw);
        let pc17 = r.items.iter().find(|i| i.code == "PC-17").unwrap();
        assert_eq!(pc17.result, Verdict::Manual);
        assert!(pc17.current.contains("Dropbox") && !pc17.current.contains("KakaoTalk"));
    }

    #[test]
    fn rejudge_uses_diagnosis_date() {
        // 2026-06-01 패치, 진단일 2026-06-10 → 60일 이내. 나중에 다시 판정해도 같아야 한다
        let facts = json!({"updates": {"last_hotfix_date": "2026-06-01"}});
        let device = Device { os_family: "windows".into(), ..Device::default() };
        let mut r = Report::build("a", "a@example.com", "", Diagnosis { device, items: vec![], facts });
        r.diagnosed_at = "2026-06-10T09:00:00+09:00".into();
        rejudge(&mut r, &Policy::default(), &Software::default());
        let at_diagnosis = r.items.iter().find(|i| i.code == "PC-11").unwrap().current.clone();
        r.diagnosed_at = "2026-12-30T09:00:00+09:00".into();
        rejudge(&mut r, &Policy::default(), &Software::default());
        assert_ne!(at_diagnosis, r.items.iter().find(|i| i.code == "PC-11").unwrap().current);
    }
}
