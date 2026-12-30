//! 진단 항목 정의(공통) 및 OS별 진단 실행
//!
//! 항목 코드·제목·판정 기준은 Windows / macOS 가 동일하게 공유하므로
//! 서로 다른 OS 의 결과를 하나의 표로 취합할 수 있다.

use crate::config::{Policy, Software};
use crate::model::{CheckItem, Device, Report, Summary, Verdict};

pub mod macos;
pub mod windows;

#[derive(serde::Serialize, Clone)]
pub struct Diagnosis {
    pub device: Device,
    pub items: Vec<CheckItem>,
    /// 설치된 프로그램 이름 전체. 결과 파일에 실어 관리자가 취합할 때 다시 판정한다.
    pub installed_software: Vec<String>,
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
            "비인가 소프트웨어(상용 메신저·P2P·원격제어 등)가 설치되어 있지 않은 경우 양호 (최종 판정은 보안 담당자가 취합 시 최신 목록으로 수행)".into()),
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

/// 관리자용: 결과에 실린 설치 프로그램 목록을 **현재** 감시 목록으로 다시 판정한다 (PC-17).
/// 판정이 바뀌면 true.
pub fn rejudge_software(report: &mut Report, sw: &Software) -> bool {
    let (verdict, current) = software_verdict(&report.installed_software, sw);
    let Some(it) = report.items.iter_mut().find(|i| i.code == "PC-17") else { return false };
    let changed = it.result != verdict || it.current != current;
    it.result = verdict;
    it.result_label = verdict.label().into();
    it.current = current;
    it.remediation = if verdict == Verdict::Pass { String::new() } else { SOFTWARE_FIX.into() };
    report.summary = Summary::from_items(&report.items);
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejudge_uses_current_list() {
        let p = Policy::default();
        let names = vec!["Dropbox".to_string(), "KakaoTalk".to_string()];
        let diagnosis = Diagnosis {
            device: Device::default(),
            items: vec![software_item(&p, &names, &Software::default())],
            installed_software: names,
        };
        let mut r = Report::build("a", "a@example.com", "", diagnosis);
        assert_eq!(r.items[0].result, Verdict::Manual);

        // KakaoTalk 제외 → 양호
        let mut sw = Software::default();
        sw.watch_exclude = vec!["KakaoTalk".into()];
        assert!(rejudge_software(&mut r, &sw));
        assert_eq!((r.items[0].result, r.summary.pass, r.summary.manual), (Verdict::Pass, 1, 0));
        assert!(r.items[0].remediation.is_empty());

        // Dropbox 추가 → 다시 수동 확인
        sw.watch_add = vec!["dropbox".into()];
        assert!(rejudge_software(&mut r, &sw));
        assert_eq!(r.items[0].result, Verdict::Manual);
        assert!(r.items[0].current.contains("Dropbox") && !r.items[0].current.contains("KakaoTalk"));
    }
}
