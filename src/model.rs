use serde::{Deserialize, Serialize};

/// 항목별 판정 결과
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    /// 양호
    Pass,
    /// 취약
    Fail,
    /// 수동 확인 필요
    Manual,
    /// 해당 없음
    Na,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Pass => "양호",
            Verdict::Fail => "취약",
            Verdict::Manual => "수동",
            Verdict::Na => "해당없음",
        }
    }
}

/// 진단 항목 1건
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CheckItem {
    /// 항목 코드 (PC-01 ~). Windows / macOS 공통
    pub code: String,
    pub category: String,
    pub title: String,
    /// 관련 ISMS-P 인증기준 번호
    pub isms_p: String,
    /// 대응하는 KISA 주요정보통신기반시설 상세가이드(2026) PC 분야 항목 코드. 없으면 "-"
    #[serde(default)]
    pub kisa: String,
    /// 양호 판정 기준
    pub criteria: String,
    pub result: Verdict,
    /// 판정 결과 한글 표기 (양호/취약/수동/해당없음)
    pub result_label: String,
    /// 현황 (진단 시점의 실제 설정값 = 증적)
    pub current: String,
    /// 조치 방법
    pub remediation: String,
}

/// 진단 대상자 (입력값)
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Subject {
    pub user_name: String,
    pub email: String,
}

/// 진단 대상 PC
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Device {
    pub hostname: String,
    /// "windows" | "macos"
    pub os_family: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    /// 진단 시점 로그인 계정
    pub login_account: String,
    /// 확정 IP (자동 탐지 후 사용자가 확인/수정한 값)
    pub ip_address: String,
    /// PC에서 탐지된 전체 IP 목록
    pub ip_candidates: Vec<String>,
    pub mac_address: String,
    pub serial_number: String,
    pub model: String,
    /// 관리자 권한으로 실행했는지 여부
    pub elevated: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Summary {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub manual: usize,
    pub na: usize,
    /// 양호 / (양호 + 취약) * 100
    pub score: f64,
}

impl Summary {
    pub fn from_items(items: &[CheckItem]) -> Self {
        let count = |v: Verdict| items.iter().filter(|i| i.result == v).count();
        let (pass, fail) = (count(Verdict::Pass), count(Verdict::Fail));
        let score = if pass + fail == 0 {
            0.0
        } else {
            (pass as f64 / (pass + fail) as f64 * 1000.0).round() / 10.0
        };
        Summary {
            total: items.len(),
            pass,
            fail,
            manual: count(Verdict::Manual),
            na: count(Verdict::Na),
            score,
        }
    }
}

/// 진단 결과 1건 (= JSON 파일 1개)
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Report {
    pub schema_version: String,
    pub tool_version: String,
    pub report_id: String,
    /// 진단 일시 (RFC 3339, 로컬 타임존)
    pub diagnosed_at: String,
    pub subject: Subject,
    pub device: Device,
    pub summary: Summary,
    pub items: Vec<CheckItem>,
    /// 진단 시점의 조회값 원본 (OS 별 형식). 관리자가 취합할 때 이 값을 현재 판정 기준으로 다시 판정한다.
    /// `items` 는 진단 당시 클라이언트가 판정한 값이다. 조회값을 싣지 않던 이전 형식(1.0)의 결과에는 없다.
    #[serde(default)]
    pub facts: serde_json::Value,
    /// 이 프로그램으로 수행한 조치 이력 (없으면 생략). items 는 조치 후 재진단 결과이다.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediations: Vec<crate::remediate::RemediationRecord>,
}

impl Report {
    /// 진단 결과와 입력값(이름·이메일·확정 IP)으로 보고서를 만든다.
    pub fn build(user_name: &str, email: &str, ip: &str, diagnosis: crate::checks::Diagnosis) -> Self {
        let crate::checks::Diagnosis { mut device, items, facts } = diagnosis;
        let now = chrono::Local::now();
        if !ip.trim().is_empty() {
            device.ip_address = ip.trim().to_string();
        }
        Report {
            schema_version: crate::SCHEMA_VERSION.into(),
            tool_version: crate::TOOL_VERSION.into(),
            report_id: format!("{}-{}", now.format("%Y%m%d%H%M%S"), sanitize(&device.hostname)),
            diagnosed_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
            subject: Subject { user_name: user_name.trim().into(), email: email.trim().into() },
            summary: Summary::from_items(&items),
            device,
            items,
            facts,
            remediations: Vec::new(),
        }
    }

    /// 저장 파일명: PC_Result_<일시>_<호스트명>_<사용자>.json
    pub fn file_name(&self) -> String {
        let ts: String = self
            .diagnosed_at
            .chars()
            .take(19)
            .filter(|c| c.is_ascii_digit() || *c == 'T')
            .map(|c| if c == 'T' { '-' } else { c })
            .collect();
        format!(
            "PC_Result_{}_{}_{}.json",
            ts,
            sanitize(&self.device.hostname),
            sanitize(&self.subject.user_name)
        )
    }
}

/// 파일명/S3 키에 안전한 문자만 남긴다 (한글 허용).
pub fn sanitize(s: &str) -> String {
    let out: String = s
        .trim()
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
        .collect();
    if out.is_empty() {
        "unknown".into()
    } else {
        out
    }
}
