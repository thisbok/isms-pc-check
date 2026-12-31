//! 관리자용 취합 보고서: summary.csv / items.csv / report.html

use crate::config::{Policy, Software};
use crate::model::{Report, Verdict};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// 같은 PC(이메일 + 호스트명)의 결과가 여러 건이면 최신 1건만 남긴다.
pub fn latest_per_device(mut reports: Vec<Report>) -> Vec<Report> {
    reports.sort_by(|a, b| a.diagnosed_at.cmp(&b.diagnosed_at));
    let mut map: BTreeMap<(String, String), Report> = BTreeMap::new();
    for r in reports {
        map.insert((r.subject.email.to_lowercase(), r.device.hostname.to_lowercase()), r);
    }
    let mut out: Vec<Report> = map.into_values().collect();
    out.sort_by(|a, b| a.subject.user_name.cmp(&b.subject.user_name).then(a.device.hostname.cmp(&b.device.hostname)));
    out
}

pub struct Written {
    pub summary_csv: PathBuf,
    pub items_csv: PathBuf,
    pub html: PathBuf,
}

/// 보고서에 남기는 판정 기준. 결과는 조회값을 이 기준으로 판정한 것이다.
pub fn basis(p: &Policy, sw: &Software) -> String {
    let list = |v: &[String]| if v.is_empty() { "없음".to_string() } else { v.join(", ") };
    format!(
        "패스워드 최대 사용 {}일 · 최소 길이 {}자 · 계정 잠금 {}회 · 화면 잠금 {}분 · 보안패치 {}일 이내 · macOS {} 이상 · 기본 공유 점검 {} · 비인가 소프트웨어 감시 {}개 (기본 목록에 추가: {} / 제외: {}) · 내규 추가 항목 {}{}",
        p.max_password_age_days, p.min_password_length, p.lockout_threshold, p.screen_lock_seconds / 60, p.patch_max_age_days,
        p.min_macos_major, if p.check_default_shares { "함" } else { "안 함" },
        sw.effective_keywords().len(), list(&sw.watch_add), list(&sw.watch_exclude),
        if p.internal_checks { "포함" } else { "제외" },
        if p.internal_checks {
            let versions: Vec<String> = sw.min_versions.iter().map(|(k, v)| format!("{k} {v} 이상")).collect();
            format!(" (필수 프로그램: {} / 최소 버전: {})", list(&sw.required_keywords), list(&versions))
        } else {
            String::new()
        }
    )
}

/// `basis` 는 판정에 쓴 기준 설명 (`basis()`), 보고서 머리에 기록한다.
pub fn write_all(reports: &[Report], out_dir: &Path, generated_at: &str, basis: &str) -> Result<Written> {
    std::fs::create_dir_all(out_dir).with_context(|| format!("폴더 생성 실패: {}", out_dir.display()))?;
    let w = Written {
        summary_csv: out_dir.join("summary.csv"),
        items_csv: out_dir.join("items.csv"),
        html: out_dir.join("report.html"),
    };
    std::fs::write(&w.summary_csv, summary_csv(reports))?;
    std::fs::write(&w.items_csv, items_csv(reports))?;
    std::fs::write(&w.html, html(reports, generated_at, basis))?;
    Ok(w)
}

// ---------------------------------------------------------------------------
// CSV (엑셀에서 한글이 깨지지 않도록 UTF-8 BOM + CRLF)
// ---------------------------------------------------------------------------

fn csv_row(out: &mut String, cols: &[String]) {
    let cells: Vec<String> = cols
        .iter()
        .map(|c| {
            // 수식 주입 방지: =, +, -, @ 로 시작하는 값은 문자열로 고정
            let c = if c.starts_with(['=', '+', '-', '@']) { format!("'{c}") } else { c.clone() };
            format!("\"{}\"", c.replace('"', "\"\"").replace("\r\n", "\n"))
        })
        .collect();
    out.push_str(&cells.join(","));
    out.push_str("\r\n");
}

fn dt(r: &Report) -> String {
    r.diagnosed_at.chars().take(19).collect::<String>().replace('T', " ")
}

fn os_label(r: &Report) -> String {
    format!("{} {}", r.device.os_name, r.device.os_version)
}

/// 조치 이력 요약: "PC-09 취약→양호 PC-06 취약→취약"
fn fix_log(r: &Report) -> String {
    r.remediations.iter().map(|f| format!("{} {}→{}", f.code, f.before.label(), f.after.label())).collect::<Vec<_>>().join(" ")
}

fn summary_csv(reports: &[Report]) -> String {
    let mut out = String::from("\u{feff}");
    let head = ["진단일시", "사용자", "이메일", "호스트명", "OS", "OS빌드", "IP", "MAC", "시리얼번호", "모델", "로그인계정",
        "관리자권한실행", "양호", "취약", "수동", "해당없음", "점수", "취약항목", "수동확인항목", "조치이력", "보고서ID"];
    csv_row(&mut out, &head.map(String::from));
    for r in reports {
        let codes = |v: Verdict| r.items.iter().filter(|i| i.result == v).map(|i| i.code.as_str()).collect::<Vec<_>>().join(" ");
        csv_row(&mut out, &[
            dt(r), r.subject.user_name.clone(), r.subject.email.clone(), r.device.hostname.clone(), os_label(r),
            r.device.os_build.clone(), r.device.ip_address.clone(), r.device.mac_address.clone(), r.device.serial_number.clone(),
            r.device.model.clone(), r.device.login_account.clone(), if r.device.elevated { "Y" } else { "N" }.into(),
            r.summary.pass.to_string(), r.summary.fail.to_string(), r.summary.manual.to_string(), r.summary.na.to_string(),
            format!("{:.1}", r.summary.score), codes(Verdict::Fail), codes(Verdict::Manual), fix_log(r), r.report_id.clone(),
        ]);
    }
    out
}

fn items_csv(reports: &[Report]) -> String {
    let mut out = String::from("\u{feff}");
    let head = ["진단일시", "사용자", "이메일", "호스트명", "IP", "OS", "항목코드", "KISA코드", "분류", "점검항목", "ISMS-P", "결과", "현황", "판정기준", "조치방법"];
    csv_row(&mut out, &head.map(String::from));
    for r in reports {
        for i in &r.items {
            csv_row(&mut out, &[
                dt(r), r.subject.user_name.clone(), r.subject.email.clone(), r.device.hostname.clone(), r.device.ip_address.clone(),
                os_label(r), i.code.clone(), i.kisa.clone(), i.category.clone(), i.title.clone(), i.isms_p.clone(), i.result.label().into(),
                i.current.clone(), i.criteria.clone(), i.remediation.clone(),
            ]);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn badge(v: Verdict) -> String {
    let cls = match v {
        Verdict::Pass => "pass",
        Verdict::Fail => "fail",
        Verdict::Manual => "manual",
        Verdict::Na => "na",
    };
    format!("<span class=\"b {cls}\">{}</span>", v.label())
}

const STYLE: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2330;--sub:#5b6676;--line:#e2e6ec;--pass:#1a7f4b;--passbg:#e3f4ea;--fail:#b3261e;--failbg:#fbe6e4;--man:#8a5a00;--manbg:#fdf0d3;--na:#5b6676;--nabg:#eceff3}
@media(prefers-color-scheme:dark){:root{--bg:#14181f;--card:#1c222c;--ink:#e6eaf0;--sub:#9aa5b4;--line:#2c3440;--pass:#6fd39b;--passbg:#173626;--fail:#ff8f86;--failbg:#44201d;--man:#f0c060;--manbg:#3d3010;--na:#9aa5b4;--nabg:#2a313c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,"Segoe UI","Malgun Gothic","Apple SD Gothic Neo",sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:34px 0 10px}
.meta{color:var(--sub);font-size:13px}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:18px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.tile .k{color:var(--sub);font-size:12px}.tile .v{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}
.wrap{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
td:first-child{white-space:nowrap}th{font-size:12px;color:var(--sub);font-weight:600;white-space:nowrap}tr:last-child td{border-bottom:0}td.num{text-align:right;font-variant-numeric:tabular-nums}
.b{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.pass{color:var(--pass);background:var(--passbg)}.fail{color:var(--fail);background:var(--failbg)}.manual{color:var(--man);background:var(--manbg)}.na{color:var(--na);background:var(--nabg)}
.bar{height:8px;border-radius:4px;background:var(--passbg);min-width:120px;overflow:hidden}.bar i{display:block;height:100%;background:var(--fail)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0}summary{cursor:pointer;padding:10px 14px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
summary .who{font-weight:600}summary .sub{color:var(--sub);font-size:13px}details .wrap{border:0;border-top:1px solid var(--line);border-radius:0}
pre{margin:0;white-space:pre-wrap;word-break:break-word;font:12.5px/1.5 ui-monospace,Consolas,"D2Coding",monospace}.fix{color:var(--sub);font-size:12.5px;margin-top:4px}
@media print{details{break-inside:avoid}body{background:#fff}}
"#;

fn html(reports: &[Report], generated_at: &str, basis: &str) -> String {
    let total = reports.len();
    let with_fail = reports.iter().filter(|r| r.summary.fail > 0).count();
    let fails: usize = reports.iter().map(|r| r.summary.fail).sum();
    let manuals: usize = reports.iter().map(|r| r.summary.manual).sum();
    let avg = if total == 0 { 0.0 } else { reports.iter().map(|r| r.summary.score).sum::<f64>() / total as f64 };
    let win = reports.iter().filter(|r| r.device.os_family == "windows").count();

    let mut h = String::new();
    h.push_str("<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str("<title>업무용 PC 보안 진단 결과 보고서</title><style>");
    h.push_str(STYLE);
    h.push_str("</style></head><body><main>");
    h.push_str("<h1>업무용 PC 보안 진단 결과 보고서</h1>");
    h.push_str(&format!(
        "<div class=\"meta\">생성 일시 {} · 대상 {}대 (Windows {} / macOS {}) · PC별 최신 진단 결과 기준</div>",
        esc(generated_at), total, win, total - win
    ));
    h.push_str(&format!(
        "<div class=\"meta\">판정: 각 PC 가 제출한 조회값을 생성 일시의 아래 기준으로 판정 (기준일은 PC별 진단 일시)<br>판정 기준: {}</div>",
        esc(basis)
    ));

    h.push_str("<div class=\"tiles\">");
    for (k, v) in [
        ("진단 PC", format!("{total}대")),
        ("취약 항목 보유 PC", format!("{with_fail}대")),
        ("취약 항목 합계", format!("{fails}건")),
        ("수동 확인 필요", format!("{manuals}건")),
        ("평균 점수", format!("{avg:.1}")),
    ] {
        h.push_str(&format!("<div class=\"tile\"><div class=\"k\">{k}</div><div class=\"v\">{v}</div></div>"));
    }
    h.push_str("</div>");

    // ---- 항목별 현황 ----
    struct Agg { category: String, title: String, isms: String, kisa: String, pass: usize, fail: usize, manual: usize, na: usize }
    let mut by_code: BTreeMap<String, Agg> = BTreeMap::new();
    for r in reports {
        for i in &r.items {
            let a = by_code.entry(i.code.clone()).or_insert_with(|| Agg {
                category: i.category.clone(), title: i.title.clone(), isms: i.isms_p.clone(), kisa: i.kisa.clone(), pass: 0, fail: 0, manual: 0, na: 0,
            });
            match i.result {
                Verdict::Pass => a.pass += 1,
                Verdict::Fail => a.fail += 1,
                Verdict::Manual => a.manual += 1,
                Verdict::Na => a.na += 1,
            }
        }
    }
    h.push_str("<h2>항목별 현황</h2><div class=\"wrap\"><table><thead><tr><th>코드</th><th>KISA</th><th>분류</th><th>점검 항목</th><th>ISMS-P</th><th>양호</th><th>취약</th><th>수동</th><th>해당없음</th><th>취약 비율</th></tr></thead><tbody>");
    for (code, a) in &by_code {
        let judged = a.pass + a.fail;
        let pct = if judged == 0 { 0.0 } else { a.fail as f64 / judged as f64 * 100.0 };
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td><div class=\"bar\" title=\"{pct:.0}%\"><i style=\"width:{pct:.0}%\"></i></div></td></tr>",
            esc(code), esc(&a.kisa), esc(&a.category), esc(&a.title), esc(&a.isms), a.pass, a.fail, a.manual, a.na
        ));
    }
    h.push_str("</tbody></table></div>");

    // ---- PC별 요약 ----
    h.push_str("<h2>PC별 요약</h2><div class=\"wrap\"><table><thead><tr><th>사용자</th><th>이메일</th><th>호스트명</th><th>IP</th><th>OS</th><th>진단 일시</th><th>양호</th><th>취약</th><th>수동</th><th>점수</th><th>취약 항목</th></tr></thead><tbody>");
    for r in reports {
        let codes: Vec<&str> = r.items.iter().filter(|i| i.result == Verdict::Fail).map(|i| i.code.as_str()).collect();
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{:.1}</td><td>{}</td></tr>",
            esc(&r.subject.user_name), esc(&r.subject.email), esc(&r.device.hostname), esc(&r.device.ip_address),
            esc(&os_label(r)), esc(&dt(r)), r.summary.pass, r.summary.fail, r.summary.manual, r.summary.score, esc(&codes.join(", "))
        ));
    }
    h.push_str("</tbody></table></div>");

    // ---- PC별 상세 ----
    h.push_str("<h2>PC별 상세 (클릭하여 펼치기)</h2>");
    for r in reports {
        h.push_str(&format!(
            "<details><summary><span class=\"who\">{} · {}</span><span class=\"sub\">{} · {} · {}</span>{}{}</summary>",
            esc(&r.subject.user_name), esc(&r.device.hostname), esc(&r.device.ip_address), esc(&os_label(r)), esc(&dt(r)),
            if r.summary.fail > 0 { format!("<span class=\"b fail\">취약 {}</span>", r.summary.fail) } else { "<span class=\"b pass\">취약 없음</span>".into() },
            if r.summary.manual > 0 { format!("<span class=\"b manual\">수동 {}</span>", r.summary.manual) } else { String::new() }
        ));
        h.push_str(&format!(
            "<div class=\"wrap\"><table><tbody><tr><th>이메일</th><td>{}</td><th>로그인 계정</th><td>{}</td><th>MAC</th><td>{}</td></tr><tr><th>모델</th><td>{}</td><th>시리얼번호</th><td>{}</td><th>관리자 권한 실행</th><td>{}</td></tr><tr><th>조치 이력</th><td colspan=\"5\">{}</td></tr></tbody></table></div>",
            esc(&r.subject.email), esc(&r.device.login_account), esc(&r.device.mac_address), esc(&r.device.model),
            esc(&r.device.serial_number), if r.device.elevated { "예" } else { "아니오" },
            if r.remediations.is_empty() { "없음".to_string() } else { esc(&fix_log(r)) }
        ));
        h.push_str("<div class=\"wrap\"><table><thead><tr><th>코드</th><th>점검 항목</th><th>결과</th><th>현황 / 조치 방법</th></tr></thead><tbody>");
        for i in &r.items {
            let fix = if i.remediation.is_empty() { String::new() } else { format!("<div class=\"fix\">조치: {}</div>", esc(&i.remediation)) };
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre>{}</td></tr>",
                esc(&i.code), esc(&i.title), badge(i.result), esc(&i.current), fix
            ));
        }
        h.push_str("</tbody></table></div></details>");
    }
    h.push_str("</main></body></html>");
    h
}
