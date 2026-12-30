//! 클라이언트용: 임직원 PC 에서 실행 → 진단 → JSON 저장(로컬)
//!
//! 결과 취합(수집·S3 보관·보고서)은 관리자용(isms-admin)이 담당한다.
//! 클라이언트는 어떤 자격증명도 갖지 않으며 외부로 전송하지 않는다.

use anyhow::Result;
use clap::Parser;
use isms_pc_check::model::{Report, Verdict};
use isms_pc_check::remediate::{self, Elevation};
use isms_pc_check::{checks, config::Config, storage, util, TOOL_VERSION};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "isms-client", version, about = "ISMS-P 업무용 PC 보안 진단 (클라이언트)")]
struct Args {
    /// 사용자 이름 (생략 시 입력받음)
    #[arg(long)]
    name: Option<String>,
    /// 사용자 이메일 (생략 시 입력받음)
    #[arg(long)]
    email: Option<String>,
    /// 진단 PC 의 IP (생략 시 자동 탐지 후 확인받음)
    #[arg(long)]
    ip: Option<String>,
    /// 결과 JSON 저장 폴더
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// 설정 파일 경로 (기본: 실행 파일과 같은 폴더의 isms-pc-check.toml)
    #[arg(long)]
    config: Option<PathBuf>,
    /// 진단 후 취약 항목을 조치 (설정을 변경함. 관리자 암호 필요)
    #[arg(long)]
    fix: bool,
    /// 질문 없이 실행 (--name, --email 필수, 종료 시 대기하지 않음)
    #[arg(long, short = 'y')]
    yes: bool,
}

fn main() {
    let args = Args::parse();
    let interactive = !args.yes;
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("\n[오류] {e:#}");
            1
        }
    };
    if interactive {
        util::pause();
    }
    std::process::exit(code);
}

fn run(args: &Args) -> Result<()> {
    println!("============================================================");
    println!("  ISMS-P 업무용 PC 보안 진단  v{TOOL_VERSION}");
    println!("  ※ 설정을 조회만 하며, PC 설정을 변경하지 않습니다.");
    println!("============================================================\n");

    let (cfg, cfg_path) = Config::load_client(args.config.as_deref())?;
    if let Some(p) = &cfg_path {
        println!("설정 파일: {}", p.display());
    }

    // ---- 1. 진단 대상자 정보 입력 ---------------------------------------
    println!("[1/4] 진단 대상자 정보");
    let name = match &args.name {
        Some(n) if !n.trim().is_empty() => n.trim().to_string(),
        _ if args.yes => anyhow::bail!("--yes 사용 시 --name 이 필요합니다"),
        _ => util::prompt_valid("  사용자 이름", None, |v| !v.trim().is_empty(), "이름을 입력해 주세요.")
            .ok_or_else(|| anyhow::anyhow!("사용자 이름이 입력되지 않았습니다"))?,
    };
    let email = match &args.email {
        Some(e) if util::valid_email(e.trim()) => e.trim().to_string(),
        Some(e) => anyhow::bail!("이메일 형식이 올바르지 않습니다: {e}"),
        None if args.yes => anyhow::bail!("--yes 사용 시 --email 이 필요합니다"),
        None => util::prompt_valid("  이메일", None, util::valid_email, "이메일 형식이 올바르지 않습니다. (예: hong@example.com)")
            .ok_or_else(|| anyhow::anyhow!("이메일이 입력되지 않았습니다"))?,
    };

    // ---- 2. 진단 --------------------------------------------------------
    println!("\n[2/4] PC 보안 설정 진단 중... (수 초 ~ 1분)");
    let mut diag = checks::run(&cfg.policy, &cfg.software)?;
    let mut remediations = Vec::new();
    if args.fix {
        remediations = fix(args, &cfg, &mut diag)?;
    }
    let mut device = diag.device;

    // ---- 3. IP 확인 -----------------------------------------------------
    println!("\n[3/4] 진단 PC IP 확인");
    if device.ip_candidates.len() > 1 {
        println!("  탐지된 IP: {}", device.ip_candidates.join(", "));
    }
    device.ip_address = match &args.ip {
        Some(ip) if util::valid_ip(ip.trim()) => ip.trim().to_string(),
        Some(ip) => anyhow::bail!("IP 형식이 올바르지 않습니다: {ip}"),
        None if args.yes => device.ip_address.clone(),
        None => util::prompt_valid(
            "  IP 주소 (맞으면 Enter, 다르면 직접 입력)",
            Some(&device.ip_address),
            util::valid_ip,
            "IP 형식이 올바르지 않습니다. (예: 192.168.0.10)",
        )
        .unwrap_or_else(|| device.ip_address.clone()),
    };

    let ip = device.ip_address.clone();
    let diag = checks::Diagnosis { device, ..diag };
    let mut report = Report::build(&name, &email, &ip, diag);
    report.remediations = remediations;
    print_result(&report);

    // ---- 4. 저장 --------------------------------------------------------
    println!("\n[4/4] 결과 저장");
    let recipient = cfg.recipient()?;
    let (path, _) = storage::save_local(&report, &cfg.output_dir(args.out_dir.as_deref()), recipient.as_ref())?;
    println!("  저장 완료: {}", path.display());
    if recipient.is_some() {
        println!("  (암호화됨: 보안 담당자의 키로만 열 수 있습니다)");
    } else {
        println!("  ※ 암호화 공개키가 설정되지 않아 평문으로 저장했습니다. 전달·보관에 주의하세요.");
    }
    println!("  → 이 파일을 보안 담당자에게 제출해 주세요.");

    Ok(())
}

/// 자동 조치 가능한 항목을 보여 주고, 고른 항목을 조치한 뒤 재진단한다.
fn fix(args: &Args, cfg: &Config, diag: &mut checks::Diagnosis) -> Result<Vec<remediate::RemediationRecord>> {
    let plan = remediate::plan(&diag.device.os_family, &diag.items, &cfg.policy);
    let auto: Vec<_> = plan.iter().filter(|a| a.auto).cloned().collect();
    println!("\n[조치] 자동 조치 가능 {}건 / 직접 조치 필요 {}건", auto.len(), plan.len() - auto.len());
    for a in plan.iter().filter(|a| !a.auto) {
        println!("  (직접) {} {} - {}", a.codes.join(","), a.title, a.detail);
    }
    if auto.is_empty() {
        return Ok(vec![]);
    }
    for (n, a) in auto.iter().enumerate() {
        println!("  {}) {} {} - {}{}", n + 1, a.codes.join(","), a.title, a.detail, if a.default_selected { "" } else { "  [기본 제외]" });
        if !a.warning.is_empty() {
            println!("       ※ {}", a.warning);
        }
    }
    let chosen: Vec<_> = if args.yes {
        auto.iter().filter(|a| a.default_selected).cloned().collect()
    } else {
        let ans = util::prompt("  조치할 번호 (쉼표로 구분, a=기본 항목 전체, Enter=건너뜀)", None);
        match ans.trim() {
            "" => vec![],
            "a" | "A" => auto.iter().filter(|a| a.default_selected).cloned().collect(),
            list => list.split(',').filter_map(|t| t.trim().parse::<usize>().ok()).filter_map(|n| auto.get(n.wrapping_sub(1)).cloned()).collect(),
        }
    };
    if chosen.is_empty() {
        println!("  조치를 건너뜁니다.");
        return Ok(vec![]);
    }
    let ids: Vec<String> = chosen.iter().map(|a| a.id.clone()).collect();
    println!("  조치 실행: {}", ids.join(", "));
    remediate::apply(&ids, &cfg.policy, &cfg.software.unnecessary_services, &diag.device, Elevation::Terminal)?;
    println!("  조치 후 재진단 중...");
    let after = checks::run(&cfg.policy, &cfg.software)?;
    let recs = remediate::records(&chosen, &diag.items, &after.items);
    for r in &recs {
        println!("  {} {} : {} → {}", r.code, r.title, r.before.label(), r.after.label());
    }
    *diag = after;
    Ok(recs)
}

fn print_result(r: &Report) {
    let d = &r.device;
    println!("\n------------------------------------------------------------");
    println!("  사용자   : {} <{}>", r.subject.user_name, r.subject.email);
    println!("  PC       : {} ({} {})", d.hostname, d.os_name, d.os_version);
    println!("  IP / MAC : {} / {}", d.ip_address, d.mac_address);
    println!("  로그인   : {}{}", d.login_account, if d.elevated { " (관리자 권한 실행)" } else { "" });
    println!("------------------------------------------------------------");
    for i in &r.items {
        let mark = match i.result {
            Verdict::Pass => "[양호]",
            Verdict::Fail => "[취약]",
            Verdict::Manual => "[수동]",
            Verdict::Na => "[해당없음]",
        };
        println!("  {} {:<10} {}", i.code, mark, i.title);
        if i.result == Verdict::Fail {
            for line in i.current.lines() {
                println!("           · {line}");
            }
            println!("           → 조치: {}", i.remediation);
        }
    }
    let s = &r.summary;
    println!("------------------------------------------------------------");
    println!("  양호 {} / 취약 {} / 수동 {} / 해당없음 {}   (점수 {:.1})", s.pass, s.fail, s.manual, s.na, s.score);
    #[cfg(target_os = "windows")]
    if !d.elevated {
        println!("  ※ 일부 항목은 관리자 권한이 필요합니다. '관리자 권한으로 실행' 하면 더 정확합니다.");
    }
}
