//! 관리자용: 진단 결과(JSON) 수집 · 취합 · 보고서 생성

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use isms_pc_check::model::Report;
use age::pq::Identity;
use isms_pc_check::{collect, config, config::Config, crypto, report, storage, util, TOOL_VERSION};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "isms-admin", version, about = "ISMS-P 업무용 PC 보안 진단 (관리자)")]
struct Args {
    /// 설정 파일 경로 (기본: 실행 파일과 같은 폴더의 isms-pc-check.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// 결과 파일 암호화용 키 쌍 생성 (개인키는 이 PC 에 저장, 공개키는 클라이언트에 배포)
    Keygen,
    /// 임직원에게 제출받은 진단 결과(JSON 파일/폴더)를 결과 폴더로 가져오기
    Import {
        /// 가져올 JSON 파일 또는 폴더 (여러 개 지정 가능, 하위 폴더 포함)
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// 가져올 결과 폴더 (기본: 설정의 [output] dir)
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// S3 에 보관된 진단 결과를 로컬 결과 폴더로 내려받기 (복원/다른 관리자 PC)
    Pull {
        /// 저장할 폴더 (기본: 설정의 [output] dir)
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// 결과 폴더의 진단 결과(JSON)를 S3 에 보관
    Push {
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// 진단 결과를 취합해 보고서(summary.csv, items.csv, report.html) 생성
    Report {
        /// 진단 결과 JSON 폴더 (기본: 설정의 [output] dir)
        #[arg(long)]
        from: Option<PathBuf>,
        /// 로컬 폴더 대신 S3 에서 직접 읽기
        #[arg(long)]
        s3: bool,
        /// 보고서 저장 폴더 (기본: <결과 폴더>/_report)
        #[arg(long)]
        out: Option<PathBuf>,
        /// PC별 최신 1건이 아니라 모든 진단 이력을 포함
        #[arg(long)]
        all: bool,
    },
    /// 수집된 진단 결과 목록 보기
    List {
        #[arg(long)]
        from: Option<PathBuf>,
    },
}

fn main() {
    let args = Args::parse();
    let interactive = args.cmd.is_none();
    let result = match Config::load(args.config.as_deref()) {
        Ok((cfg, path)) => {
            if let Some(p) = &path {
                println!("설정 파일: {}", p.display());
            }
            match args.cmd {
                Some(cmd) => dispatch(&cfg, cmd),
                None => menu(&cfg),
            }
        }
        Err(e) => Err(e),
    };
    let code = match result {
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

fn dispatch(cfg: &Config, cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Keygen => keygen(),
        Cmd::Import { paths, to } => import(&paths, &cfg.output_dir(to.as_deref())),
        Cmd::Pull { to } => pull(cfg, &cfg.output_dir(to.as_deref())).map(|_| ()),
        Cmd::Push { from } => push(cfg, &cfg.output_dir(from.as_deref())),
        Cmd::Report { from, s3, out, all } => make_report(cfg, &cfg.output_dir(from.as_deref()), s3, out, all),
        Cmd::List { from } => list(cfg, &cfg.output_dir(from.as_deref())),
    }
}

/// 인자 없이 실행(더블클릭)했을 때의 메뉴
fn menu(cfg: &Config) -> Result<()> {
    println!("============================================================");
    println!("  ISMS-P 업무용 PC 보안 진단 - 관리자  v{TOOL_VERSION}");
    println!("============================================================");
    let dir = cfg.output_dir(None);
    loop {
        println!("\n  결과 폴더: {}", dir.display());
        println!("  1) 제출받은 진단 결과 가져오기 (파일/폴더)");
        println!("  2) 수집된 진단 결과 목록");
        println!("  3) 취합 보고서 생성 (CSV + HTML)");
        println!("  4) S3 에 보관 (결과 폴더 → S3)");
        println!("  5) S3 에서 내려받기 (S3 → 결과 폴더)");
        println!("  6) 암호화 키 만들기");
        println!("  0) 종료");
        let step = match util::prompt("  선택", None).as_str() {
            "1" => {
                let p = clean_path(&util::prompt("  가져올 파일 또는 폴더 경로 (창에 끌어다 놓아도 됩니다)", None));
                if p.is_empty() { Ok(()) } else { import(&[PathBuf::from(p)], &dir) }
            }
            "2" => list(cfg, &dir),
            "3" => make_report(cfg, &dir, false, None, false),
            "4" => push(cfg, &dir),
            "5" => pull(cfg, &dir).map(|_| ()),
            "6" => keygen(),
            "0" | "" => return Ok(()),
            _ => Ok(()),
        };
        if let Err(e) = step {
            eprintln!("  [오류] {e:#}");
        }
    }
}

/// 터미널에 끌어다 놓은 경로의 따옴표·이스케이프를 정리한다.
fn clean_path(raw: &str) -> String {
    let t = raw.trim();
    let t = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| t.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(t);
    if cfg!(windows) { t.to_string() } else { t.replace("\\ ", " ") }
}

/// 복호화 키 파일 위치: 실행 파일과 같은 폴더의 isms-admin.key
fn key_path() -> PathBuf {
    config::exe_dir().join(crypto::KEY_FILE)
}

fn key() -> Result<Option<Identity>> {
    crypto::load_identity(&key_path())
}

fn keygen() -> Result<()> {
    let path = key_path();
    let public = crypto::generate_key(&path)?;
    println!("개인키 저장: {}", path.display());
    println!("  ※ 이 파일을 잃으면 암호화된 결과를 복구할 수 없습니다. 안전한 곳에 백업하세요.");
    println!("\n공개키 (클라이언트 설정 [encryption] recipient 에 넣으세요):\n  {public}");
    Ok(())
}

fn import(paths: &[PathBuf], dir: &Path) -> Result<()> {
    let st = collect::import(paths, dir, key()?.as_ref())?;
    for line in &st.added {
        println!("  + {line}");
    }
    for line in &st.problems {
        eprintln!("  (건너뜀) {line}");
    }
    println!("가져오기 완료: 신규 {}건, 중복 {}건, 읽지 못함 {}건 → {}", st.new, st.duplicate, st.invalid, dir.display());
    Ok(())
}

fn s3(cfg: &Config) -> Result<storage::S3Store> {
    let store = storage::S3Store::new(&cfg.s3)?;
    println!("S3: {} (자격증명: {})", store.location(), store.cred_source);
    Ok(store)
}

fn pull(cfg: &Config, dir: &Path) -> Result<usize> {
    let (new, skipped) = collect::pull(&s3(cfg)?, dir)?;
    println!("내려받기 완료: 신규 {new}건, 기존 {skipped}건 → {}", dir.display());
    Ok(new)
}

fn push(cfg: &Config, dir: &Path) -> Result<()> {
    let store = s3(cfg)?;
    let (sent, skipped) = collect::push(&store, dir, key()?.as_ref())?;
    println!("올리기 완료: 신규 {sent}건, 기존 {skipped}건 → {}", store.location());
    Ok(())
}

fn load(cfg: &Config, dir: &Path, from_s3: bool) -> Result<Vec<Report>> {
    let id = key()?;
    if from_s3 {
        let store = s3(cfg)?;
        let mut out = Vec::new();
        for key in store.list()? {
            match storage::read_report(&store.get(&key)?, id.as_ref()) {
                Ok(r) => out.push(r),
                Err(e) => eprintln!("  (건너뜀) {key} - {e:#}"),
            }
        }
        Ok(out)
    } else {
        if !dir.is_dir() {
            bail!("결과 폴더가 없습니다: {}", dir.display());
        }
        Ok(storage::load_local(dir, id.as_ref())?.into_iter().map(|(_, r)| r).collect())
    }
}

fn make_report(cfg: &Config, dir: &Path, from_s3: bool, out: Option<PathBuf>, all: bool) -> Result<()> {
    let mut reports = load(cfg, dir, from_s3)?;
    // 결과에 실린 조회값을 현재 판정 기준으로 다시 판정한다
    for r in &mut reports {
        isms_pc_check::checks::rejudge(r, &cfg.policy, &cfg.software);
    }
    if reports.is_empty() {
        bail!("진단 결과(JSON)가 없습니다. 먼저 제출받은 결과를 가져오세요 (isms-admin import <파일/폴더>).");
    }
    let loaded = reports.len();
    let reports = if all { reports } else { report::latest_per_device(reports) };
    let out_dir = out.unwrap_or_else(|| dir.join("_report"));
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let w = report::write_all(&reports, &out_dir, &now, &report::basis(&cfg.policy, &cfg.software))?;
    let fail_pcs = reports.iter().filter(|r| r.summary.fail > 0).count();
    println!("진단 결과 {loaded}건 로드 → 보고 대상 {}건 (취약 항목 보유 PC {fail_pcs}대)", reports.len());
    println!("  PC별 요약  : {}", w.summary_csv.display());
    println!("  항목별 상세: {}", w.items_csv.display());
    println!("  보고서     : {}", w.html.display());
    Ok(())
}

fn list(cfg: &Config, dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        bail!("결과 폴더가 없습니다: {}", dir.display());
    }
    let mut reports = storage::load_local(dir, key()?.as_ref())?;
    for (_, r) in &mut reports {
        isms_pc_check::checks::rejudge(r, &cfg.policy, &cfg.software);
    }
    println!("{:<20} {:<10} {:<28} {:<18} {:<16} {:>4} {:>4} {:>4}", "진단일시", "사용자", "이메일", "호스트명", "IP", "양호", "취약", "수동");
    for (_, r) in &reports {
        println!(
            "{:<20} {:<10} {:<28} {:<18} {:<16} {:>4} {:>4} {:>4}",
            r.diagnosed_at.chars().take(19).collect::<String>().replace('T', " "),
            r.subject.user_name, r.subject.email, r.device.hostname, r.device.ip_address,
            r.summary.pass, r.summary.fail, r.summary.manual
        );
    }
    println!("총 {}건", reports.len());
    Ok(())
}
