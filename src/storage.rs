use crate::config;
use crate::crypto;
use crate::model::Report;
use age::pq::{Identity, Recipient};
use anyhow::{anyhow, bail, Context, Result};
use rusty_s3::actions::ListObjectsV2;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const SIGN_TTL: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// 로컬 저장
// ---------------------------------------------------------------------------

/// 저장할 바이트와 파일명을 만든다. 공개키가 있으면 암호화하고 확장자에 .age 를 붙인다.
pub fn encode(report: &Report, recipient: Option<&Recipient>) -> Result<(String, Vec<u8>)> {
    let json = serde_json::to_vec_pretty(report)?;
    match recipient {
        Some(r) => Ok((format!("{}{}", report.file_name(), crypto::ENC_EXT), crypto::encrypt(&json, r)?)),
        None => Ok((report.file_name(), json)),
    }
}

/// 진단 결과를 파일로 저장하고 (경로, 저장한 바이트)를 반환한다.
pub fn save_local(report: &Report, dir: &Path, recipient: Option<&Recipient>) -> Result<(PathBuf, Vec<u8>)> {
    let (name, bytes) = encode(report, recipient)?;
    let dir = match std::fs::create_dir_all(dir) {
        Ok(_) => dir.to_path_buf(),
        Err(_) => {
            // 실행 폴더에 쓸 수 없으면 (읽기 전용 매체 등) 홈 폴더로 대체
            let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
            let alt = PathBuf::from(home.ok_or_else(|| anyhow!("저장 폴더를 만들 수 없습니다: {}", dir.display()))?)
                .join("isms-pc-check-results");
            std::fs::create_dir_all(&alt)?;
            alt
        }
    };
    let path = dir.join(name);
    std::fs::write(&path, &bytes).with_context(|| format!("결과 파일 저장 실패: {}", path.display()))?;
    Ok((path, bytes))
}

/// 보고서를 보관하는 하위 경로 (<prefix>/_reports/<보고서 ID>/…). 결과 파일 목록에서는 제외한다.
pub const REPORTS_DIR: &str = "_reports";

/// 결과 파일 이름인지 (.json 또는 .json.age)
pub fn is_result_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".json") || n.ends_with(".json.age")
}

/// 읽지 못한 파일과 그 이유
#[derive(Debug, Clone, serde::Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// 폴더(하위 폴더 포함)의 진단 결과를 모두 읽는다. 암호화된 파일은 개인키로 복호화한다.
/// 읽지 못한 파일(형식 오류, 키 없음, 다른 키)은 건너뛰고 목록으로 돌려준다.
pub fn load_local_detailed(dir: &Path, key: Option<&Identity>) -> Result<(Vec<(PathBuf, Report)>, Vec<Skipped>)> {
    let (mut out, mut skipped) = (Vec::new(), Vec::new());
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).with_context(|| format!("폴더를 읽을 수 없습니다: {}", d.display()))?;
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                // 보고서 출력 폴더는 결과가 아니다
                if name != "_report" {
                    stack.push(p);
                }
            } else if is_result_name(&name) {
                match std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| read_report(&b, key)) {
                    Ok(r) => out.push((p, r)),
                    Err(e) => skipped.push(Skipped { path: p.display().to_string(), reason: format!("{e:#}") }),
                }
            }
        }
    }
    out.sort_by(|a, b| a.1.diagnosed_at.cmp(&b.1.diagnosed_at));
    Ok((out, skipped))
}

/// `load_local_detailed` 와 같지만 건너뛴 파일은 표준 오류로만 알린다.
pub fn load_local(dir: &Path, key: Option<&Identity>) -> Result<Vec<(PathBuf, Report)>> {
    let (out, skipped) = load_local_detailed(dir, key)?;
    for s in &skipped {
        eprintln!("  (건너뜀) {} - {}", s.path, s.reason);
    }
    Ok(out)
}

/// 평문 JSON 또는 암호화된 결과를 읽는다.
pub fn read_report(bytes: &[u8], key: Option<&Identity>) -> Result<Report> {
    if crypto::is_encrypted(bytes) {
        let key = key.ok_or_else(|| anyhow!("암호화된 결과입니다. 복호화 키(isms-admin.key)가 필요합니다"))?;
        let plain = crypto::decrypt(bytes, key)?;
        parse_report(&plain).ok_or_else(|| anyhow!("진단 결과 형식이 아닙니다"))
    } else {
        parse_report(bytes).ok_or_else(|| anyhow!("진단 결과 형식이 아닙니다"))
    }
}

pub fn parse_report(bytes: &[u8]) -> Option<Report> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    serde_json::from_slice(bytes).ok()
}

// ---------------------------------------------------------------------------
// S3
// ---------------------------------------------------------------------------

pub struct S3Store {
    bucket: Bucket,
    creds: Credentials,
    agent: ureq::Agent,
    prefix: String,
    pub cred_source: &'static str,
}

impl S3Store {
    pub fn new(cfg: &config::S3) -> Result<Self> {
        if cfg.bucket.trim().is_empty() {
            bail!("S3 버킷이 설정되지 않았습니다 ([s3] bucket)");
        }
        let (endpoint, style) = if cfg.endpoint.trim().is_empty() {
            (format!("https://s3.{}.amazonaws.com", cfg.region), UrlStyle::VirtualHost)
        } else {
            (cfg.endpoint.trim().to_string(), UrlStyle::Path)
        };
        let url = url::Url::parse(&endpoint).with_context(|| format!("S3 endpoint 형식 오류: {endpoint}"))?;
        let bucket = Bucket::new(url, style, cfg.bucket.trim().to_string(), cfg.region.clone())
            .map_err(|e| anyhow!("S3 버킷 설정 오류: {e}"))?;
        let (creds, cred_source) = resolve_credentials(cfg)?;
        let tls = native_tls::TlsConnector::new().context("TLS 초기화 실패")?;
        let agent = ureq::AgentBuilder::new()
            .tls_connector(Arc::new(tls))
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build();
        Ok(S3Store { bucket, creds, agent, prefix: cfg.prefix.trim_matches('/').to_string(), cred_source })
    }

    pub fn location(&self) -> String {
        format!("s3://{}/{}", self.bucket.name(), self.prefix)
    }

    /// 진단 결과의 객체 키: <prefix>/<YYYY>/<MM>/<파일명>. 암호화된 파일은 .age 가 붙는다.
    pub fn key_for(&self, report: &Report, encrypted: bool) -> String {
        let (y, m) = (report.diagnosed_at.get(0..4).unwrap_or("0000"), report.diagnosed_at.get(5..7).unwrap_or("00"));
        let tail = format!("{y}/{m}/{}{}", report.file_name(), if encrypted { crypto::ENC_EXT } else { "" });
        if self.prefix.is_empty() {
            tail
        } else {
            format!("{}/{}", self.prefix, tail)
        }
    }

    pub fn put(&self, key: &str, body: &[u8]) -> Result<()> {
        let url = self.bucket.put_object(Some(&self.creds), key).sign(SIGN_TTL);
        self.agent
            .put(url.as_str())
            .set("Content-Type", if crypto::is_encrypted(body) { "application/octet-stream" } else { "application/json; charset=utf-8" })
            .send_bytes(body)
            .map_err(http_err)?;
        Ok(())
    }

    pub fn get(&self, key: &str) -> Result<Vec<u8>> {
        let url = self.bucket.get_object(Some(&self.creds), key).sign(SIGN_TTL);
        let resp = self.agent.get(url.as_str()).call().map_err(http_err)?;
        let mut buf = Vec::new();
        resp.into_reader().take(32 * 1024 * 1024).read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// 접두어 아래의 모든 결과 객체 키 (.json, .json.age). 보고서 보관 경로(_reports/)는 제외한다.
    pub fn list(&self) -> Result<Vec<String>> {
        let reports = format!("{}/", self.sub_key(REPORTS_DIR));
        Ok(self.list_prefix(&self.sub_key(""))?.into_iter().filter(|k| is_result_name(k) && !k.starts_with(&reports)).collect())
    }

    /// 보관 경로 아래의 객체 키: <prefix>/<path>
    pub fn sub_key(&self, path: &str) -> String {
        match (self.prefix.is_empty(), path.is_empty()) {
            (true, _) => path.to_string(),
            (false, true) => self.prefix.clone(),
            (false, false) => format!("{}/{path}", self.prefix),
        }
    }

    /// `dir`(객체 키 기준 폴더) 아래의 모든 객체 키
    pub fn list_prefix(&self, dir: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut action = self.bucket.list_objects_v2(Some(&self.creds));
            if !dir.is_empty() {
                action.with_prefix(format!("{}/", dir.trim_end_matches('/')));
            }
            if let Some(t) = &token {
                action.with_continuation_token(t.clone());
            }
            let url = action.sign(SIGN_TTL);
            let body = self.agent.get(url.as_str()).call().map_err(http_err)?.into_string()?;
            let parsed = ListObjectsV2::parse_response(&body).map_err(|e| anyhow!("S3 목록 응답 해석 실패: {e}"))?;
            keys.extend(parsed.contents.into_iter().map(|c| c.key));
            match parsed.next_continuation_token {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        keys.sort();
        Ok(keys)
    }
}

fn http_err(e: ureq::Error) -> anyhow::Error {
    match e {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            let pick = |tag: &str| {
                let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
                body.find(&open)
                    .and_then(|s| body[s + open.len()..].find(&close).map(|e| body[s + open.len()..s + open.len() + e].to_string()))
            };
            let detail = match (pick("Code"), pick("Message")) {
                (Some(c), Some(m)) => format!("{c}: {m}"),
                _ => body.chars().take(200).collect(),
            };
            anyhow!("S3 요청 실패 (HTTP {code}) {detail}")
        }
        other => anyhow!("S3 연결 실패: {other}"),
    }
}

/// 자격증명 탐색 순서: 환경변수 → 설정 파일 → ~/.aws/credentials
fn resolve_credentials(cfg: &config::S3) -> Result<(Credentials, &'static str)> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    if let (Some(k), Some(s)) = (env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY")) {
        let c = match env("AWS_SESSION_TOKEN") {
            Some(t) => Credentials::new_with_token(k, s, t),
            None => Credentials::new(k, s),
        };
        return Ok((c, "환경변수"));
    }
    if !cfg.access_key_id.trim().is_empty() && !cfg.secret_access_key.trim().is_empty() {
        return Ok((Credentials::new(cfg.access_key_id.trim(), cfg.secret_access_key.trim()), "설정 파일"));
    }
    let profile = if !cfg.profile.trim().is_empty() {
        cfg.profile.trim().to_string()
    } else {
        env("AWS_PROFILE").unwrap_or_else(|| "default".into())
    };
    if let Some(c) = read_aws_credentials_file(&profile) {
        return Ok((c, "~/.aws/credentials"));
    }
    bail!(
        "AWS 자격증명을 찾을 수 없습니다. 환경변수(AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY), \
         설정 파일 [s3], 또는 ~/.aws/credentials [{profile}] 중 하나를 준비하세요."
    )
}

fn read_aws_credentials_file(profile: &str) -> Option<Credentials> {
    let path = match std::env::var_os("AWS_SHARED_CREDENTIALS_FILE") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?)
            .join(".aws")
            .join("credentials"),
    };
    let text = std::fs::read_to_string(path).ok()?;
    let (mut in_section, mut key, mut secret, mut token) = (false, None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].trim() == profile;
        } else if in_section {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().to_string();
                match k.trim() {
                    "aws_access_key_id" => key = Some(v),
                    "aws_secret_access_key" => secret = Some(v),
                    "aws_session_token" => token = Some(v),
                    _ => {}
                }
            }
        }
    }
    match (key, secret, token) {
        (Some(k), Some(s), Some(t)) => Some(Credentials::new_with_token(k, s, t)),
        (Some(k), Some(s), None) => Some(Credentials::new(k, s)),
        _ => None,
    }
}
