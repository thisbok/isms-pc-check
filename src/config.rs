use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "isms-pc-check.toml";

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Config {
    pub output: Output,
    pub s3: S3,
    pub policy: Policy,
    pub software: Software,
    pub encryption: Encryption,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Encryption {
    /// 결과 파일을 암호화할 공개키 (age1pq...). 관리자가 만든 키의 공개키를 넣는다.
    /// 비어 있으면 실행 파일에 내장된 공개키를, 그것도 없으면 평문으로 저장한다.
    pub recipient: String,
}

impl Config {
    /// 암호화에 쓸 공개키: 설정 파일 → 빌드 시 내장값 → 없음(평문)
    pub fn recipient(&self) -> anyhow::Result<Option<age::pq::Recipient>> {
        let key = match self.encryption.recipient.trim() {
            "" => crate::crypto::BUILTIN_RECIPIENT.unwrap_or("").trim(),
            k => k,
        };
        if key.is_empty() { Ok(None) } else { crate::crypto::parse_recipient(key).map(Some) }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Output {
    /// 결과 JSON 저장 폴더 (상대 경로는 실행 파일 위치 기준)
    pub dir: String,
}

impl Default for Output {
    fn default() -> Self {
        Output { dir: "results".into() }
    }
}

/// 관리자용(isms-admin) 전용. 클라이언트는 S3 에 접근하지 않는다.
#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct S3 {
    pub bucket: String,
    pub region: String,
    /// 객체 키 접두어 (예: pc-check)
    pub prefix: String,
    /// S3 호환 스토리지 사용 시에만 지정 (예: https://minio.example.com)
    pub endpoint: String,
    /// 자격증명. 비워두면 환경변수 → ~/.aws/credentials 순으로 찾는다.
    pub access_key_id: String,
    pub secret_access_key: String,
    /// ~/.aws/credentials 프로필명 (비우면 AWS_PROFILE 또는 default)
    pub profile: String,
}

impl Default for S3 {
    fn default() -> Self {
        S3 {
            bucket: String::new(),
            region: "ap-northeast-2".into(),
            prefix: "pc-check".into(),
            endpoint: String::new(),
            access_key_id: String::new(),
            secret_access_key: String::new(),
            profile: String::new(),
        }
    }
}

/// 판정 기준 (사내 정책에 맞게 조정)
#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct Policy {
    pub max_password_age_days: i64,
    pub min_password_length: i64,
    pub lockout_threshold: i64,
    pub screen_lock_seconds: i64,
    /// 마지막 보안패치 설치 후 허용 경과 일수 (Windows)
    pub patch_max_age_days: i64,
    /// 제조사 보안 업데이트가 제공되는 최소 macOS 메이저 버전
    pub min_macos_major: i64,
    /// Windows 기본(관리) 공유(C$, ADMIN$)까지 제거 대상으로 볼지 여부 (KISA PC-04)
    pub check_default_shares: bool,
    /// 내규용 추가 항목(IN-01 ~ IN-13)을 판정에 포함할지 여부
    pub internal_checks: bool,
    /// 보안 이벤트 로그 최소 크기 KB (IN-13, Windows). Windows 기본값은 20480
    pub min_security_log_kb: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_password_age_days: 90,
            min_password_length: 8,
            lockout_threshold: 5,
            screen_lock_seconds: 600,
            patch_max_age_days: 60,
            min_macos_major: 15,
            check_default_shares: true,
            internal_checks: true,
            min_security_log_kb: 20480,
        }
    }
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct Software {
    /// 설치 여부를 확인할 비인가 소프트웨어 키워드 (대소문자 무시, 부분 일치).
    /// 지정하면 기본 목록을 통째로 대체한다. 기본 목록을 유지한 채 조정하려면 아래 두 항목을 쓴다.
    pub watch_keywords: Vec<String>,
    /// 기본 목록에 더할 키워드
    pub watch_add: Vec<String>,
    /// 기본 목록에서 뺄 키워드 (대소문자 무시, 키워드 전체 일치)
    pub watch_exclude: Vec<String>,
    /// 실행 중이면 취약으로 보는 Windows 서비스 이름 (KISA PC-05).
    /// 가이드 목록 중 최신 Windows 동작에 필수인 서비스(DHCP Client, DNS Client,
    /// Cryptographic Services, Automatic Updates, Print Spooler 등)는 기본 목록에서 제외했다.
    pub unnecessary_services: Vec<String>,
    /// 반드시 설치되어 있어야 하는 보안 프로그램 키워드 (IN-01). 비어 있으면 판정하지 않는다.
    pub required_keywords: Vec<String>,
    /// 프로그램별 최소 버전 (IN-02). 키 = 프로그램 이름 키워드, 값 = 최소 버전 (예: "Google Chrome" = "131.0")
    pub min_versions: std::collections::BTreeMap<String, String>,
}

impl Default for Software {
    fn default() -> Self {
        let list = [
            // 상용 메신저
            "KakaoTalk", "카카오톡", "LINE", "Telegram", "WeChat", "Discord", "NateOn", "WhatsApp",
            // P2P / 파일공유
            "uTorrent", "BitTorrent", "qBittorrent", "Transmission", "eMule", "FileZilla Server",
            // 원격제어
            "TeamViewer", "AnyDesk", "Chrome Remote Desktop", "RustDesk", "UltraVNC", "TightVNC",
            "RealVNC", "LogMeIn",
        ];
        let services = [
            "RemoteRegistry", "upnphost", "simptcp", "Browser", "Alerter", "Messenger", "ClipSrv",
            "mnmsrvc", "Irmon", "WZCSVC", "TlntSvr",
        ];
        Software {
            watch_keywords: list.iter().map(|s| s.to_string()).collect(),
            watch_add: Vec::new(),
            watch_exclude: Vec::new(),
            unnecessary_services: services.iter().map(|s| s.to_string()).collect(),
            required_keywords: Vec::new(),
            min_versions: Default::default(),
        }
    }
}

impl Software {
    /// 실제 점검에 쓰는 키워드: (watch_keywords + watch_add) - watch_exclude
    pub fn effective_keywords(&self) -> Vec<String> {
        let excluded: Vec<String> = self.watch_exclude.iter().map(|k| k.trim().to_lowercase()).collect();
        let mut seen: Vec<String> = Vec::new();
        let mut out = Vec::new();
        for k in self.watch_keywords.iter().chain(&self.watch_add) {
            let k = k.trim();
            let low = k.to_lowercase();
            if k.is_empty() || excluded.contains(&low) || seen.contains(&low) {
                continue;
            }
            seen.push(low);
            out.push(k.to_string());
        }
        out
    }
}

/// 실행 파일이 놓인 폴더
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 빌드할 때 내장한 기본 설정 (ISMS_DEFAULT_CONFIG). 없으면 빈 문자열.
pub const EMBEDDED: &str = include_str!(concat!(env!("OUT_DIR"), "/default-config.toml"));

impl Config {
    /// 빌드할 때 내장한 설정이 있으면 그것을 돌려준다.
    pub fn embedded() -> Result<Option<Config>> {
        if EMBEDDED.trim().is_empty() {
            return Ok(None);
        }
        toml::from_str(EMBEDDED.trim_start_matches('\u{feff}')).map(Some).context("내장 설정 형식 오류")
    }

    /// 클라이언트용 로드. 우선순위: 지정 경로 → 내장 설정 → 실행 파일 폴더 → 현재 폴더 → 기본값.
    /// 내장 설정이 있는 배포본은 PC 에 놓인 설정 파일로 기준을 바꿀 수 없다.
    pub fn load_client(explicit: Option<&Path>) -> Result<(Config, Option<PathBuf>)> {
        if explicit.is_none() {
            if let Some(cfg) = Self::embedded()? {
                return Ok((cfg, None));
            }
        }
        Self::load(explicit)
    }

    /// 설정 로드. 우선순위: 지정 경로 → 실행 파일 폴더 → 현재 폴더 → 기본값
    pub fn load(explicit: Option<&Path>) -> Result<(Config, Option<PathBuf>)> {
        let path = match explicit {
            Some(p) => Some(p.to_path_buf()),
            None => [exe_dir().join(CONFIG_FILE), PathBuf::from(CONFIG_FILE)]
                .into_iter()
                .find(|p| p.is_file()),
        };
        match path {
            Some(p) => {
                let text = std::fs::read_to_string(&p)
                    .with_context(|| format!("설정 파일을 읽을 수 없습니다: {}", p.display()))?;
                let text = text.trim_start_matches('\u{feff}');
                let cfg: Config = toml::from_str(text)
                    .with_context(|| format!("설정 파일 형식 오류: {}", p.display()))?;
                Ok((cfg, Some(p)))
            }
            None => Ok((Config::default(), None)),
        }
    }

    /// 임직원 배포용 설정(toml). 판정 기준과 공개키만 담고 [s3]·[output] 은 넣지 않는다.
    /// 설정에 공개키가 없으면 `fallback_recipient` (관리자 키의 공개키)를 넣는다.
    pub fn client_toml(&self, fallback_recipient: Option<&str>) -> Result<String> {
        #[derive(Serialize)]
        struct ClientConfig<'a> {
            encryption: Encryption,
            policy: &'a Policy,
            software: &'a Software,
        }
        let mut encryption = self.encryption.clone();
        if encryption.recipient.trim().is_empty() {
            encryption.recipient = fallback_recipient.unwrap_or("").to_string();
        }
        let body = toml::to_string(&ClientConfig { encryption, policy: &self.policy, software: &self.software })
            .context("배포용 설정을 만들 수 없습니다")?;
        Ok(format!("# ISMS-P PC 보안 진단: 임직원 배포용 설정 (관리자 앱에서 내보냄)\n{body}"))
    }

    /// 결과 저장 폴더의 절대 경로
    pub fn output_dir(&self, override_dir: Option<&Path>) -> PathBuf {
        let dir = override_dir.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(&self.output.dir));
        if dir.is_absolute() {
            dir
        } else if override_dir.is_some() {
            dir
        } else {
            exe_dir().join(dir)
        }
    }
}

#[cfg(test)]
mod tests {
    /// 배포 빌드(ISMS_DEFAULT_CONFIG 지정)에서 내장 설정이 깨져 있으면 여기서 잡는다.
    #[test]
    fn keywords_add_and_exclude() {
        let mut sw = super::Software::default();
        sw.watch_add = vec!["Dropbox".into(), "telegram".into(), " ".into()];
        sw.watch_exclude = vec!["kakaotalk".into(), "카카오톡".into()];
        let kws = sw.effective_keywords();
        assert!(kws.contains(&"Dropbox".to_string()));
        assert!(!kws.iter().any(|k| k.eq_ignore_ascii_case("kakaotalk") || k == "카카오톡"));
        assert_eq!(kws.iter().filter(|k| k.eq_ignore_ascii_case("telegram")).count(), 1);
    }

    #[test]
    fn client_toml_roundtrips_without_s3() {
        let mut cfg = super::Config::default();
        cfg.s3.secret_access_key = "secret".into();
        cfg.software.watch_add = vec!["Dropbox".into()];
        let text = cfg.client_toml(Some("age1pqtest")).unwrap();
        assert!(!text.contains("secret") && !text.contains("[s3]"));
        let back: super::Config = toml::from_str(&text).unwrap();
        assert_eq!(back.encryption.recipient, "age1pqtest");
        assert_eq!(back.software.watch_add, vec!["Dropbox".to_string()]);
    }

    #[test]
    fn embedded_config_parses() {
        super::Config::embedded().unwrap();
    }
}
