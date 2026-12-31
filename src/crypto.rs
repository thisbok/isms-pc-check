//! 진단 결과 파일 암호화 (age 형식, 양자 내성 하이브리드 키 ML-KEM-768 + X25519, ChaCha20-Poly1305)
//!
//! - 임직원 PC(클라이언트)에는 **공개키**만 둔다. 공개키로는 암호화만 할 수 있어
//!   배포본이 유출되어도 다른 사람의 결과를 열 수 없다.
//! - **개인키**는 관리자 PC 에만 둔다. 개인키를 잃으면 암호화된 결과를 복구할 수 없다.
//! - 표준 age 형식이므로 `age -d -i isms-admin.key 파일.json.age` 로도 풀 수 있다.

use age::secrecy::ExposeSecret;
use age::pq::{Identity, Recipient};
use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;

pub const KEY_FILE: &str = "isms-admin.key";
/// 암호화된 결과 파일 확장자 (PC_Result_....json.age)
pub const ENC_EXT: &str = ".age";
const MAGIC: &[u8] = b"age-encryption.org/v1";

/// 빌드할 때 공개키를 실행 파일에 넣어 둘 수 있다:
/// `ISMS_RECIPIENT=age1... cargo build --release`
pub const BUILTIN_RECIPIENT: Option<&str> = option_env!("ISMS_RECIPIENT");

pub fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub fn parse_recipient(s: &str) -> Result<Recipient> {
    s.trim().parse::<Recipient>().map_err(|e| anyhow!("암호화 공개키 형식이 올바르지 않습니다 (age1pq... 형식): {e}"))
}

pub fn encrypt(plain: &[u8], recipient: &Recipient) -> Result<Vec<u8>> {
    age::encrypt(recipient, plain).map_err(|e| anyhow!("암호화 실패: {e}"))
}

pub fn decrypt(cipher: &[u8], identity: &Identity) -> Result<Vec<u8>> {
    age::decrypt(identity, cipher).map_err(|e| anyhow!("복호화 실패 (다른 키로 암호화된 파일일 수 있습니다): {e}"))
}

/// 새 키 쌍을 만들어 개인키를 파일에 저장하고 공개키를 반환한다. 기존 키는 덮어쓰지 않는다.
pub fn generate_key(path: &Path) -> Result<String> {
    if path.exists() {
        bail!("이미 키 파일이 있습니다: {} (덮어쓰면 기존 결과를 복호화할 수 없으므로 중단합니다)", path.display());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let identity = Identity::generate();
    let public = identity.to_public().to_string();
    let text = format!(
        "# ISMS PC 진단 결과 복호화용 개인키 - 관리자 PC 에만 보관하고 반드시 백업하세요\n# public key: {public}\n{}\n",
        identity.to_string().expose_secret()
    );
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    opts.open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("키 파일 저장 실패: {}", path.display()))?;
    Ok(public)
}

/// 키 파일을 읽는다. 파일이 없으면 None.
pub fn load_identity(path: &Path) -> Result<Option<Identity>> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).with_context(|| format!("키 파일을 읽을 수 없습니다: {}", path.display()))?;
    if is_encrypted(&bytes) {
        bail!("키 파일이 비밀번호로 잠겨 있습니다: {} (관리자 앱에서 잠금을 풀거나 `age -d` 로 복호화하세요)", path.display());
    }
    parse_identity(&String::from_utf8_lossy(&bytes)).map(Some).with_context(|| format!("키 파일: {}", path.display()))
}

/// 키 파일 내용(주석 + AGE-SECRET-KEY-… 한 줄)에서 개인키를 읽는다.
pub fn parse_identity(text: &str) -> Result<Identity> {
    let line = text.lines().map(str::trim).find(|l| l.starts_with("AGE-SECRET-KEY-")).ok_or_else(|| anyhow!("개인키가 없습니다"))?;
    line.parse::<Identity>().map_err(|e| anyhow!("키 형식 오류: {e}"))
}

/// 비밀번호로 암호화한다 (age 형식, scrypt). 관리자 앱이 개인키 파일을 잠글 때 쓴다.
/// 표준 age 형식이므로 `age -d 파일` 에 같은 비밀번호를 넣어도 풀린다.
pub fn encrypt_with_passphrase(plain: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let recipient = age::scrypt::Recipient::new(age::secrecy::SecretString::from(passphrase.to_string()));
    age::encrypt(&recipient, plain).map_err(|e| anyhow!("암호화 실패: {e}"))
}

/// 비밀번호가 틀리면 Err.
pub fn decrypt_with_passphrase(cipher: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let identity = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_string()));
    age::decrypt(&identity, cipher).map_err(|_| anyhow!("비밀번호가 올바르지 않습니다."))
}

/// 개인키에 대응하는 공개키 (관리자 앱이 보고서를 암호화해 보관할 때 쓴다)
pub fn recipient_of(identity: &Identity) -> Recipient {
    identity.to_public()
}

pub fn public_key(identity: &Identity) -> String {
    identity.to_public().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_key() {
        let dir = std::env::temp_dir().join(format!("isms-crypto-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key_path = dir.join(KEY_FILE);
        let public = generate_key(&key_path).unwrap();
        assert!(public.starts_with("age1"));
        // 기존 키는 덮어쓰지 않는다
        assert!(generate_key(&key_path).is_err());

        let id = load_identity(&key_path).unwrap().unwrap();
        assert_eq!(public_key(&id), public);
        let secret = "{\"user\":\"홍길동\"}".as_bytes();
        let enc = encrypt(secret, &parse_recipient(&public).unwrap()).unwrap();
        assert!(is_encrypted(&enc) && !is_encrypted(secret));
        assert!(!enc.windows(6).any(|w| w == "홍길".as_bytes()));
        assert_eq!(decrypt(&enc, &id).unwrap(), secret);

        let other = Identity::generate();
        assert!(decrypt(&enc, &other).is_err());
        assert!(parse_recipient("not-a-key").is_err());

        // 비밀번호로 잠근 키 파일은 비밀번호 없이는 읽을 수 없다
        let plain = std::fs::read(&key_path).unwrap();
        let locked = encrypt_with_passphrase(&plain, "correct horse").unwrap();
        assert!(is_encrypted(&locked));
        assert!(decrypt_with_passphrase(&locked, "wrong").is_err());
        let opened = decrypt_with_passphrase(&locked, "correct horse").unwrap();
        assert_eq!(public_key(&parse_identity(&String::from_utf8(opened).unwrap()).unwrap()), public);
        std::fs::write(&key_path, &locked).unwrap();
        assert!(load_identity(&key_path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
