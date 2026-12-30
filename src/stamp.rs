//! 컴파일 없이 클라이언트에 설정을 심는다 (관리자 앱의 '클라이언트 앱 만들기').
//!
//! - 실행 파일(.exe): 파일 끝에 `설정(toml) | 길이(u64 LE) | MAGIC` 을 덧붙인다.
//! - macOS 앱(.app): `Contents/Resources/isms-pc-check.toml` 로 넣는다
//!   (Mach-O 는 끝에 데이터를 붙이면 코드 서명이 깨지므로 번들 안에 둔다).
//!
//! 클라이언트는 시작할 때 자기 자신에게 심긴 설정을 찾아 PC 에 놓인 설정 파일 대신 쓴다.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 16] = b"\0ISMS-PC-CONFIG\x01";
const TRAILER: usize = 8 + MAGIC.len();
const MAX_LEN: u64 = 1 << 20;

/// .app 번들 안에서 설정 파일이 놓이는 위치
pub fn bundle_config_path(app_bundle: &Path) -> PathBuf {
    app_bundle.join("Contents").join("Resources").join(crate::config::CONFIG_FILE)
}

/// 덧붙인 설정이 있으면 (원본 길이, 설정) 을 돌려준다.
fn split(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let n = bytes.len();
    if n < TRAILER || &bytes[n - MAGIC.len()..] != MAGIC {
        return None;
    }
    let len = u64::from_le_bytes(bytes[n - TRAILER..n - MAGIC.len()].try_into().ok()?);
    if len > MAX_LEN || len as usize > n - TRAILER {
        return None;
    }
    let start = n - TRAILER - len as usize;
    Some((start, &bytes[start..n - TRAILER]))
}

/// 실행 파일 내용에 설정을 덧붙인 새 내용을 만든다. 이미 심긴 설정은 교체한다.
pub fn append(exe: &[u8], toml: &str) -> Vec<u8> {
    let original = split(exe).map_or(exe.len(), |(start, _)| start);
    let mut out = Vec::with_capacity(original + toml.len() + TRAILER);
    out.extend_from_slice(&exe[..original]);
    out.extend_from_slice(toml.as_bytes());
    out.extend_from_slice(&(toml.len() as u64).to_le_bytes());
    out.extend_from_slice(MAGIC);
    out
}

/// 실행 파일 끝에 덧붙은 설정 읽기 (파일 전체를 읽지 않는다)
fn read_trailer(exe: &Path) -> Option<String> {
    let mut f = std::fs::File::open(exe).ok()?;
    let size = f.metadata().ok()?.len();
    if size < TRAILER as u64 {
        return None;
    }
    let mut tail = [0u8; TRAILER];
    f.seek(SeekFrom::Start(size - TRAILER as u64)).ok()?;
    f.read_exact(&mut tail).ok()?;
    if &tail[8..] != MAGIC {
        return None;
    }
    let len = u64::from_le_bytes(tail[..8].try_into().ok()?);
    if len > MAX_LEN || len > size - TRAILER as u64 {
        return None;
    }
    let mut payload = vec![0u8; len as usize];
    f.seek(SeekFrom::Start(size - TRAILER as u64 - len)).ok()?;
    f.read_exact(&mut payload).ok()?;
    String::from_utf8(payload).ok()
}

/// 지금 실행 중인 프로그램에 심긴 설정. 없으면 None.
pub fn read() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    if let Some(text) = read_trailer(&exe) {
        return Some(text);
    }
    // macOS 앱: <이름>.app/Contents/MacOS/<실행 파일>
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()? != "MacOS" {
        return None;
    }
    std::fs::read_to_string(macos_dir.parent()?.join("Resources").join(crate::config::CONFIG_FILE)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_then_read_back() {
        let dir = std::env::temp_dir().join(format!("isms-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.exe");
        let exe = b"MZ fake executable".to_vec();
        assert!(split(&exe).is_none());

        std::fs::write(&path, append(&exe, "[policy]\nmin_password_length = 10\n")).unwrap();
        assert_eq!(read_trailer(&path).unwrap(), "[policy]\nmin_password_length = 10\n");

        // 다시 심으면 이전 설정을 교체하고 원본은 그대로다
        let again = append(&std::fs::read(&path).unwrap(), "x = 1\n");
        assert_eq!(split(&again).unwrap(), (exe.len(), &b"x = 1\n"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
