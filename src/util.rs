use std::io::{self, BufRead, Write};
use std::net::UdpSocket;
use std::process::{Command, Stdio};

/// 명령 실행 후 stdout + stderr 를 합쳐 반환한다. 실행 실패 시 빈 문자열.
pub fn run(cmd: &str, args: &[&str]) -> String {
    match Command::new(cmd).args(args).stdin(Stdio::null()).output() {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            let e = String::from_utf8_lossy(&o.stderr);
            if !e.trim().is_empty() {
                if !s.is_empty() && !s.ends_with('\n') {
                    s.push('\n');
                }
                s.push_str(&e);
            }
            s.trim().to_string()
        }
        Err(_) => String::new(),
    }
}

/// 명령 실행 후 stdout 만 반환한다 (실패/오류 시 빈 문자열).
pub fn run_out(cmd: &str, args: &[&str]) -> String {
    match Command::new(cmd).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

/// 기본 경로(외부 통신)에 사용되는 로컬 IP. 실제 패킷은 전송하지 않는다.
pub fn primary_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        None
    } else {
        Some(ip.to_string())
    }
}

/// 한 줄 입력. `default` 가 있으면 Enter 만 눌렀을 때 그 값을 쓴다.
pub fn prompt(label: &str, default: Option<&str>) -> String {
    match default {
        Some(d) if !d.is_empty() => print!("{label} [{d}]: "),
        _ => print!("{label}: "),
    }
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
        // 입력 스트림 종료 (비대화형 실행)
        return default.unwrap_or("").to_string();
    }
    let v = line.trim();
    if v.is_empty() {
        default.unwrap_or("").to_string()
    } else {
        v.to_string()
    }
}

/// 유효한 값이 들어올 때까지 반복 입력받는다. 입력 스트림이 끝나면 None.
pub fn prompt_valid(label: &str, default: Option<&str>, valid: impl Fn(&str) -> bool, hint: &str) -> Option<String> {
    for _ in 0..5 {
        let v = prompt(label, default);
        if valid(&v) {
            return Some(v);
        }
        println!("  → {hint}");
    }
    None
}

pub fn valid_email(s: &str) -> bool {
    let mut parts = s.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            !local.is_empty()
                && !s.chars().any(char::is_whitespace)
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        }
        _ => false,
    }
}

pub fn valid_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// 창이 바로 닫히지 않도록 Enter 입력을 기다린다 (더블클릭 실행 대비).
pub fn pause() {
    print!("\nEnter 키를 누르면 종료합니다...");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().lock().read_line(&mut s);
}

/// 표준 Base64 인코딩
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// 문자열에서 첫 번째 정수를 찾는다.
pub fn first_int(s: &str) -> Option<i64> {
    let digits: String = s.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}
