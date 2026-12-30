//! 배포 빌드에 기본 설정을 내장한다.
//! `ISMS_DEFAULT_CONFIG=<toml 경로>` 를 주면 그 내용이 실행 파일에 들어가고,
//! 클라이언트는 PC 에 놓인 설정 파일 대신 이 값을 쓴다. (공개키는 `ISMS_RECIPIENT`)
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=ISMS_DEFAULT_CONFIG");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("default-config.toml");
    let text = match env::var("ISMS_DEFAULT_CONFIG") {
        Ok(p) if !p.trim().is_empty() => {
            println!("cargo:rerun-if-changed={p}");
            fs::read_to_string(&p).unwrap_or_else(|e| panic!("ISMS_DEFAULT_CONFIG 를 읽을 수 없습니다: {p}: {e}"))
        }
        _ => String::new(),
    };
    // 내장 설정은 모든 임직원 PC 에 배포된다. 자격증명이 들어가면 안 된다.
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let key = line.split('=').next().unwrap_or("").trim();
        let value = line.splitn(2, '=').nth(1).unwrap_or("").trim().trim_matches('"');
        if matches!(key, "secret_access_key" | "access_key_id") && !value.is_empty() {
            panic!("ISMS_DEFAULT_CONFIG 에 S3 자격증명({key})이 들어 있습니다. 배포본에 내장할 수 없습니다.");
        }
    }
    fs::write(out, text).unwrap();
}
