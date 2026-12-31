//! 관리자용 취합 기능 (콘솔판 isms-admin 과 GUI 앱이 함께 사용)

use crate::model::Report;
use crate::storage::{self, S3Store};
use age::pq::Identity;
use anyhow::{bail, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize, Default, Debug)]
pub struct ImportStats {
    pub new: usize,
    pub duplicate: usize,
    pub invalid: usize,
    /// 읽지 못한 파일과 이유 (형식 오류, 복호화 키 없음 등)
    pub problems: Vec<String>,
    /// 새로 가져온 결과 ("이름 <이메일> / 호스트명 / IP")
    pub added: Vec<String>,
}

/// 제출받은 결과(파일 또는 폴더)를 검증해 결과 폴더에 표준 파일명으로 복사한다.
/// 암호화된 파일은 내용 확인을 위해서만 복호화하고, 보관은 암호화된 그대로 한다.
pub fn import(paths: &[PathBuf], dir: &Path, key: Option<&Identity>) -> Result<ImportStats> {
    std::fs::create_dir_all(dir)?;
    let mut st = ImportStats::default();
    for src in paths {
        let found: Vec<(PathBuf, Report)> = if src.is_dir() {
            let (ok, skipped) = storage::load_local_detailed(src, key)?;
            st.invalid += skipped.len();
            st.problems.extend(skipped.into_iter().map(|s| format!("{} - {}", s.path, s.reason)));
            ok
        } else if src.is_file() {
            match std::fs::read(src).map_err(anyhow::Error::from).and_then(|b| storage::read_report(&b, key)) {
                Ok(r) => vec![(src.clone(), r)],
                Err(e) => {
                    st.invalid += 1;
                    st.problems.push(format!("{} - {e:#}", src.display()));
                    vec![]
                }
            }
        } else {
            bail!("경로를 찾을 수 없습니다: {}", src.display());
        };
        for (path, r) in found {
            // 제출자가 파일명을 바꿨더라도 내용 기준의 표준 파일명으로 저장한다
            let bytes = std::fs::read(&path)?;
            let ext = if crate::crypto::is_encrypted(&bytes) { crate::crypto::ENC_EXT } else { "" };
            let dest = dir.join(format!("{}{ext}", r.file_name()));
            if dest.exists() {
                st.duplicate += 1;
                continue;
            }
            std::fs::write(&dest, &bytes)?;
            st.added.push(format!("{} <{}> / {} / {}", r.subject.user_name, r.subject.email, r.device.hostname, r.device.ip_address));
            st.new += 1;
        }
    }
    Ok(st)
}

/// S3 → 결과 폴더. (신규, 기존) 건수를 반환한다.
pub fn pull(store: &S3Store, dir: &Path) -> Result<(usize, usize)> {
    let keys = store.list()?;
    std::fs::create_dir_all(dir)?;
    let (mut new, mut skipped) = (0, 0);
    for key in &keys {
        // 키에 경로 조작 문자가 섞여 있어도 결과 폴더 밖으로 쓰지 않도록 파일명만 사용
        let name = key.rsplit('/').next().unwrap_or(key);
        if name.is_empty() || name.contains(['\\', ':']) || name == ".." {
            continue;
        }
        let path = dir.join(name);
        if path.exists() {
            skipped += 1;
            continue;
        }
        std::fs::write(&path, store.get(key)?)?;
        new += 1;
    }
    Ok((new, skipped))
}

/// 결과 폴더 → S3. (신규, 기존) 건수를 반환한다. 파일은 저장된 그대로(암호화된 파일은 암호화된 채) 올린다.
pub fn push(store: &S3Store, dir: &Path, key: Option<&Identity>) -> Result<(usize, usize)> {
    let existing: std::collections::HashSet<String> = store.list()?.into_iter().collect();
    let (mut sent, mut skipped) = (0, 0);
    for (path, r) in storage::load_local(dir, key)? {
        let bytes = std::fs::read(&path)?;
        let object = store.key_for(&r, crate::crypto::is_encrypted(&bytes));
        if existing.contains(&object) {
            skipped += 1;
            continue;
        }
        store.put(&object, &bytes)?;
        sent += 1;
    }
    Ok((sent, skipped))
}
