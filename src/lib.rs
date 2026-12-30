//! ISMS-P 업무용 PC 보안 진단 도구 — 공통 라이브러리
//!
//! - `model`   : 진단 결과 JSON 스키마 (Windows / macOS 공통)
//! - `config`  : 설정 파일(isms-pc-check.toml) 및 판정 기준
//! - `checks`  : OS별 진단 로직 (조회 전용, 시스템 설정을 변경하지 않음)
//! - `collect` : 관리자용 취합 (가져오기, S3 보관/내려받기)
//! - `remediate`: 취약 항목 조치 (자동 조치 / 설정 화면 안내)
//! - `crypto`  : 결과 파일 암호화 (공개키로 암호화, 관리자 개인키로 복호화)
//! - `stamp`   : 빌드된 클라이언트에 설정 심기 (관리자 앱의 클라이언트 생성)
//! - `storage` : 로컬 저장 및 S3 업로드/다운로드
//! - `report`  : 관리자용 취합 보고서 (CSV / HTML)

pub mod checks;
pub mod collect;
pub mod config;
pub mod crypto;
pub mod model;
pub mod remediate;
pub mod report;
pub mod stamp;
pub mod storage;
pub mod util;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "1.1";
