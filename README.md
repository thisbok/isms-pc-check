# ISMS PC Check — ISMS-P 업무용 PC 보안 취약점 진단 도구 (Windows · macOS)

**ISMS-P 인증 심사와 KISA 주요정보통신기반시설 기술적 취약점 분석·평가(PC 분야)** 기준으로
임직원 업무용 PC 의 보안 설정을 자동 점검하고, 취약 항목 조치와 증적(진단 기록) 취합·보고서 작성까지 처리하는 오픈소스 도구입니다.
Rust 와 Tauri 로 만든 데스크톱 앱과 콘솔 프로그램을 제공하며 Windows 와 macOS 를 같은 항목 코드로 진단합니다.

> PC 취약점 점검 스크립트를 PC 마다 돌리고 결과 파일을 엑셀로 옮겨 적는 일을 줄이기 위해 만들었습니다.

[상세 사용 설명서](docs/manual.md) · [내려받기](https://github.com/thisbok/isms-pc-check/releases/latest) · [진단 항목](#진단-항목) · [빠른 시작](#빠른-시작) · [English](#english)

## 무엇을 해 주나요

| | |
|---|---|
| **PC 보안 점검 자동화** | 패스워드 정책, 화면보호기, 방화벽, 백신, 보안 패치, 디스크 암호화 등 KISA 기준 24개 항목과 내규용 추가 13개 항목을 양호/취약/수동/해당없음으로 판정 |
| **Windows · macOS 공통 결과** | 두 OS 를 같은 항목 코드와 같은 JSON 형식으로 기록. ISMS-P 인증기준 번호와 KISA PC 항목 코드(PC-01~PC-18) 병기 |
| **진단 대상 식별** | 사용자 이름·이메일을 입력받고 IP, 호스트명, MAC, 일련번호, OS 버전을 함께 기록 |
| **취약점 조치** | 사용자가 고른 항목만 관리자 권한 승인 후 자동 조치하고, 재진단으로 결과를 확인해 조치 이력을 남김 |
| **관리자 취합·보고서** | 제출받은 결과를 모아 PC 별·항목별 현황, `summary.csv`, `items.csv`, `report.html` 생성. 보고서는 만들 때마다 이력으로 보관 |
| **관리자가 판정** | 클라이언트는 설정값을 조회해 제출하고 관리자 앱이 판정. 기준을 바꾸면 이미 받은 결과도 다시 판정 |
| **소프트웨어 관리** | 비인가 프로그램, 필수 보안 프로그램, 프로그램별 최소 버전을 관리자 앱에서 관리하고 PC 별 전체 설치 프로그램 조회 |
| **보관** | 결과와 보고서를 암호화된 채 S3 에 보관(관리자 앱에서만 업로드). 결과 보관 이동·삭제 이력 기록 |
| **결과 파일 암호화** | 관리자 공개키로 암호화(age, 양자 내성 하이브리드 키). 임직원 PC 에는 자격증명이 없고 어디에도 자동 전송하지 않음 |

## 구성

| 프로그램 | 사용자 | 역할 |
|---|---|---|
| **ISMS PC Check** (앱) / `isms-client` (콘솔) | 임직원 | 진단 → 취약점 조치 → 암호화된 결과 파일 저장 |
| **ISMS PC Check Admin** (앱) / `isms-admin` (콘솔) | 정보보호 담당자 | 결과 취합 → 보고서 생성 → 보관 |

```
임직원 PC                                     정보보호 담당자 PC
ISMS PC Check ─▶ PC_Result_*.json.age ─(제출)─▶ ISMS PC Check Admin ─▶ CSV / HTML 보고서, S3 보관
```

## 진단 항목

### KISA·ISMS-P 기준 항목 (24개)

| 코드 | KISA | 항목 | ISMS-P |
|---|---|---|---|
| PC-01 | PC-01 | 패스워드 최대 사용 기간 (90일) | 2.5.4 |
| PC-02 | PC-02 | 패스워드 길이·복잡도 (3종 8자 또는 2종 10자 이상) | 2.5.4 |
| PC-03 | - | 계정 잠금 임계값 | 2.5.4 |
| PC-04 | - | Guest 계정 비활성화 | 2.5.1 |
| PC-05 | PC-12 | 자동 로그인 금지 | 2.10.6 |
| PC-06 | PC-16 | 화면보호기·화면 잠금 (10분) | 2.10.6 |
| PC-07 | PC-04 | 불필요한 공유 폴더 제거 | 2.10.6 |
| PC-08 | - | 원격 접속 서비스 통제 (RDP, SSH, 화면 공유) | 2.6.6 |
| PC-09 | PC-15 | 호스트 방화벽 | 2.10.6 |
| PC-10 | PC-13 | 백신 설치·최신 업데이트 | 2.10.9 |
| PC-11 | PC-10 | 보안 패치·자동 업데이트 | 2.10.8 |
| PC-12 | PC-11 | OS 기술지원 종료(EOS) 여부 | 2.10.8 |
| PC-13 | - | 디스크 암호화 (BitLocker, FileVault) | 2.10.6 |
| PC-14 | PC-17 | 이동식 미디어 자동 실행 방지 | 2.10.7 |
| PC-15 | - | OS 보호 기능 (UAC, SmartScreen, SIP, Gatekeeper) | 2.10.9 |
| PC-16 | - | 관리자 권한 계정 현황 | 2.5.5 |
| PC-17 | PC-06 | 비인가 소프트웨어 (메신저, 원격 제어, P2P) | 2.10.6 |
| PC-18 | PC-03 | 복구 콘솔 자동 로그온 금지 | 2.10.6 |
| PC-19 | PC-05 | 불필요한 서비스 제거 | 2.10.6 |
| PC-20 | PC-07 | NTFS 파일 시스템 사용 | 2.10.6 |
| PC-21 | PC-08 | 멀티 부팅 금지 | 2.10.6 |
| PC-22 | PC-09 | 브라우저 종료 시 임시 파일 삭제 | 2.10.6 |
| PC-23 | PC-18 | 원격 지원 금지 | 2.6.6 |
| PC-24 | PC-14 | 백신 실시간 감시 | 2.10.9 |

PC-18~23 은 Windows 전용 항목이며 macOS 에서는 `해당없음` 으로 기록됩니다.
판정 기준값(패스워드 사용 기간, 화면 잠금 시간, 감시할 소프트웨어 등)은 관리자 앱의 `판정 기준` 탭이나 설정 파일로 조정할 수 있습니다.

### 내규용 추가 항목 (13개)

KISA 항목에는 없지만 조직 내규로 관리할 만한 항목입니다. 관리자 앱 `판정 기준` 탭에서 한꺼번에 끌 수 있습니다 (`internal_checks = false`).

| 코드 | 항목 | Windows | macOS | 판정 |
|---|---|---|---|---|
| IN-01 | 필수 보안 프로그램 설치 | O | O | 지정한 프로그램이 없으면 취약 |
| IN-02 | 주요 프로그램 최소 버전 | O | O | 기준보다 낮으면 취약 |
| IN-03 | 패스워드 없는 로컬 계정 | O | - | 암호 없이 쓸 수 있는 계정이 있으면 취약 |
| IN-04 | 취약한 공유 프로토콜(SMBv1) 사용 | O | - | 사용 중이면 취약 |
| IN-05 | 근거리·무선 공유 통제 (근거리 공유, AirDrop, 핫스팟) | O | O | 모든 사용자에게 열려 있으면 취약 |
| IN-06 | 개인 클라우드 동기화 | O | O | 발견되면 수동 확인 |
| IN-07 | 이동식 저장매체 쓰기 통제 | O | - | 차단 정책이 없으면 수동 확인 |
| IN-08 | 부팅 보안 (Secure Boot, 서명된 시스템 볼륨) | O | O | 꺼져 있으면 취약 |
| IN-09 | Office 매크로 실행 통제 | O | O | 모든 매크로 허용이면 취약 |
| IN-10 | 이름 확인 프로토콜(LLMNR·NetBIOS) 사용 | O | - | 사용 중이면 수동 확인 |
| IN-11 | 중앙 관리(도메인·MDM) 등록 | O | O | 미등록이면 수동 확인 |
| IN-12 | 시간 동기화 | O | - | 동기화가 꺼져 있으면 취약 |
| IN-13 | 보안 이벤트 로그 보존 | O | - | 최대 크기가 기준보다 작으면 취약 |

IN-01, IN-02 는 관리자 앱 `소프트웨어` 탭에서 기준을 지정했을 때만 판정하고, 기준이 없으면 `해당없음` 입니다.
자동 시작 항목과 브라우저 확장 프로그램 목록도 함께 수집해 관리자 앱에서 볼 수 있습니다 (판정 없음).

## 빠른 시작

### 내려받아 쓰기

[릴리스 페이지](https://github.com/thisbok/isms-pc-check/releases/latest)에서 macOS(dmg)와 Windows(설치 파일)용 앱, 콘솔판을 받을 수 있습니다. 설치 파일은 코드 서명되어 있지 않아 OS 경고가 뜰 수 있습니다.

> 릴리스의 클라이언트에는 이 저장소 관리자의 암호화 공개키가 내장되어 있습니다. 그대로 쓰면 결과 파일을 여러분의 관리자 앱에서 열 수 없습니다.
> 관리자 앱에서 암호화 키를 만든 뒤 `설정` 탭에서 내보낸 판정 기준 파일을 클라이언트에 불러오거나, 자기 공개키로 직접 빌드하세요.

### 직접 빌드

[Rust](https://rustup.rs) 가 필요합니다. 앱까지 빌드하려면 Node.js 도 필요합니다.

```
git clone https://github.com/thisbok/isms-pc-check.git
cd isms-pc-check

cargo test
cargo build --release          # target/release/isms-client, isms-admin

# 데스크톱 앱 (Tauri v2)
cd apps/client/src-tauri && npx @tauri-apps/cli@2 build
cd ../../admin/src-tauri && npx @tauri-apps/cli@2 build
```

### 사용 흐름

```
isms-admin keygen                       # 1. 담당자: 암호화 키 생성 (개인키는 담당자 PC 에만 보관·백업)
isms-client                             # 2. 임직원: 이름·이메일 입력 → 진단 → 결과 파일 저장
isms-client --fix                       #    (선택) 취약 항목 조치
isms-admin import <받은 파일 또는 폴더>   # 3. 담당자: 결과 취합
isms-admin report                       # 4. summary.csv, items.csv, report.html 생성
```

### 전사 배포용 빌드

공개키와 판정 기준을 실행 파일에 내장해 빌드하면 임직원 PC 에 설정 파일을 둘 필요가 없고 기준을 임의로 바꿀 수 없습니다.

```
ISMS_RECIPIENT="age1pq…" ISMS_DEFAULT_CONFIG=./company.toml cargo build --release
```

이 저장소의 GitHub Actions 워크플로(`.github/workflows/release.yml`)가 macOS 유니버설 빌드와 Windows 빌드를 함께 만들고, `v*` 태그를 푸시하면 GitHub 릴리스로 게시합니다.
자세한 절차는 [상세 사용 설명서](docs/manual.md)를 참고하세요.

## 보안 설계

- **진단은 조회만** 합니다. PC 설정은 사용자가 조치 항목을 고르고 관리자 권한을 승인했을 때만 바뀝니다.
- 클라이언트는 **네트워크로 아무것도 전송하지 않습니다.** 결과는 파일로만 저장되고 제출 경로는 조직이 정합니다.
- 결과 파일은 관리자 **공개키로 암호화**되어 관리자 개인키로만 열 수 있습니다. 관리자 PC 와 S3 에도 암호화된 채 보관합니다.
- **S3 업로드는 관리자 앱에서만** 합니다. 클라이언트와 판정 기준 파일에는 S3 설정이나 자격증명이 들어가지 않습니다. 보고서도 공개키로 암호화해서 올립니다.
- 관리자 앱은 **비밀번호 잠금**을 지원합니다. 비밀번호를 설정하면 개인키 파일이 암호화되고, 일정 시간 쓰지 않으면 자동으로 잠깁니다.
- 디스크 암호화, 공유 폴더·소프트웨어 삭제, OS 업데이트처럼 되돌리기 어렵거나 판단이 필요한 항목은 자동 조치하지 않고 설정 화면만 안내합니다.

## 현재 상태와 한계

- macOS 에서 진단, 암호화, 취합, 보고서 생성을 실제로 실행해 확인했습니다.
- Windows 판정 로직은 단위 테스트로 검증했고, 조회 스크립트는 GitHub Actions 의 Windows 가상 머신에서 실행해 확인했습니다. 실제 업무용 Windows PC 에서의 검증은 진행 중이니 운영 배포 전에 테스트 PC 에서 먼저 확인하세요.
- S3 보관 기능은 실제 버킷으로 충분히 검증하지 못했습니다.
- 결과 파일에는 제출자 서명이 없습니다. 제출 경로(메일, 공유 폴더 등)의 신뢰는 조직이 관리해야 합니다.
- KISA 항목 매핑과 기준은 2026년 상세가이드를 참고해 작성했습니다. 심사 증적으로 쓰기 전에 **공식 가이드 원문과 대조**하세요.
- 이 프로젝트는 KISA, 과학기술정보통신부, 개인정보보호위원회와 관련이 없는 비공식 도구이며, 진단 결과가 ISMS-P 인증 적합을 보증하지 않습니다.

## 자주 묻는 질문

**ISMS-P 심사에서 PC 점검 결과를 증적으로 쓸 수 있나요?**
진단 일시, 사용자, IP, 기기 정보, 항목별 현황과 판정 기준이 결과 파일과 보고서에 남으므로 2.10.6(업무용 단말기기 보안) 등의 운영 증적으로 활용할 수 있습니다. 채택 여부는 심사원과 조직의 판단입니다.

**KISA 취약점 점검 스크립트와 무엇이 다른가요?**
Windows 와 macOS 를 하나의 결과 형식으로 모으고, 관리자용 취합·보고서 기능과 결과 파일 암호화, 선택 항목 조치 기능을 포함합니다.

**임직원 PC 에 관리자 권한이 필요한가요?**
macOS 는 일반 권한으로 진단됩니다. Windows 는 일반 권한에서도 실행되지만 암호 복잡성 등 일부 항목이 `수동` 으로 기록되므로 관리자 권한 실행을 권장합니다. 조치할 때만 OS 의 권한 승인 창이 뜹니다.

**결과 파일에는 어떤 개인정보가 들어가나요?**
이름, 이메일, IP·MAC 주소, 호스트명, 일련번호, 로그인 계정명과 PC 별 취약 항목입니다. 그래서 암호화 저장을 기본 배포 방식으로 권장합니다.

## 라이선스

[MIT License](LICENSE) 로 공개합니다. 자유롭게 사용·수정·배포할 수 있고, 프로그램은 어떠한 보증도 없이 "있는 그대로" 제공됩니다.
보안 취약점은 공개 이슈 대신 [SECURITY.md](SECURITY.md) 의 방법으로 알려 주세요.

## English

**ISMS PC Check** is an open-source endpoint security compliance checker for **Windows and macOS** workstations, built with Rust and Tauri.
It audits 24 hardening items plus 13 optional internal-policy items (password policy, screen lock, firewall, antivirus, patch level, disk encryption, remote access, autorun and more) mapped to
Korea's **ISMS-P** certification criteria and the **KISA** technical vulnerability assessment guide for PCs.
An employee app runs the check, optionally remediates selected findings, and saves an encrypted JSON result (age, post-quantum hybrid keys).
The client only collects settings; the admin app judges them, so changing the criteria re-evaluates results already collected.
The admin app produces CSV and HTML audit reports with history, manages software allow/deny/minimum-version lists, supports a password lock, and can archive encrypted results and reports to S3.
Prebuilt binaries are on the [releases page](https://github.com/thisbok/isms-pc-check/releases/latest).
The documentation and UI are in Korean. Licensed under the MIT License.

---

키워드: ISMS-P PC 보안 점검, 업무용 PC 취약점 진단, KISA 주요정보통신기반시설 PC 취약점 점검, 단말 보안 점검 도구, 윈도우 맥 보안 설정 점검, 개인정보 안전성 확보조치, endpoint security audit, PC hardening checklist
