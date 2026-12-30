# ISMS-P 업무용 PC 보안 진단 도구 (Rust)

Windows / macOS 업무용 PC 의 보안 설정을 진단해 공통 형식(JSON)으로 기록하고, 취약 항목을 조치하는 도구입니다.
진단은 **조회만** 합니다. PC 설정은 사용자가 조치할 항목을 고르고 관리자 권한을 승인했을 때만 바뀝니다.

| 앱 (Tauri) | 콘솔판 | 사용자 | 역할 |
|---|---|---|---|
| ISMS PC Check | `isms-client` | 임직원 | 이름·이메일·IP 입력 → 진단 → JSON 파일 저장 |
| ISMS PC Check Admin | `isms-admin` | 보안 담당자 | 제출받은 결과 파일 취합 → 보고서(CSV, HTML) 생성 → S3 보관 |

앱과 콘솔판은 같은 진단·취합 로직(`src/`)을 사용하며 결과 JSON 형식도 동일합니다.
콘솔판은 원격 배포·무인 실행(`-y`)이나 스크립트 연동에 씁니다.

```
임직원 PC                          보안 담당자 PC
isms-client ──▶ PC_Result_*.json.age ──(제출: 메일·공유폴더 등)──▶ isms-admin import
                                                              ├─ report  → summary.csv / items.csv / report.html
                                                              └─ push    → S3 보관 (선택)
```

취합은 관리자만 수행합니다. 클라이언트는 자격증명을 갖지 않고 어디에도 전송하지 않습니다.
결과 파일은 관리자의 공개키로 암호화되어(`.json.age`) 관리자만 열 수 있습니다. → [결과 파일 암호화](#결과-파일-암호화)

## 앱 사용법

**ISMS PC Check (임직원)**

1. 앱 실행 → 이름, 이메일 입력 → `진단 시작`
2. (선택) `취약점 조치` 에서 항목을 고르고 `선택 항목 조치` → 확인 → 관리자 권한 승인 → 자동으로 재진단
3. 자동 탐지된 IP 확인(다르면 수정) → `결과 파일 저장` → 저장한 파일을 보안 담당자에게 제출

Windows 에서는 앱을 우클릭해 **관리자 권한으로 실행**하면 암호 복잡성 등 일부 항목까지 자동 판정됩니다.

**ISMS PC Check Admin (보안 담당자)**

1. 제출받은 결과 파일/폴더를 창에 끌어다 놓거나 `결과 파일 가져오기` · `폴더 가져오기`
2. 항목별 현황, PC별 결과(행을 클릭하면 상세) 확인. 검색·`취약 보유 PC 만` 필터 제공
3. `보고서 생성` → `summary.csv`, `items.csv`, `report.html` 생성 후 보고서가 열림
4. (선택) `S3 보관` / `S3 내려받기`

| | macOS | Windows |
|---|---|---|
| 관리자 앱 데이터(결과·설정) | `~/Library/Application Support/com.ismspccheck.admin/` | `%APPDATA%\com.ismspccheck.admin\` |
| 클라이언트 앱 설정(선택) | `~/Library/Application Support/com.ismspccheck.client/` | `%APPDATA%\com.ismspccheck.client\` |

설정 파일(`isms-pc-check.toml`)을 위 폴더에 두면 적용됩니다. 관리자 앱의 `설정 폴더 열기` 로 바로 열 수 있습니다.

## 콘솔판 클라이언트 사용법

1. `isms-client` 실행 (Windows 는 **우클릭 > 관리자 권한으로 실행** 권장, macOS 는 일반 권한으로 실행)
2. 사용자 이름, 이메일 입력
3. 자동 탐지된 IP 확인 (맞으면 Enter, 다르면 직접 입력)
4. 결과가 실행 파일 옆 `results/PC_Result_<일시>_<호스트명>_<이름>.json` 으로 저장됩니다.
5. 이 JSON 파일을 보안 담당자에게 제출합니다.

질문 없이 실행: `isms-client -y --name 홍길동 --email hong@example.com [--ip 10.0.0.5] [--out-dir <폴더>]`

- 제출을 생략하려면 설정의 `[output] dir` (또는 `--out-dir`)을 사내 공유 폴더로 지정해 그곳에 바로 저장되게 할 수 있습니다.

- Windows 를 일반 권한으로 실행하면 암호 복잡성 등 일부 항목이 `수동` 으로 기록됩니다.
- macOS 에서 내려받은 실행 파일은 Gatekeeper 가 차단할 수 있습니다. 배포 전 서명·공증하거나,
  `xattr -d com.apple.quarantine isms-client` 후 실행하도록 안내하세요.

## 콘솔판 관리자 사용법

```
isms-admin                           # 메뉴 방식 (더블클릭)
isms-admin keygen                    # 결과 파일 암호화 키 쌍 생성 (최초 1회)
isms-admin import <파일|폴더>...     # 제출받은 결과를 결과 폴더로 가져오기 (검증·중복 제거)
isms-admin list                      # 수집된 결과 목록
isms-admin report                    # 결과 폴더 → _report/summary.csv, items.csv, report.html
isms-admin report --all              # PC별 최신 1건이 아닌 전체 이력 포함
isms-admin push                      # 결과 폴더 → S3 보관
isms-admin pull                      # S3 → 결과 폴더 (복원, 다른 관리자 PC)
isms-admin report --s3               # S3 에 보관된 결과로 바로 보고서 생성
```

- `import` 는 진단 결과 형식이 아닌 파일을 걸러내고, 제출자가 파일명을 바꿨더라도 표준 파일명으로 저장합니다.

- `summary.csv` : PC 1대 = 1행 (사용자, 이메일, IP, OS, 양호/취약/수동 건수, 취약 항목 코드)
- `items.csv`   : PC × 항목 = 1행 (현황, 판정 기준, 조치 방법 포함)
- `report.html` : 보고용 요약 (항목별 현황, PC별 요약·상세). 브라우저에서 열어 PDF 로 인쇄 가능
- 같은 PC(이메일 + 호스트명)의 결과가 여러 건이면 최신 1건만 보고서에 반영됩니다. 원본 JSON 은 이력으로 모두 보존됩니다.

## 결과 파일 암호화

결과 파일에는 이름·이메일·IP·MAC·일련번호와 PC 별 취약점 목록이 들어 있으므로 암호화해서 주고받고 보관합니다.

1. **관리자**: 관리자 앱 `설정` 의 `암호화 키 만들기` (콘솔판 `isms-admin keygen`) 를 한 번 실행합니다.
   - 개인키 `isms-admin.key` 는 관리자 PC 에만 저장됩니다 (앱: 관리자 앱 데이터 폴더, 콘솔판: 실행 파일 옆).
   - **개인키를 잃으면 암호화된 결과를 복구할 수 없습니다.** 안전한 곳(비밀 관리 도구, 금고 보관 매체 등)에 백업하세요.
2. **배포**: 공개키(`age1pq…` 로 시작하는 약 2,000자)를 클라이언트에 넣습니다. 공개키는 암호화만 할 수 있어 배포해도 안전합니다.
   - 권장: 빌드할 때 내장 → [배포본 빌드](#배포본-빌드-ci)
   - 또는 설정 파일 `[encryption] recipient = "age1pq…"`
   - 또는 관리자 앱의 `판정 기준 파일 내보내기` 로 받은 파일(공개키 포함)을 클라이언트의 `판정 기준 파일 불러오기` 로 적용
3. **임직원**: 평소대로 진단·저장하면 `PC_Result_….json.age` 로 저장됩니다. 본인도 내용을 다시 열 수 없습니다.
4. **관리자**: 가져오기·목록·보고서·S3 보관이 `.json` 과 `.json.age` 를 모두 처리합니다.
   결과 폴더와 S3 에는 **암호화된 그대로** 보관하고, 조회·보고서 생성 때만 메모리에서 복호화합니다.

- 공개키가 설정되지 않은 클라이언트는 평문 `.json` 으로 저장하고 그 사실을 화면에 알립니다.
- 보고서(`summary.csv`, `items.csv`, `report.html`)는 **평문**입니다. 보관·전달 시 별도로 접근을 통제하세요.
- 형식은 표준 [age](https://age-encryption.org) (양자 내성 하이브리드 키 ML-KEM-768 + X25519, ChaCha20-Poly1305) 입니다.
  이 형식을 지원하는 age 도구로도 풀 수 있습니다: `age -d -i isms-admin.key 파일.json.age`
- 암호화는 기밀성(및 변조 시 복호화 실패)을 제공하지만 **제출자 인증은 아닙니다.** 공개키를 가진 누구나 결과 파일을 만들 수 있습니다.
- 키를 교체하려면 기존 `isms-admin.key` 를 다른 이름으로 보관한 뒤 새로 만듭니다. 이전 키로 암호화된 결과는 이전 키로만 열립니다.

## 설정

`isms-pc-check.example.toml` 을 `isms-pc-check.toml` 로 복사해 실행 파일과 같은 폴더에 둡니다.
판정 기준(패스워드 사용 기간, 화면 잠금 시간 등)과 감시 소프트웨어 키워드도 여기서 조정합니다.

### 판정 방식: 클라이언트는 조회, 관리자가 판정

- 클라이언트는 판정에 필요한 설정값을 **조회한 그대로**(`facts`) 결과 파일에 실어 제출합니다.
- 관리자 앱(과 콘솔판 `isms-admin report` / `list`)이 그 조회값을 **현재 판정 기준**으로 판정해 화면과 보고서를 만듭니다.
- 그래서 기준이나 비인가 목록을 바꾸면 이미 가져온 결과에도 바로 반영되고, 클라이언트를 다시 전달할 필요가 없습니다.
- 패치 경과 일수·OS 지원 종료일은 판정 시점이 아니라 **진단 일시** 기준으로 계산하므로 언제 판정해도 결과가 같습니다.
- 저장된 결과 파일은 바꾸지 않습니다. 파일 안의 `items` 는 진단 당시 클라이언트가 판정한 참고값입니다.
- 보고서(`report.html`) 머리에 판정에 쓴 기준이 기록됩니다.
- 조회하지 않은 값이 필요한 새 점검 항목을 추가할 때는 클라이언트를 새로 전달해야 합니다.

### 판정 기준과 비인가 소프트웨어 목록

관리자 앱에서 편집하며 관리자 설정 파일(`isms-pc-check.toml`)에 바로 저장됩니다. 콘솔판은 같은 파일을 직접 고칩니다.

- `판정 기준`: 패스워드 사용 기간·최소 길이, 계정 잠금, 화면 잠금, 보안패치 허용 일수, 최소 macOS 버전, 기본 공유 점검 여부 (`[policy]`)
- `비인가 소프트웨어 (PC-17)`: 기본 목록(상용 메신저·P2P·원격제어)의 항목을 눌러 제외하거나 이름을 입력해 추가 (`[software] watch_add` / `watch_exclude`).
  `watch_keywords` 를 직접 지정하면 기본 목록 자체가 그 값으로 바뀝니다.
- PC별 결과의 상세에서 `설치된 프로그램` 을 펼치면 그 PC 의 전체 목록을 볼 수 있습니다.
- Windows 의 불필요한 서비스 목록(`[software] unnecessary_services`)은 설정 파일에서 고칩니다. 클라이언트는 전체 서비스 상태를 제출합니다.

### 임직원 화면의 기준 맞추기 (선택)

임직원 화면의 판정과 조치 안내는 클라이언트가 가진 기준을 따릅니다. 최종 판정에는 영향이 없지만 화면까지 새 기준에 맞추려면:

1. 관리자 앱 `판정 기준 파일` 의 `판정 기준 파일 내보내기` 로 파일을 받아 임직원에게 전달합니다 (`[s3]` 는 들어가지 않습니다).
2. 임직원이 클라이언트의 `판정 기준 파일 불러오기` 로 그 파일을 고릅니다. 다음 진단부터 적용됩니다.

불러온 파일은 클라이언트 앱 설정 폴더에 저장되고 배포본에 들어 있는 설정보다 우선합니다. 파일에 공개키가 없으면 배포본의 공개키를 그대로 씁니다.
콘솔판 클라이언트는 `--config <경로>` 로 지정합니다.

### S3 보관 (관리자 전용, 선택)

`[s3]` 설정과 자격증명은 관리자 PC 에만 둡니다. 필요한 권한은 보관 prefix 에 대한
`s3:PutObject`, `s3:GetObject` 와 버킷의 `s3:ListBucket` 입니다.
버킷은 퍼블릭 액세스 차단, 기본 암호화, 버전 관리(증적 위·변조 방지)를 켜 두는 것을 권장합니다.
SSO 등 임시 자격증명은 `AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN` 환경변수로 전달합니다.

## 취약점 조치

클라이언트(앱의 `취약점 조치`, 콘솔판의 `--fix`)에서 수행합니다. 관리자 앱은 조치 이력만 조회합니다.

| 항목 | Windows | macOS |
|---|---|---|
| PC-01~03 패스워드 정책 | 자동 (`net accounts`, 복잡성, 암호 만료 제한 해제) | 자동 (로그인 계정에 `pwpolicy` 계정 정책 적용: 영문·숫자·특수문자 포함 8자 이상) |
| PC-04 Guest 계정 | 자동 | 자동 |
| PC-05 자동 로그인 | 자동 | 자동 |
| PC-06 화면 잠금 | 자동 (화면 보호기·대기 시간·암호 보호) | 자동 (화면 보호기·디스플레이 끄기 시간). '암호 요구: 즉시' 는 직접 |
| PC-08 원격 접속 | 자동 (**기본 선택 해제** — 원격 지원 차단 주의) | 설정 화면 안내 |
| PC-09 방화벽 | 자동 | 자동 |
| PC-14 자동 실행 | 자동 | 해당없음 |
| PC-15 OS 보호 기능 | 자동 (UAC 는 재시작 후 적용) | 설정 화면 안내 |
| PC-07 공유 폴더 | 기본 공유 제거 자동 (**기본 선택 해제**, `AutoShareWks=0`). 사용자 공유는 안내 | 설정 화면 안내 |
| PC-18 복구 콘솔 자동 로그온 | 자동 | 해당없음 |
| PC-19 불필요한 서비스 | 자동 (**기본 선택 해제** — 중지·사용 안 함) | 해당없음 |
| PC-22 브라우저 임시 파일 | 자동 (종료 시 임시 인터넷 파일 삭제 정책) | 해당없음 |
| PC-23 원격 지원 | 자동 (**기본 선택 해제**) | 해당없음 |
| PC-10, 11, 12, 13, 16, 17, 20, 21, 24 | 설정 화면 안내 | 설정 화면 안내 |

- 자동 조치는 **선택한 항목만** 실행하며, 실행 전 변경 내용을 보여 주고 확인을 받습니다.
- 관리자 권한은 macOS 의 시스템 암호 창, Windows 의 UAC 로 그때만 얻습니다.
- 조치 결과는 스크립트 출력이 아니라 **조치 후 재진단**으로 판정합니다. 해결되지 않은 항목은 그대로 `취약` 으로 남습니다.
- 조치 이력(항목, 조치 내용, 조치 전/후 판정, 조치 전 현황, 시각)은 결과 JSON 의 `remediations` 에 기록되고,
  관리자 앱의 PC 상세와 `summary.csv` 의 `조치이력`, `report.html` 에 표시됩니다.
- 디스크 암호화(복구 키 관리 필요), 공유 폴더·소프트웨어 삭제, OS 업데이트처럼 되돌리기 어렵거나 사람의 판단이 필요한 항목은 자동 조치하지 않습니다.
- 자동 되돌리기 기능은 없습니다. 되돌릴 때는 조치 이력의 `before_current` 값을 참고해 직접 설정합니다.

콘솔판: `isms-client --fix` (번호를 골라 조치), `isms-client --fix -y --name … --email …` (기본 선택 항목을 질문 없이 조치)

## 진단 항목 (Windows / macOS 공통 코드)

| 코드 | KISA | 항목 | ISMS-P | Windows | macOS |
|---|---|---|---|---|---|
| PC-01 | PC-01 | 패스워드 최대 사용 기간 (90일) | 2.5.4 | 로컬 보안 정책 | pwpolicy |
| PC-02 | PC-02 | 패스워드 길이·복잡도 (3종 8자 또는 2종 10자 이상) | 2.5.4 | 로컬 보안 정책 | pwpolicy |
| PC-03 | - | 계정 잠금 임계값 | 2.5.4 | 로컬 보안 정책 | pwpolicy |
| PC-04 | - | Guest 계정 비활성화 | 2.5.1 | 로컬 계정 | 게스트 사용자 |
| PC-05 | PC-12 | 자동 로그인 금지 | 2.10.6 | Winlogon | loginwindow |
| PC-06 | PC-16 | 화면보호기(화면 잠금, 10분) | 2.10.6 | 화면 보호기 / 비활성 잠금 정책 | 화면 보호기·디스플레이 끄기·암호 요구 |
| PC-07 | PC-04 | 불필요한 공유 폴더 | 2.10.6 | 사용자 공유 + 기본 공유(C$, ADMIN$) | 파일 공유 |
| PC-08 | - | 원격 접속 서비스 | 2.6.6 | RDP, OpenSSH | SSH, 화면 공유, 원격 관리 |
| PC-09 | PC-15 | 호스트 방화벽 | 2.10.6 | Windows 방화벽 | 응용 프로그램 방화벽 |
| PC-10 | PC-13 | 백신 설치·최신 업데이트 | 2.10.9 | 보안 센터, Defender | 백신 앱, 보안 확장 |
| PC-11 | PC-10 | 보안패치·자동 업데이트 | 2.10.8 | 최근 패치 일자 | 미적용 업데이트 |
| PC-12 | PC-11 | OS 기술지원 종료(EOS) | 2.10.8 | 빌드별 종료일 | 메이저 버전 |
| PC-13 | - | 디스크 암호화 | 2.10.6 | BitLocker | FileVault |
| PC-14 | PC-17 | 이동식 미디어 자동실행 방지 | 2.10.7 | AutoRun/AutoPlay | 해당없음 |
| PC-15 | - | OS 보호 기능 | 2.10.9 | UAC, SmartScreen | SIP, Gatekeeper |
| PC-16 | - | 관리자 권한 계정 현황 | 2.5.5 | Administrators | admin 그룹 (수동) |
| PC-17 | PC-06 | 비인가 소프트웨어(메신저 등) | 2.10.6 | 설치 프로그램 | 응용 프로그램 |
| PC-18 | PC-03 | 복구 콘솔 자동 로그온 금지 | 2.10.6 | SecurityLevel | 해당없음 |
| PC-19 | PC-05 | 불필요한 서비스 | 2.10.6 | 설정의 서비스 목록 실행 여부 | 해당없음 |
| PC-20 | PC-07 | NTFS 파일 시스템 | 2.10.6 | 고정 디스크 파일 시스템 | 해당없음 |
| PC-21 | PC-08 | 멀티 부팅 금지 | 2.10.6 | 부팅 항목 수 (관리자 권한 필요) | 해당없음 |
| PC-22 | PC-09 | 브라우저 종료 시 임시 파일 삭제 | 2.10.6 | 인터넷 옵션, Edge 정책 | 해당없음 |
| PC-23 | PC-18 | 원격 지원 금지 | 2.6.6 | 원격 지원 정책 | 해당없음 |
| PC-24 | PC-14 | 백신 실시간 감시 | 2.10.9 | 보안 센터, Defender | 보안 확장 |

- `KISA` 열은 KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026) PC 분야 항목 코드입니다.
  매핑과 기준은 가이드의 비공식 변환본을 참고해 작성했으므로, 심사 증적으로 쓰기 전에 **공식 PDF 와 대조**하세요.
- PC-19 의 기본 서비스 목록은 가이드의 예시 중 OS 동작에 필수적인 서비스를 뺀 것입니다. `[software] unnecessary_services` 로 조정합니다.
- PC-07 에서 기본 공유를 대상에서 빼려면 `[policy] check_default_shares = false` 로 설정합니다.

결과 값: `PASS`(양호) / `FAIL`(취약) / `MANUAL`(수동 확인) / `NA`(해당없음)

## JSON 형식 (schema_version 2.0)

```json
{
  "schema_version": "2.0", "tool_version": "1.0.0",
  "report_id": "20261230133642-HOSTNAME",
  "diagnosed_at": "2026-12-30T13:36:42+09:00",
  "subject": { "user_name": "홍길동", "email": "hong@example.com" },
  "device": { "hostname": "", "os_family": "windows|macos", "os_name": "", "os_version": "", "os_build": "",
              "login_account": "", "ip_address": "", "ip_candidates": [], "mac_address": "",
              "serial_number": "", "model": "", "elevated": false },
  "summary": { "total": 24, "pass": 0, "fail": 0, "manual": 0, "na": 0, "score": 0.0 },
  "items": [ { "code": "PC-01", "category": "", "title": "", "isms_p": "", "kisa": "", "criteria": "",
               "result": "PASS", "result_label": "양호", "current": "", "remediation": "" } ],
  "facts": { "installed_software": [], "...": "OS 별 조회값 원본" },
  "remediations": [ { "code": "PC-09", "title": "", "action": "", "applied_at": "",
                      "before": "FAIL", "after": "PASS", "before_current": "" } ]
}
```

- `facts`: 진단 시점에 조회한 값 원본. Windows 는 수집 스크립트(`src/checks/collect.ps1`)의 출력, macOS 는 명령 출력(`src/checks/macos.rs` 의 `Facts`)입니다.
  관리자는 이 값을 현재 기준으로 판정합니다. 계정명·공유 폴더·서비스·설치 프로그램 목록이 들어 있으므로 결과 파일은 암호화해 다루세요.
- `items`, `summary`: 진단 당시 클라이언트가 가진 기준으로 판정한 참고값.

암호화된 파일(`.json.age`)은 위 JSON 을 그대로 age 형식으로 감싼 것입니다.

## 빌드

```
cargo test                                   # 판정 로직 단위 테스트
cargo build --release                        # 콘솔판 → target/release/isms-client, isms-admin

# 앱 (Tauri v2). Node.js 가 있으면 CLI 설치 없이 npx 로 빌드할 수 있습니다.
cd apps/client/src-tauri && npx @tauri-apps/cli@2 build    # 임직원용
cd apps/admin/src-tauri  && npx @tauri-apps/cli@2 build    # 관리자용
# 결과물: target/release/bundle/  (macOS: .app/.dmg, Windows: .exe 설치 파일/.msi)
```

### 배포본 빌드 (CI)

임직원에게 배포하는 클라이언트는 공개키와 판정 기준을 **실행 파일에 내장**해 빌드합니다.

| 환경변수 | 내용 |
|---|---|
| `ISMS_RECIPIENT` | 관리자 공개키(`age1pq…`). 결과 파일 암호화에 사용 |
| `ISMS_DEFAULT_CONFIG` | 내장할 설정 파일 경로(`[policy]`, `[software]` 등). S3 자격증명이 들어 있으면 빌드가 실패합니다 |

```
ISMS_RECIPIENT="age1pq…" ISMS_DEFAULT_CONFIG=./company.toml cargo build --release
```

- 설정을 내장한 콘솔판 클라이언트는 실행 파일 옆의 `isms-pc-check.toml` 을 읽지 않습니다 (`--config <경로>` 를 명시한 경우만 예외).
  앱은 `판정 기준 파일 불러오기` 로 받은 파일을 우선합니다. 어느 쪽이든 최종 판정은 관리자가 조회값으로 다시 합니다.
- 공개키만 내장하고 설정을 내장하지 않으면 기존처럼 설정 파일을 읽습니다.
- GitHub Actions 워크플로 `.github/workflows/release.yml` 이 macOS(유니버설)와 Windows 배포본을 함께 만듭니다.
  1. 저장소 `Settings > Secrets and variables > Actions > Variables` 에 `ISMS_RECIPIENT` (필수), `ISMS_DEFAULT_CONFIG` (선택, toml **내용**) 등록
  2. (선택) macOS 서명·공증용 Secrets 등록: `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`
  3. Actions 탭에서 수동 실행하거나 `main` 에 푸시하거나 `v1.0.0` 형식의 태그를 푸시
  4. 실행 결과의 Artifacts 에서 콘솔판, `.dmg`, Windows 설치 파일을 내려받아 배포
- 워크플로는 공개키가 없으면 실패하고, 빌드한 클라이언트로 실제 진단을 돌려 결과가 암호화되는지 확인합니다.
- Windows 코드 서명은 인증서 형태(파일, HSM, 클라우드 서명)에 따라 달라 워크플로에 넣지 않았습니다. 인증서가 정해지면 `tauri.conf.json` 의 `bundle.windows` 서명 설정을 추가하세요.
- **개인키(`isms-admin.key`)는 저장소·CI 에 올리지 않습니다.**

- 앱은 **빌드하는 OS 용**으로만 만들어집니다. Windows 설치 파일은 Windows PC(또는 CI 의 Windows 러너)에서 같은 명령으로 빌드합니다.
  Windows 빌드에는 Rust(MSVC), Visual Studio C++ 빌드 도구가 필요하고, 실행에는 WebView2 런타임이 필요합니다(Windows 11 기본 탑재).
- 화면은 `apps/*/ui/` 의 정적 HTML/CSS/JS 이며 별도 프런트엔드 빌드 단계가 없습니다.
- 배포 전 `apps/*/src-tauri/tauri.conf.json` 의 `identifier`(현재 `com.ismspccheck.*`)를 회사 도메인으로 바꾸세요.
  바꾸면 위 표의 데이터 폴더 이름도 함께 바뀝니다.
- 전사 배포 시 코드 서명이 필요합니다. 서명이 없으면 macOS 는 Gatekeeper 가 실행을 막고 Windows 는 SmartScreen 경고가 뜹니다.
  (macOS: Developer ID 서명 + 공증, Windows: 코드 서명 인증서)
- macOS 유니버설 앱: `npx @tauri-apps/cli@2 build --target universal-apple-darwin`
