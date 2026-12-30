# AI-SecGuard v0.2.0

Linux 보안 설정 수집 → 규칙 기반 판정 → MySQL 저장 → 대시보드 시각화 → 관리자 검토 및 재점검을 위한 로컬 보안점검 프로토타입입니다.

서버 인프라 취약점 진단 과정을 학습하고, 설정을 수집해 판정한 결과를 저장·비교하는 흐름을 하나의 도구로 구현한 프로젝트입니다. AI는 점검 결과에 관한 관리자 검토 의견을 제공하며, 취약 여부와 보안점수는 규칙 엔진이 결정합니다.

v0.2.0은 MySQL 8.4로 전환하고, **Ollama 로컬 LLM 분석 및 MySQL 자동 저장** 기능을 제공합니다. 외부 유료 AI API는 호출하지 않습니다. 모델 다운로드 및 패키지 설치에는 인터넷 연결이 필요할 수 있습니다.

## 주요 기능

- Linux 보안 설정 10개 항목 점검: SSH 4개, 계정 1개, 파일 권한 3개, 비밀번호 정책 2개.
- 읽기 전용 수집기와 JSON 반입을 통한 규칙 기반 취약·양호·미확인 판정.
- MySQL 기반 자산 관리, 취약점 관리, 점검 이력 및 관리자 조치 상태 관리.
- Ollama를 활용한 취약 항목별 AI 검토 의견, 조치 후 검증 방법, 변경 전 주의사항 제공.
- AI 응답의 JSON 구조, 점검 ID의 누락·중복, 필수 필드 및 길이 검증.
- 위험도별 AI 분석 카드, 점검 상세 및 인쇄/PDF 보고서.
- 동일한 점검 기준을 사용한 보안 조치 전후 이력 비교.

## 기술 스택 및 구조

| 구분 | 기술 |
|---|---|
| 백엔드 | Python 3.12, FastAPI, Uvicorn, Pydantic |
| 프론트엔드 | HTML, CSS, JavaScript |
| 저장소 | MySQL 8.4, MySQL Connector/Python |
| 실습 환경 | macOS, Docker Desktop, Linux 컨테이너 |
| AI | Ollama, qwen2.5:3b |
| 테스트 | unittest, FastAPI TestClient, httpx2, SQLite 테스트 어댑터, 모의 Ollama HTTP 응답 |

~~~text
승인된 Linux 환경 → 읽기 전용 수집기 → 증거 JSON
                                      ↓
웹 대시보드 / 보고서 ↔ FastAPI (규칙 엔진)
                          ↔ MySQL (점검 이력 및 AI 결과)
                          ↔ 로컬 Ollama (AI 분석 보조)
~~~

## 검증 결과 요약

| 검증 | 결과 |
|---|---|
| 자동화 테스트 (2026-12-29) | 12/12 통과 |
| SSH 설정 강화 전후 (격리된 Linux 컨테이너 실습) | 보안점수 69 → 100, 취약 항목 3 → 0 |
| 위 실습의 점검 범위 | 조치 전후 각각 10/10 (100%) |
| 로컬 AI 분석 | 취약 항목별 카드 표시 및 저장 결과 확인 |
| 실제 프로그램 | Mac에서 대시보드 실행과 보고서 인쇄/PDF 출력 확인 |

자세한 검증 방법과 적용 한계는 [검증 기록](docs/TEST_REPORT.md)을 참고하세요. 점수는 프로젝트 자체의 10개 규칙에 대한 결과이며 시스템 전체의 안전성을 보장하지 않습니다.

## 1. 설치하기 (MacBook)

Python 3.12 및 Docker Desktop이 설치된 환경을 기준으로 합니다. Ollama는 AI 분석 기능을 사용할 경우에만 필요합니다.

GitHub에서 내려받은 프로젝트를 별도 폴더에 두고, VS Code에서 해당 프로젝트 폴더를 연 뒤 터미널에서 실행할 수 있습니다.

기존 v0.1을 사용하는 경우 Desktop/AI-SecGuard 폴더를 삭제하거나 덮어쓰지 마세요. v0.1 웹 서버를 Control+C로 종료하고, v0.2.0 프로젝트를 별도 폴더에 둡니다. 신규 사용자는 v0.1 없이 설치할 수 있습니다.

프로젝트를 Desktop/AI-SecGuard-v0.2.0에 두었다면 다음을 한 줄씩 실행합니다. 다른 경로에 두었다면 해당 경로로 이동하세요. 이미 준비된 가상환경과 .env가 있는 경우 재생성할 필요는 없습니다.

~~~bash
cd ~/Desktop/AI-SecGuard-v0.2.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python configure.py
~~~

configure.py는 무작위 비밀번호 두 개를 권한 600인 .env에 저장합니다. 화면에 출력하지 않으며 기존 .env는 덮어쓰지 않습니다. MySQL root와 전용 앱 계정의 비밀번호를 분리합니다. .env를 공유하거나 Git에 올리지 마세요.

Docker Desktop을 실행한 뒤:

~~~bash
docker compose up -d
docker compose ps
~~~

MySQL 8.4 이미지가 다운로드되고 컨테이너가 생성됩니다. 상태가 healthy인지 확인합니다. 데이터는 이름 있는 Docker 볼륨에 저장됩니다. 호스트 127.0.0.1:3307에만 MySQL 포트를 바인딩하고 앱은 secguard_app 전용 계정을 사용합니다. 3307 포트 충돌 시 임의로 바꾸지 말고 compose.yaml과 secguard/config.py 두 설정을 함께 수정해야 합니다.

~~~bash
python verify_mysql.py
~~~

성공하면 MySQL 버전과 계정 정보가 보입니다. 이 명령은 DB를 수정하지 않습니다.

## 2. 기존 SQLite 점검 이력 이전 (최초 1회)

**선택 사항: 이전 버전의 SQLite 점검 이력을 가져오려는 사용자만 진행합니다.** 신규 사용자는 이 단계를 건너뛰세요. 이전하려면 v0.2.0 앱을 처음 실행하기 전에 진행해야 하며, v0.1 서버는 종료된 상태를 유지합니다. v0.1의 실제 위치에 맞게 경로를 확인합니다.

~~~bash
python migrate.py --source "$HOME/Desktop/AI-SecGuard/data/secguard.db"
~~~

- v0.1 원본은 읽기 전용으로 열고 quick_check 및 외래키를 확인합니다.
- settings, assets, scans, findings 레코드와 ID, 점검 시간, 점수, 판정, 조치 상태를 그대로 이전합니다.
- MySQL 대상이 완전히 비어 있을 때만 실행합니다.
- 모든 값이 원본과 같은지 비교하고 하나라도 다르면 데이터 삽입 트랜잭션을 롤백합니다.
- 기존 SQLite 파일은 수정하지 않습니다. 백업으로 계속 보관하세요.
- 마이그레이션 중 앱을 실행하지 마세요. MySQL에 데이터가 이미 있다면 임의 삭제 없이 중단합니다.
- 기존 v0.1 DB가 없는 신규 사용자는 migrate.py를 실행하지 않고 바로 다음 단계로 진행할 수 있습니다. 기본 시연 데이터가 생성됩니다.

~~~bash
python verify_mysql.py
~~~

마이그레이션을 실행했다면 여기서 assets, scans, findings의 개수를 확인합니다.

## 3. 대시보드 실행

~~~bash
python run.py
~~~

Safari/Chrome에서 http://127.0.0.1:8000 에 접속합니다. 상단의 데이터 범위에서 시연 데이터 또는 실제 수집을 선택합니다. 실제 수집은 JSON을 반입한 이후나 기존 이력이 이전된 경우 확인할 수 있습니다.

다음 실행은 신규 폴더에서 source .venv/bin/activate, docker compose up -d, python run.py 순서입니다. 웹 서버는 Control+C로 종료할 수 있습니다. DB는 docker compose stop으로 종료합니다. docker compose down -v 또는 Docker 볼륨 삭제는 저장 데이터를 삭제할 수 있으니 사용하지 마세요.

## 4. Ollama 모델 연동 (MySQL 검증 이후)

Ollama 공식 macOS 설치: https://ollama.com/download/mac

설치 후 Ollama를 실행하고 새 터미널에서 확인합니다.

~~~bash
ollama --version
~~~

로컬 전용 실행 권장: Ollama Desktop이 실행 중이면 메뉴에서 종료합니다. 별도 터미널에서 아래 명령을 실행하고 유지합니다. 기존 Ollama 서버가 11434번 포트를 이미 사용 중이라면 먼저 기존 서버를 종료하거나 로컬 전용 설정을 확인하세요.

~~~bash
OLLAMA_NO_CLOUD=1 OLLAMA_HOST=127.0.0.1:11434 ollama serve
~~~

다른 터미널에서 다음 명령을 실행합니다. 모델 파일은 약 1.9GB이며 첫 다운로드에 인터넷이 필요합니다.

~~~bash
ollama pull qwen2.5:3b
ollama list
~~~

참고: https://ollama.com/library/qwen2.5:3b 및 https://docs.ollama.com/faq

기존 AI-SecGuard 웹 서버를 Control+C로 종료하고, 프로젝트의 터미널에서 다시 실행합니다.

~~~bash
cd ~/Desktop/AI-SecGuard-v0.2.0
source .venv/bin/activate
export SECGUARD_OLLAMA_MODEL="qwen2.5:3b"
python run.py
~~~

취약 판정이 있는 시연 또는 실제 수집 점검 상세를 열고 '로컬 AI 분석 요청'을 선택합니다. 현재 run.py는 기본 모델로 qwen2.5:3b를 설정하며, 위 환경변수로 모델을 명시할 수 있습니다.
- 백엔드는 규칙에서 허용된 증거만 구성하여 127.0.0.1:11434/api/generate에 요청합니다. 원본 로그, 자산명·IP·계정명·비밀번호는 전송하지 않습니다.
- 취약 판정 항목의 ID와 review(관리자 검토 의견), verification(조치 후 검증 방법), caution(변경 전 주의사항)을 JSON으로 요청합니다.
- 응답의 JSON 구조, ID의 누락·중복·유효성, 필수 문자열, 최대 12,000자 제한을 검증합니다. 출력 한도 도달로 잘린 응답과 완료되지 않은 응답은 저장하지 않습니다.
- 검증을 통과한 응답을 MySQL analyses 테이블에 모델명과 분석 시각과 함께 저장합니다. 이 검증은 구조 및 완전성 검증이며, 생성 내용의 사실관계나 권고의 정확성을 보장하지 않습니다.
- 저장된 의견은 점검 상세의 위험도별 카드 및 보고서에서 확인할 수 있습니다. AI 재분석이 성공하면 같은 점검의 이전 분석 의견을 대체합니다.
- 모델 서버나 분석에 오류가 발생하면 기존 점검 결과와 기존 저장된 AI 의견은 변경되지 않습니다.
- 모델명은 환경변수로 설정하고 일반적인 cloud 태그를 거부합니다. 실제 로컬 전용 실행은 위의 Ollama 서버 설정이 필요하며, 앱에서 서버의 모든 설정을 자동 검증하지는 않습니다.
- AI는 새 취약점을 판정하거나 기존 판정, 점수, 관리자 조치 상태, 실제 시스템 설정을 변경하지 않습니다. 응답의 정확성은 관리자 검토가 필요합니다.
- 초기 모델 로딩과 생성은 시간이 걸릴 수 있으며 180초 연결/읽기 타임아웃을 설정했습니다. Mac 메모리와 모델에 따라 속도가 달라집니다.

Ollama가 없어도 규칙 기반 대시보드는 정상 동작합니다.

## 5. 실제 점검 및 실습

기존 10개 규칙과 증거 JSON 스키마를 유지합니다. 이전에 생성한 Docker 이미지와 호환되는 수집 JSON이 있다면 새 대시보드에서 해당 파일을 반입할 수 있습니다. 실제 수집 화면에서 Linux 자산 등록 후 JSON 반입을 선택하세요. 시연 데이터와 실제 수집을 분리하고 승인된 환경에서만 수집하세요.

실제 Linux 환경에서:

~~~bash
python3 secguard/collector.py --out evidence.json
~~~

Mac에서 컨테이너 자체의 설정을 수집하려면:

~~~bash
mkdir -p collector-output
docker build -f Dockerfile.collector -t secguard-collector .
docker run --rm --network none --read-only \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/collector-output:/out" \
  secguard-collector --out /out/evidence.json
~~~

기존 실습 이미지가 있다면 재빌드하지 않아도 됩니다. 기본 수집기 이미지에 SSH 서버가 설치되어 있지 않거나 권한이 제한된 경우 해당 항목은 미확인으로 표시될 수 있습니다. 수집기는 읽기 전용으로 실행되고 /etc/shadow의 내용은 읽지 않으며 계정 및 비밀번호 원문은 결과로 내보내지 않습니다. 이 컨테이너는 Mac 호스트가 아니라 컨테이너 자체를 보고합니다.

### SSH 보안 강화 실습 결과

2026-12-27에 Mac의 Docker 격리 환경에서 사전에 준비한 SSH 수집기 이미지와 강화 이미지를 사용하여 설정 변경 전후의 실제 증거 JSON을 수집했습니다. 호스트 Mac이나 외부 서버의 SSH 설정은 변경하지 않았습니다.

| 항목 | 강화 전 관찰값 | 강화 후 관찰값 | 자체 기준 |
|---|---|---|---|
| SSH-01 Root 직접 로그인 | without-password | no | PermitRootLogin = no |
| SSH-02 SSH 비밀번호 인증 | yes | no | PasswordAuthentication = no |
| SSH-04 인증 시도 제한 | 6 | 4 | MaxAuthTries ≤ 4 |
| 보안점수 | 69/100 | 100/100 | 동일 규칙으로 평가 |
| 취약 항목 수 | 3 | 0 | 10개 점검 항목 |
| 점검 범위 | 100% | 100% | 10/10 |

강화 이미지의 sshd 설정 구문 및 유효 설정을 확인한 후 새로 증거를 수집하여 같은 자산(LINUX-TEST-SSH)의 별도 점검 이력으로 반입했습니다. 기존 점검을 수정하거나 관리자 조치 상태만 바꿔 점수를 높인 것이 아닙니다. 강화 전후 이력은 각각 점검 #3, #4로 확인했습니다.

이 결과는 격리된 실습 컨테이너의 자체 정책 검증 결과입니다. SSH 접속 동작 전체나 모든 Linux 보안 항목을 검증한 것은 아닙니다.

## 6. 데이터 모델 및 점수

| 테이블 | 역할 |
|---|---|
| settings | 초기 시연/마이그레이션 표식 |
| assets | 자산 정보 및 유형 |
| scans | 점검 시각, 점수, 범위 |
| findings | 규칙 ID, 증거, 위험도, 판정 및 조치 표시 |
| analyses | 점검별 Ollama 모델명, AI 분석 의견과 저장 시각 |

assets → scans → findings/analyses는 외래키로 연결하며 삭제 시 연쇄 삭제됩니다. 점수는 기존 10개 자체 예시 정책 기준으로 양호 항목 가중치(High=5, Medium=3, Low=1)의 평가 가능 항목 대비 비율입니다. 미확인은 분모에서 제외하며 coverage로 함께 표시합니다. 공식 KISA/CIS 인증 점수, CVSS 혹은 현재 안전성을 보장하는 수치가 아닙니다. SSH 전역 설정뿐이며 Match별 문맥과 서비스 실제 활성 여부는 별도 점검 대상입니다. login.defs는 신규 계정의 기본 정책을 확인하며 기존 계정 별 상태를 보장하지 않습니다.

## 7. 중요한 파일

- compose.yaml: MySQL 8.4 컨테이너와 영속 볼륨, 루프백 포트.
- configure.py, secguard/config.py: DB 비밀번호 생성 및 로드.
- secguard/db.py: MySQL SQL, 테이블 생성, 트랜잭션 및 CRUD.
- migrate.py: SQLite를 읽기 전용으로 읽어 MySQL에 이전.
- verify_mysql.py: 실제 MySQL 연결 및 레코드 수 확인.
- secguard/ai.py: 최소 정보 프롬프트 생성, 로컬 Ollama 호출 및 JSON 응답 검증.
- secguard/rules.py, secguard/collector.py, secguard/schema.py: 규칙 판정, 실제 수집 및 입력 검증.
- secguard/app.py: 로컬 REST API.
- static/: 대시보드.
- tests/test_secguard.py: 규칙, AI 응답, 마이그레이션 및 API 테스트.
- lab/Dockerfile.hardened: 기존 SSH 실습 이미지를 기반으로 설정을 강화하는 Dockerfile.
- docs/TEST_REPORT.md: 자동화 테스트와 실제 실습 검증 결과.

## 8. 테스트와 한계

~~~bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
~~~

자동화 테스트는 격리된 SQLite 테스트 어댑터로 SQL/마이그레이션 로직과 API 흐름을 검증하고 Ollama HTTP 응답은 모의 처리합니다. 실제 실행에는 MySQL만 사용합니다. 2026-12-29 Mac의 프로젝트 가상환경에서 총 12개 테스트가 0.113초에 모두 통과했습니다. MySQL의 실제 연결, 대시보드, 로컬 AI 분석 저장 및 보고서 출력은 Mac의 실행 화면과 실습 이력으로 별도 확인했습니다. 자동화 테스트 통과가 실제 MySQL의 모든 SQL 방언·트랜잭션 또는 LLM 답변 정확도의 검증을 의미하지는 않습니다.

로컬 개인 프로토타입이며 인터넷 공개용이 아닙니다. 앱의 루프백 제한은 다중 사용자 인증을 대체하지 않습니다. 사용자 인증, 역할별 권한, TLS, 원격 수집, 자동 정기 점검, 공식 정책 매핑, AI 결과의 사실관계 검증은 향후 개선 사항입니다.

GitHub에는 소스코드와 시연용 예시만 공개하는 것을 원칙으로 하며, .env, 실제 수집 증거 JSON, 데이터베이스 파일, 가상환경 및 실습 대상의 민감정보는 공개하지 않습니다.

## 향후 계획 (v0.3.0)

v0.2.0의 기능과 검증 결과를 보존한 뒤 Linux 보안점검 항목을 확대하고, 관련 보안 가이드와 자체 규칙의 대응 관계를 검토할 계획입니다. 배포판별 차이, 수집 불가·미적용 처리, 규칙별 테스트와 AI 분석의 근거 일치 검증도 함께 개선할 예정입니다. 이 항목들은 v0.2.0에서 구현 완료된 기능이 아닙니다.
