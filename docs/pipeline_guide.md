# ORBHunt 파이프라인 초보자용 상세 실행 매뉴얼

이 매뉴얼은 파이썬(Python) 및 명령 프롬프트 환경이 낯선 초보자 분들도 **ORBHunt Defensive Research Data Pipeline**을 쉽게 설치하고, 설정하며, 단계별로 실행하여 최종 결과물까지 얻을 수 있도록 돕기 위해 작성되었습니다.

---

## 1. 💡 ORBHunt 파이프라인이란 무엇인가요?

**ORBHunt**는 인터넷상에서 은밀히 작동하는 공격자들의 통신 중계 인프라(이를 **ORB - Operational Relay Box**라고 부릅니다)를 탐지하고 분석하기 위한 방어 연구용 데이터 수집 및 점수 산출(Scoring) 시스템입니다.

이 파이프라인은 다음과 같은 핵심 역할을 수행합니다:
1. 여러 보안 보고서(CTI 피드)로부터 알려진 공격자 IP 목록을 긁어모아 정제합니다. (**1단계: 긍정 지표 구축**)
2. Censys라는 인터넷 스캔 검색 엔진을 연동하여, 해당 IP들이 활성화되었던 당시에 어떤 특성(포트, 인증서, 장비 이름 등)을 가졌는지 과거 관측 데이터를 매칭합니다. (**2단계: 과거 데이터 매칭**)
3. 찾아낸 특징을 검색 키로 삼아, 인터넷상에서 유사한 특징을 보이는 잠재적 공격자 후보들을 대규모로 수집합니다. (**3단계: 후보군 발굴**)
4. 수집한 후보군 중에서 합법적인 클라우드나 일반 인터넷 노드들을 걸러내고(Stage 1), 남은 후보군에 대해 공격 인프라일 확률을 점수로 환산합니다(Stage 2). (**4단계: 필터링 및 스코어링**)
5. 최종 분석 보고서를 내보낼 때, 무고하게 좀비 PC로 해킹당해 사용된 일반 사용자(피해자, Victim)의 IP 주소를 안전하게 마스킹(숨김) 처리합니다. (**5단계: 마스킹 보고서 출력**)

---

## 2. 🛠️ 1단계: 파이썬 및 가상 환경 준비하기 (Prerequisites)

파이프라인을 실행하기 위해 컴퓨터에 **파이썬(Python)**이 설치되어 있어야 하며, 독립된 실행 환경을 보장하기 위해 **가상 환경(Virtual Environment)**을 구축하는 것이 권장됩니다.

### 2.1. 파이썬 설치 확인
1. **Windows PowerShell** 또는 **명령 프롬프트(cmd)** 창을 엽니다.
2. 아래 명령어를 실행하여 파이썬 버전을 확인합니다:
   ```powershell
   python --version
   ```
   *(버전이 `3.8` 이상이어야 합니다. 파이썬이 설치되어 있지 않다면 공식 홈페이지에서 설치해 주세요.)*

### 2.2. 가상 환경 생성 및 활성화
프로젝트 폴더 구조가 꼬이지 않도록 독립된 환경을 만듭니다:
```powershell
# 1. 가상 환경 폴더(.venv) 생성
python -m venv .venv

# 2. 가상 환경 활성화 (Windows PowerShell 기준)
.venv\Scripts\Activate.ps1
```
* 활성화에 성공하면 줄 맨 앞에 `(.venv)` 표시가 나타납니다.
* *참고: PowerShell 실행 권한 오류가 발생하면 `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process` 명령을 먼저 실행하고 활성화를 다시 시도하십시오.*

---

## 3. 📦 2단계: 패키지 설치 및 환경 변수 설정

### 3.1. 패키지 설치
이 프로젝트는 `pyproject.toml`을 기반으로 한 파이썬 패키지입니다. 프로젝트 폴더의 루트(가장 상위 폴더)에서 아래 명령어를 실행해 필요한 패키지들을 한 번에 설치합니다:
```powershell
pip install -e .
```
* `-e` 옵션은 개발자 모드(Editable)로 설치하여, 코드를 수정해도 패키지를 다시 설치할 필요 없이 즉시 반영되도록 합니다.

### 3.2. Censys API 키 설정 (선택 사항)
2단계와 3단계에서 Censys 플랫폼 검색 엔진의 실시간 데이터를 직접 쿼리하여 매칭하고 싶다면 API 키를 등록해야 합니다. (실제 키가 없어도 시뮬레이션 기능인 `--dry-run` 모드로 완벽하게 실습이 가능합니다.)

1. 프로젝트 폴더 루트에 있는 `.env.example` 파일을 복사하여 `.env` 파일을 만듭니다.
2. `.env` 파일 메모장으로 열고 다음과 같이 본인의 Censys API ID와 Secret Key를 입력합니다:
   ```env
   CENSYS_API_ID="본인의_CENSYS_API_아이디"
   CENSYS_API_SECRET="본인의_CENSYS_비밀키"
   ```

---

## 4. 🔄 파이프라인 전체 데이터 흐름도

각 단계가 성공적으로 완료되면 하위의 가공 폴더(`data/processed/` 또는 `data/redacted/`)에 파일들이 누적됩니다. 전체 데이터 흐름은 다음과 같습니다:

```mermaid
graph TD
    RawCTI["1. Raw CTI Feeds<br>(data/raw/cti/)"]
    -->|1. build-positive-set| PositiveSet["2. positive_set.parquet<br>(CTI 수집 & 표준화 완료)"]
    
    PositiveSet -->|2. enrich-positive-censys| FeatureVectors["3. positive_feature_vectors.parquet<br>(Censys 과거 속성 결합)"]
    
    FeatureVectors -->|3. collect-candidates| CandidateObs["4. candidate_observations.csv<br>(JARM/인증서 기반 후보 수집)"]
    
    CandidateObs -->|4. run-stage1-stage2| ScoredFeatures["5. feature_vectors.csv<br>(Stage 1 필터링 & Stage 2 점수 환산 완료 최종 본)"]
```

---

## 5. 🚀 3단계: 파이프라인 단계별 실행 가이드

가상 환경이 활성화된 상태에서 아래 명령어들을 순차적으로 실행하십시오.

---

### 1단계: Positive Set 빌드 (CTI 수집 및 중복 제거)
* **목적**: `data/raw/cti/` 폴더에 있는 PDF, CSV, STIX(JSON), MISP(JSON) 등 제각각인 원본 위협 보고서를 읽고, IP 및 포트 등 위협 지표를 단일 표준 형식(UTC 시간대 강제 적용)으로 정형화하여 병합합니다.
* **명령어**:
  ```powershell
  # 전체 데이터로 실행 (시뮬레이션 모드)
  orbhunt build-positive-set --config-dir configs --output-dir data --dry-run

  # 실제 파일로 빌드 및 내보내기 수행 (기본 모드)
  orbhunt build-positive-set --config-dir configs --output-dir data
  ```
* **결과 확인**:
  * 생성된 파일: `data/processed/positive_set.parquet` (압축된 데이터 포맷) 및 `data/processed/positive_set.csv` (엑셀로 열어볼 수 있는 포맷)
  * 피해자 보호 1차 마스킹 파일: `data/redacted/positive_set_redacted.csv`
* **초보자 팁**: 파일이 올바르게 만들어졌는지 탐색기로 `data/processed/` 폴더에 들어가 확인해 보세요.

---

### 2단계: Censys 과거 관측 데이터 매칭 (Enrichment)
* **목적**: 1단계에서 빌드된 위협 지표들의 최초 탐지일자(`first_seen`) 전후 시간대에 Censys 검색엔진 상에서 실제로 관측되었던 호스트 데이터(배너 문구, 포트 상태, TLS/JARM 정보, ASN 정보 등)를 연동하여 결합시킵니다.
* **명령어**:
  ```powershell
  # 1. API 접속 없이 로컬 샘플 데이터로 기능 확인 (Dry-run)
  orbhunt enrich-positive-censys --mode dry-run --config configs/censys.yaml --positive-set data/processed/positive_set.parquet

  # 2. (API 키 등록 시) 실제 Censys 클라우드 API를 연동하여 조회
  orbhunt enrich-positive-censys --mode api --config configs/censys.yaml --positive-set data/processed/positive_set.parquet

  # 3. 로컬에 저장된 대용량 스냅샷 파일들을 스트리밍으로 연동할 때 (대량 데이터용)
  orbhunt enrich-positive-censys --mode snapshot --snapshot-dir data/raw/censys/snapshots --positive-set data/processed/positive_set.parquet
  ```
* **결과 확인**:
  * 생성된 파일: `data/processed/positive_feature_vectors.parquet` (Censys 스캔 속성이 결합된 최종 특징 벡터 파일)
  * 오류 및 미해결 로그: `claim_review/unresolved_claims.md`에 매칭 실패 정보 기록

---

### 3단계: 후보군 발굴 (Adaptive Pivots)
* **목적**: 2단계에서 확보된 공격자 특징(예: 특이한 JARM 해시값, 특정 인증서 이름 등)을 추적 키로 삼아 전 세계 호스트 중 이와 똑같거나 유사한 공격 후보 인프라 풀(Candidate Pool)을 수집합니다.
* **명령어**:
  ```powershell
  # 1. API 접속 없이 시뮬레이션 동작
  orbhunt collect-candidates --config-dir configs --output-dir data --dry-run

  # 2. 로컬 Censys 전체 스냅샷 파일(jsonl)에서 고속 스트리밍 매칭 후보 수색
  orbhunt collect-candidates --config-dir configs --output-dir data --local-snapshot data/raw/censys_snapshot.jsonl
  ```
* **결과 확인**:
  * 생성된 파일: `data/processed/candidate_observations.csv` (발굴된 잠재적 위협 후보 호스트 목록)
  * 생성된 쿼리 이력: `data_registry/censys_queries.csv`에 어떤 검색 규칙으로 후보들을 찾아냈는지 이력이 기록됩니다.

---

### 4단계: Stage 1 필터링 및 Stage 2 다중 피처 스코어링
* **목적**: 찾아낸 후보 중에서 정상적인 상용 클라우드 서비스(AWS, GCP 등)나 CDN 대역, Tor exit 노드, VPN 대역들을 걸러내고(Stage 1), 공격 도구 고유의 특징(라우터 배너 문구, 짧은 인증서 만료 기간 등)을 분석하여 최종 위험 점수를 계산합니다(Stage 2).
* **명령어**:
  ```powershell
  orbhunt run-stage1-stage2 --config-dir configs --output-dir data
  ```
* **결과 확인**:
  * 생성된 파일: `data/processed/feature_vectors.csv` (필터링 여부 및 스코어 세부 내역 점수가 기록된 최종 테이블)
  * 각 행에는 `stage2_score`(총점) 및 `stage2_score_band`(`low`, `medium`, `high`, `very_high`) 점수대가 출력됩니다.
---

## 6. 🔍 시스템 정상 작동 여부 검증 (Testing)

시스템 전체에 문제가 없는지(코드 오류, 경로 오류 등) 자동으로 검증하려면 **단위 테스트 스위트**를 실행하면 됩니다:
```powershell
pytest -v
```
* **성공적인 출력 화면**:
  ```text
  Collected 24 items
  tests\test_adaptive_pivots.py ..                                         [  8%]
  tests\test_censys_response_parsers.py .....                              [ 29%]
  ...
  ============================= 24 passed in 2.01s ==============================
  ```
  *(24 passed가 표시되면 모든 프로그램이 완벽하게 정상 동작 중인 것입니다.)*

---

## 7. ❓ 자주 묻는 질문 (FAQ) 및 문제 해결

### Q1. Censys API 쿼리 중 "429 Too Many Requests" 오류가 발생합니다.
* **원인**: API 호출 횟수 제한(Rate Limit)을 초과한 경우입니다.
* **해결책**: 본 파이프라인의 `CensysClient`에는 자동으로 대기 시간을 늘려가며 다시 시도하는 **지수 백오프(Exponential Backoff)** 기능이 내장되어 있습니다. 프로그램이 멈추지 않고 스스로 잠시 대기한 후 자동으로 조회를 재개하므로, 강제로 중단하지 마시고 기다려 주시면 됩니다.

### Q2. 로컬 스냅샷을 돌릴 때 컴퓨터가 멈추거나 메모리가 부족(OOM)해집니다.
* **원인**: 수 GB에 달하는 Censys 원본 JSON 스냅샷 파일을 한 번에 메모리에 올리려고 시도할 때 발생합니다.
* **해결책**: 명령어 실행 시 `--mode snapshot` 또는 `--local-snapshot` 옵션을 적극 활용하십시오. 이 프로젝트는 **아웃오브코어(Out-Of-Core)** 스트리밍 처리를 구현하여, 파일에서 데이터를 한 줄씩 읽어가며 비교 연산을 수행하므로 메모리 사용량이 극도로 낮게 통제됩니다.

### Q3. 점수가 이상하게 낮게 나옵니다. 점수 산출 가중치를 바꿀 수 있나요?
* **원인/해결책**: 네, 가능합니다. `configs/scoring_weights.yaml` 파일을 열면 디바이스 배너 가중치, ASN 평판 가중치 등이 상세하게 적혀 있습니다. 이 텍스트 파일을 편집하여 자신만의 분석 로직에 맞게 가중치를 조정할 수 있습니다.
