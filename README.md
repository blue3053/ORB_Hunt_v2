# ORBHunt 방어 연구 데이터 파이프라인 (Defensive Research Data Pipeline)

이 저장소는 ORBHunt 논문을 위한 방어 연구 데이터 파이프라인을 구현합니다. 이 파이프라인은 출처가 명시된 위협 인텔리전스(CTI) 지표를 수집하고, Censys를 사용하여 과거 이력을 매칭하며, 후보군 수집을 위한 적응형 피벗(Adaptive Pivot)을 수행하고, Stage 1 허용 목록(Allowlist) 및 Stage 2 다중 피처 스코어링을 통해 후보 인프라를 채점합니다.

---

## 안전 및 윤리 제약 조건
* **능동 스캔 금지 (No Active Scanning):** 본 파이프라인은 로컬 데이터베이스, CTI 보고서 및 Censys 검색 과거 이력 API만을 사용하여 완전히 수동적(Passive)으로 작동합니다.
* **피해자 노출 방지 (No Victim Exposure):** 감염된 것으로 의심되는 피해자 IP는 모든 논문용 보고서 및 내보내기 파일에서 기본적으로 마스킹(Redacted) 처리됩니다.
* **접근 제어 (Access Control):** 원본 IoC 파일은 데이터 디렉토리에 안전하게 저장되며 공공 테이블에 직접 노출되지 않습니다.

---

## 설치 방법

패키지를 편집 가능한 모드(Editable Mode)로 설치합니다:
```powershell
pip install -e .
```

---

## 저장소 구조 (Repository Structure)

```
├── configs/                  # 파이프라인 가중치, 허용 목록 및 데이터 소스 설정 파일
├── data/                     # 원본(Raw), 중간(Interim), 가공(Processed), 마스킹(Redacted) 데이터 테이블
├── data_registry/            # positive_sources, 허용 목록 및 스키마 추적 파일
├── docs/                     # 파이프라인 실행 가이드 및 프롬프트/설계 이력 문서
├── experiments/              # 베이스라인 보고서 및 어블레이션(Ablation) 로그
├── claim_review/             # 검증 매트릭스 및 미해결 지표 로그
├── src/orbhunt/              # 메인 코드베이스 패키지
└── tests/                    # 단위 테스트 스위트
```

---

## 실행 가이드 (Execution Guide)

파이프라인 단계를 순차적으로 실행하십시오:

### 1. 긍정 지표 세트 빌드 (Build Positive Set)
원본 CTI 피드를 수집하고 정형화하여 중복을 제거한 긍정 지표 라벨 세트를 생성하고 필드를 검증하며 UTC 시간대를 강제합니다.
```powershell
orbhunt build-positive-set --sources data_registry/positive_sources.csv --raw-dir data/raw/cti --out data/processed/cti/positive_set.parquet --redacted-out data/redacted/cti/positive_set_redacted.csv --policy configs/labeling_policy.yaml
```

### 1b. CTI2 ORB Report Set
Use the CTI2 manifest workbook and keep outputs separate from the default CTI set.
```powershell
orbhunt build-cti2-positive-set --manifest "data/raw/cti2/ORB 보고서.xlsx" --raw-dir data/raw/cti2 --out data/processed/cti2/positive_set.parquet --redacted-out data/redacted/cti2/positive_set_redacted.csv
```
If `pyarrow` is not installed, the CTI2 build still writes `data/processed/cti2/positive_set.csv` as the full output CSV next to the Parquet target.

For paper comparisons, keep the cohorts separate end-to-end:
```powershell
orbhunt enrich-positive-censys --dataset-id cti --mode api
orbhunt enrich-positive-censys --dataset-id cti2 --mode api
orbhunt collect-candidates --dataset-id cti
orbhunt collect-candidates --dataset-id cti2
orbhunt run-stage1-stage2 --dataset-id cti
orbhunt run-stage1-stage2 --dataset-id cti2
```

### 2. Censys 과거 관측 데이터 매칭 (Match with Censys Historical Observations)
긍정 지표 시드(Seed)의 최초 탐지일자(`first_seen`) 전후 기간의 Censys 과거 관측 기록을 매칭하여 채웁니다.
API 기반 쿼리 방식 또는 대용량 파일에서 OOM 에러를 방지하는 로컬 Censys 스냅샷의 아웃오브코어(Out-Of-Core) 스트리밍 방식을 모두 지원합니다.
```powershell
# API 모드 (CENSYS_API_ID 및 CENSYS_API_SECRET 환경 변수 설정 필요)
orbhunt enrich-positive-censys --dataset-id cti --mode api --config configs/censys.yaml

# API 접속 없이 로컬 모의 데이터로 확인
orbhunt enrich-positive-censys --dataset-id cti --mode dry-run --config configs/censys.yaml

# 로컬 스냅샷 모드 (아웃오브코어 스트리밍)
orbhunt enrich-positive-censys --dataset-id cti --mode snapshot --snapshot-dir data/raw/censys/snapshots --config configs/censys.yaml
```

### 3. 후보군 발굴 (Candidate Discovery / Adaptive Pivots)
유사한 JARM, 인증서 CN, 배너 패밀리 등의 속성을 검색 키로 삼아 Censys로부터 유사한 잠재적 위협 인프라 후보군을 수집하는 검색 쿼리를 실행합니다.
```powershell
orbhunt collect-candidates --dataset-id cti --dry-run --config-dir configs --output-dir data
```

### 4. Stage 1 허용 목록 필터링 및 Stage 2 스코어링
알려진 CDN, 클라우드 제공업체, VPN, Tor exit 노드, 스캐너 등을 필터링(Stage 1)하고, 남은 후보군에 대해 보안 특징 벡터를 산출하여 가중치 기반 신뢰도 점수를 계산(Stage 2)합니다.
```powershell
orbhunt run-stage1-stage2 --dataset-id cti --config-dir configs --output-dir data
```

---


## 개발 및 테스트 (Development & Testing)

테스트 스위트를 실행합니다:
```powershell
pytest -v
```
테스트 스위트 내부의 모든 API 연동은 `pytest-mock` 또는 `responses`를 사용하여 완전히 모킹되어 있습니다.
