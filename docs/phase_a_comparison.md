# PhaseA vs 현재 프로젝트(v2) 데이터 수집 및 처리 프로세스 비교 분석

이 보고서는 `PhaseA` 디렉토리에 정의된 초기 아키텍처와 현재 루트(`src/orbhunt`)에 구현되어 있는 고도화된 **ORBHunt Defensive Research Data Pipeline**의 데이터 수집, 검증, 매칭, 처리 흐름을 다차원적으로 비교 분석합니다.

---

## 1. 전반적인 아키텍처 및 파이프라인 흐름 비교

| 구분 | PhaseA (초기 모델) | 현재 프로젝트 (v2 모델) |
| :--- | :--- | :--- |
| **파이프라인 통합 수준** | 각 CTI 소스별로 CLI 명령을 각각 구동하여 개별 지표를 생성한 후, `integrate`로 사후 통합하는 구조 | `sources.yaml` 및 `positive_sources.csv` 설정을 바탕으로 전체 CTI 수집부터 정형화까지 한 번에 동작하는 통합 파이프라인 |
| **커맨드 인터페이스** | `orbhunt-a <source_name>` (cisa, lumen, fbi, sekoia, osint, integrate) | `orbhunt <subcommand>` (`build-positive-set` $\rightarrow$ `enrich-positive-censys` $\rightarrow$ `collect-candidates` $\rightarrow$ `run-stage1-stage2`) |
| **의존성 결합도** | 수집과 API 호출, 그리고 점수 계산이 다소 혼재되어 독립적인 테스트 및 확장이 제한적임 | 각 단계가 독립된 모듈 및 CLI 커맨드로 분리되어 데이터가 중간 테이블 형태로 아카이빙되며, 단계별 검증이 용이함 |

---

## 2. 데이터 모델 및 스키마 구조 비교

PhaseA에서는 하나의 `PositiveIndicator` 모델에 모든 데이터를 가볍게 담은 반면, 현재 프로젝트는 **데이터 생명주기**에 맞춘 다단계 Pydantic 스키마 모델을 구축하였습니다. 모든 datetime 필드는 `UTCBaseModel`을 상속받아 자동으로 UTC ISO 8601 형식(`%Y-%m-%dT%H:%M:%SZ`)으로 직렬화/역직렬화 및 유효성 검사가 강제됩니다.

```mermaid
graph TD
    %% PhaseA Schema
    subgraph PhaseA ["PhaseA 구조"]
        PA_Indicator["PositiveIndicator<br>(가벼운 dict 피처 포함)"]
    end

    %% Current Schema (v2)
    subgraph v2 ["현재 프로젝트 (v2) 구조"]
        direction TB
        RawIndicator["1. RawIndicator<br>(수집된 원본 지표)"]
        PositiveLabel["2. PositiveLabel<br>(중복 제거 & 신뢰도 라벨 정책 적용)"]
        CensysObservation["3. CensysObservation<br>(Censys 스캔 관측치)"]
        FeatureVector["4. FeatureVector<br>(보안 피처 + Stage 1/2 스코어 정보)"]
        
        RawIndicator --> PositiveLabel
        PositiveLabel --> FeatureVector
        CensysObservation --> FeatureVector
    end
```

### 주요 차이점
* **`RawIndicator`**: 원본 CTI feed로부터 추출된 메타데이터와 출처를 영구히 보존합니다.
* **`PositiveLabel`**: 중복 제거(`deduplicate_indicators`) 과정에서 소스 신뢰도 우선순위(예: `orb_confirmed` > `exclude`)를 기반으로 충돌을 해소하고 최종 라벨 티어 및 가중치(`training_weight`)를 확정합니다.
* **`CensysObservation`**: Censys에서 관측한 포트 정보, 배너, JARM, TLS 인증서(Subject, Issuer, 만료일자 등), ASN 정보를 상세히 담습니다.
* **`FeatureVector`**: 최종 스코어링의 핵심으로, Stage 1 allowlist 필터링 사유와 Stage 2 점수 상세 내역(`stage2_score_breakdown`)을 모두 투명하게 가집니다.

---

## 3. CTI 데이터 수집 및 정형화 (Parsing & Normalization)

```
[PhaseA]
각 Collector 스크립트가 직접 STIX 패턴 매칭, HTML/PDF 파싱 수행 -> Collector 간 파싱 기법 상이

[현재 프로젝트]
cti/ioc_extractors.py가 파일 확장자/소스 타입에 맞추어 통합 처리 -> normalizers.py에서 정형화 및 고유 ID 부여
```

* **파서의 공통화**: 
  - PhaseA에서는 `cisa_stix_parser.py`, `lumen_collector.py` 등 각 파일 내에서 정규식이나 PDF/HTML 텍스트 추출 로직을 직접 수행했습니다.
  - 현재 프로젝트는 `cti/ioc_extractors.py`로 파싱 로직을 단일화하여 `source_type` 매개변수(`csv`, `json`, `misp`, `stix`, `txt`)에 맞춰 범용적으로 수집합니다.
* **Refanging & Normalization**:
  - `cti/normalizers.py`의 `normalize_indicator` 함수가 문자열 값으로부터 IP, IP:Port, Cert Fingerprint, JARM, Domain 등을 정교하게 분류하여 `entity_key`를 생성합니다.
  - 지표와 수집 소스명을 결합한 MD5 해시 기반 고유 식별자(`ind_xxxxxx`)를 부여하여 추적성을 극대화합니다.
* **고도화된 IP/Observable 유효성 검사**:
  - `cti/validators.py`에서는 IANA 사설 IP 대역뿐만 아니라 Loopback, Link-local, Multicast, Reserved 대역을 엄격히 검출합니다.
  - 테스트 및 dry-run을 원활히 지원하기 위해 IANA 문서용 대역(TEST-NET: `192.0.2.0/24` 등)은 검증을 우회하여 통과시키는 예외 처리가 반영되었습니다.

---

## 4. Censys 연동 및 데이터 매칭 (Censys Integration & Matching)

Censys로부터 과거 이력을 가져오고 피벗을 수행하는 과정에서 큰 기술적 고도화가 적용되었습니다.

* **API 연동 라이브러리 교체**:
  - **PhaseA**는 Censys Platform SDK(v3) 패키지에 의존했습니다.
  - **현재 프로젝트**는 `requests` 라이브러리를 사용해 API Endpoints를 직접 제어하며, 429(Rate Limit) 및 5xx(Server Error)를 만났을 때 **지수 백오프(Exponential Backoff)** 및 재시도(Retries)를 훨씬 더 안정적으로 처리하도록 자체 `CensysClient`를 구현했습니다.
* **Out-Of-Core 로컬 스냅샷 매칭 지원**:
  - API 속도 제한이나 비용 이슈를 방어하기 위해 **로컬 Censys 스냅샷(JSONL)**을 활용하는 `snapshot` 모드가 구현되었습니다.
  - 대용량 스냅샷을 한 번에 메모리에 올리지 않고 `read_jsonl_stream`을 활용해 스트리밍 방식으로 한 줄씩 읽으면서, 사전에 메모리에 구축한 인덱스 맵(`ip_map`, `cert_map`, `jarm_map`)과 고속 매칭을 수행하므로 메모리 고갈(OOM) 문제 없이 안전하게 candidate를 수집합니다.
* **시간 윈도우 매칭 (Temporal Matching)**:
  - CTI의 신뢰도와 최초 탐지 시간에 근거해, Censys 관측치 매칭 윈도우를 동적으로 계산합니다.
  - `first_seen`이 있을 경우 $\pm 7$일(High), `last_seen`만 있을 경우 $-14\text{일} \sim +1\text{일}$(Medium), `publication_date`만 있을 경우 $-30\text{일} \sim +7\text{일}$(Low) 등 시간적 인접성을 정밀하게 검증하여 매칭의 신뢰성을 확보합니다.

---

## 5. 데이터 여과 및 스코어링 (Stage 1 & Stage 2)

수집된 데이터에 대한 최종 필터링과 스코어링 단계가 명확하게 모듈화되었습니다.

* **Stage 1 Allowlist 필터링 (`filters/allowlist.py`, `stage1_filter.py`)**:
  - CDN, 클라우드 제공업체(AWS, GCP 등), Tor exit 노드, VPN 노드 및 알려진 스캐너 IP 대역을 config 설정에 기반하여 엄격히 제외합니다. (PhaseA의 간단한 필터링에 비해 체계적인 룰 엔진 도입)
* **Stage 2 피처 기반 스코어링 (`filters/stage2_scoring.py`, `features/`)**:
  - `features/` 하위에 ASN, Banner, TLS(JARM), Temporal, TI Proximity 등 피처별 추출 모듈이 완전히 분리되었습니다.
  - 다중 피처 기반의 복합적인 가중치 점수를 계산하여 위협 인프라일 확률을 점수화합니다.
* **피해자 IP 보호 (Redaction)**:
  - 현재 프로젝트에는 안전과 윤리 제약 조건(No Victim Exposure)을 준수하기 위해 `build-positive-set` 및 `enrich-positive-censys` 등 각 단계별 내보내기 시 자동 마스킹 처리가 통합되어 있습니다.
  - `raw_publishable` 플래그가 없는 피해자/미공개 인프라 IP 주소는 뒷자리를 `xxx` 또는 `xxxx`로 강제 마스킹하고 URL 필드도 마스킹하여 외부 보고서에 민감 정보가 유출되지 않도록 완전하게 방어합니다.

---

## 6. 각 아키텍처의 장단점 비교

### 1) PhaseA (초기 모델)

> [!NOTE]
> PhaseA는 단일 CTI 소스의 빠른 수집과 간단한 실험에 최적화된 경량 모델입니다.

* **장점 (Pros)**
  * **기동성 및 단순성**: 개별 CTI 소스 수집기가 스크립트 형태로 독립되어 있어 특정 소스 파서만 빠르게 디버깅하거나 단독 구동하기 매우 편리합니다.
  * **낮은 진입 장벽**: Pydantic 스키마가 단순하고, 설정 파일 의존성이 낮아 시스템 전체에 대한 이해 없이도 코드를 직관적으로 읽고 수정할 수 있습니다.
  * **빠른 프로토타이핑**: 데이터 가공 단계가 짧아 소규모 CTI 지표에 대해 즉각적인 검증 결과를 얻을 수 있습니다.

* **단점 (Cons)**
  * **유지보수 확장성 한계**: CTI 피드가 수십 개로 확장될 경우, 각 파서에 흩어진 IP 유효성 검사, 포맷 표준화, 날짜 처리 등의 중복 코드를 유지보수하기 어렵습니다.
  * **대용량 처리 취약 (OOM 위험)**: Censys 데이터를 메모리에 통째로 올려 처리하므로, 대용량 스냅샷이나 광범위한 피벗 연산 시 서버 메모리 고갈 위험이 큽니다.
  * **네트워크 불안정성 대응 부재**: Censys API 호출 도중 일시적인 네트워크 순단이나 속도 제한(429)이 발생하면 파이프라인 중간에 작업이 완전히 중단될 우려가 있습니다.
  * **보안 및 규정 준수 취약**: 피해자(Victim) 인프라 IP가 마스킹 없이 그대로 유출되어 대외 공유 및 보고서 작성에 부적합합니다.

---

### 2) 현재 프로젝트 (v2 모델)

> [!TIP]
> v2는 학술 연구의 윤리적 가이드라인을 준수하고 대규모의 위협 인프라 수색을 가능케 하는 고도화된 연구용 데이터 파이프라인입니다.

* **장점 (Pros)**
  * **체계적인 모듈성**: 데이터 스펙(`UTCBaseModel`), 수집(`cti/`), 특징 추출(`features/`), 필터링(`filters/`) 모듈이 역할에 따라 완전히 격리되어 있어 단위 테스트 및 대규모 확장 개발에 매우 유리합니다.
  * **대규모 데이터 처리 역량**: Out-Of-Core JSONL 스트리밍을 통해 수 GB에 달하는 Censys 로컬 스냅샷도 OOM 없이 효율적으로 매칭할 수 있습니다.
  * **강력한 오류 복원력 (Resilience)**: API 호출 시 속도 제한 및 서버 오류에 대처하는 **지수 백오프** 메커니즘을 갖추어 수집의 신뢰도를 극대화했습니다.
  * **시간 인접성 필터링**: CTI 탐지일 전후의 한정된 시간 윈도우만 Censys 관측치와 매칭하므로 과거 시점 불일치로 인한 노이즈 데이터를 차단합니다.
  * **학술/보안 윤리 준수**: 민감한 피해자 IP를 자동 식별하여 마스킹하는 Redaction 기능이 빌트인되어 있어, 안전하게 데이터셋을 공개 및 대외 공유할 수 있습니다.

* **단점 (Cons)**
  * **높은 복잡성 및 오버헤드**: 파이프라인의 각 구성 요소가 조각나 있고 설정 파일(`configs/` 하위 yaml)을 수반하므로, 전체 아키텍처에 대한 학습 곡선이 높습니다.
  * **기동성 저하**: 단일 지표 수집을 테스트할 때도 설정 수정 $\rightarrow$ build-positive $\rightarrow$ enrich $\rightarrow$ collect $\rightarrow$ run-stage1-stage2 등 다단계 명령을 순차적으로 수행해야 하므로 임시 실험 시 처리 속도가 상대적으로 느립니다.

