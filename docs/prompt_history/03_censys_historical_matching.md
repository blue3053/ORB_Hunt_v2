ORBHunt 긍정 지표 세트에 대한 Censys 과거 매칭 및 특징 벡터(Feature-vector) 추출 기능 구현에만 집중하십시오.

맥락 (Context):
각 CTI 긍정 IoC에 대해, ORBHunt 논문은 IoC 활성화 시점과 최대한 가까운 시점의 Censys 기반 피처를 필요로 합니다. 핵심 시간 기준점은 CTI의 `first_seen`입니다. 목표는 해당 시간대 전후에 Censys가 관측한 정보(JARM, TLS 인증서 메타데이터, 인증서 유효기간, 배너, 서비스명, 포트, ASN, 국가, 시간적 관측 메타데이터)를 복원하는 것입니다.

중요 사항:
Censys API 필드 및 엔드포인트 지원 여부는 다양할 수 있습니다. 단일 스키마를 하드코딩하지 마십시오. 스키마 프로빙(Schema Probing), 필드 폴백(Field Fallback), 원본 응답 보존 및 누락 필드의 예외 처리를 유연하게 구현하십시오.

작업 (Task):
`data/processed/positive_set.parquet` 파일을 읽고, 각 레코드의 `first_seen` 시간 윈도우 전후로 Censys 과거 호스트/서비스 데이터를 쿼리하거나 로컬 Censys 스냅샷 데이터를 매칭하여 관측값을 파싱하고 특징 벡터를 내보내는 파이프라인을 구현합니다.

생성 또는 수정 대상:

* `src/orbhunt/censys/client.py`
* `src/orbhunt/censys/schema_probe.py`
* `src/orbhunt/censys/historical_lookup.py`
* `src/orbhunt/censys/response_parsers.py`
* `src/orbhunt/features/extractors.py`
* `src/orbhunt/features/tls_features.py`
* `src/orbhunt/features/banner_features.py`
* `src/orbhunt/features/asn_features.py`
* `src/orbhunt/features/temporal_features.py`
* `src/orbhunt/pipelines/enrich_positive_with_censys.py`
* 파서 및 특징 추출기에 대한 테스트 파일들

시간 윈도우 로직:

* 선호하는 기준점: `first_seen`
* 기본 조회 시간 윈도우: `first_seen` 기준 - 7일 ~ + 7일
* `configs/censys.yaml`을 통해 설정 가능
* `first_seen`이 누락되었으나 `last_seen`이 있는 경우, `last_seen` 기준 - 14일 ~ + 1일을 사용하고 `time_anchor_confidence = medium`으로 기록합니다.
* `publication_date`만 있는 경우, `publication_date` 기준 - 30일 ~ + 7일을 사용하고 `time_anchor_confidence = low`로 기록합니다.
* 유효한 날짜 정보가 전혀 없는 경우, 과거 조회를 건너뛰고 미해결 클레임(Unresolved Claim)으로 기록합니다.

Censys 조회 모드:

1. API 모드:
   * 환경 변수에서만 인증 정보를 사용하십시오.
   * 페이지네이션을 구현하십시오.
   * 재시도 및 지수 백오프를 구현하십시오.
   * Rate limit을 준수하십시오.
   * 모든 원본 응답을 `data/raw/censys/responses/` 하위에 JSONL 형식으로 저장하십시오.
2. 로컬 스냅샷 모드:
   * `data/raw/censys/snapshots/` 하위의 로컬 JSONL, Parquet, 또는 CSV 스냅샷 파일을 읽습니다.
   * 가능한 경우 IP, 서비스, 포트, 관측 타임스탬프를 기준으로 필터링합니다.
3. Dry-run 모드:
   * 외부 API를 호출하지 않습니다.
   * 계획된 조회 내용과 예상 출력 경로를 출력합니다.

스키마 프로빙 (Schema Probing):
다음 동작을 수행하는 `probe_censys_schema` 함수를 구현합니다:
* 소량의 샘플 응답 파일을 로드합니다.
* 사용 가능한 최상위 필드 및 중첩 필드 목록을 나열합니다.
* 다음에 대한 경로 후보군을 탐지합니다:
  * services, port, protocol, transport, service_name, banner, HTTP title, TLS JARM, TLS certificate fingerprint, TLS certificate not_before, TLS certificate not_after, TLS certificate subject, TLS certificate issuer, ASN, AS name, country, labels, observed_at / first_observed / last_observed
* 탐지된 경로 매핑 결과를 `data/interim/censys_schema_map.json`에 씁니다.

파싱 요구사항:
* 호스트 수준 메타데이터뿐만 아니라 매칭되는 모든 서비스로부터 특징을 추출합니다.
* IoC에 포트/프로토콜 정보가 포함된 경우, 정확히 일치하는 서비스 매칭을 우선합니다.
* IoC가 IP 전용인 경우, 모든 서비스를 파싱하고 `match_type = ip_only_all_services`로 표시합니다.
* IoC가 인증서/JARM 기반인 경우, 해당 식별자와 일치하는 모든 서비스를 파싱합니다.
* 파싱 에러가 발생하더라도 프로그램이 크래시되지 않도록 오류를 기록하고 보존합니다.
* 파싱된 모든 관측 정보에 대해 `raw_response_path`를 기록합니다.

특징 추출 (Feature Extraction):
최소한 다음 필드들을 추출해야 합니다:

* `ip`, `port`, `protocol`, `transport`, `service_name`, `banner`, `http_title`, `tls_jarm`, `tls_cert_fingerprint_sha256`, `tls_cert_not_before`, `tls_cert_not_after`, `tls_cert_validity_days`, `cert_validity_le_30d`, `cert_self_signed`, `asn`, `as_name`, `country`, `observed_at`, `first_observed`, `last_observed`, `reobserved_within_15d`, `has_high_port_tls`, `has_router_banner`, `has_vpn_banner`, `has_iot_banner`, `has_proxy_banner`, `has_eol_device_hint`

배너 키워드:
`configs/scoring_weights.yaml` 또는 `configs/banner_keywords.yaml` 하위의 설정 가능한 키워드 목록을 사용합니다.
다음 카테고리부터 시작하십시오:
* router, firewall, vpn, dvr, nvr, nas, webcam, ip_camera, proxy, socks, embedded_http, upnp, telnet, ssh_management

하이 포트 TLS:
일반적인 웹 포트 외부에서 관측된 TLS를 하이 포트 TLS로 정의합니다. 포트 목록은 설정이 가능해야 합니다. 기본 웹 TLS 포트: 443, 8443, 9443, 9444. 이 신호는 약한 신호(Weak Signal)로만 취급합니다.

인증서 유효기간:
다음을 계산합니다:
* validity_days = not_after - not_before
* validity_le_30d
* validity_le_90d
* expired_at_observation_time (관측 시점에 만료됨)
* not_yet_valid_at_observation_time (관측 시점에 아직 유효하지 않음)
* self_signed (주체 subject와 발급자 issuer가 동일하거나 상응하는 경우)

출력 파일:

* `data/processed/positive_censys_observations.parquet`
* `data/processed/positive_feature_vectors.parquet`
* `data/redacted/positive_feature_vectors_redacted.csv`
* `data/interim/censys_schema_map.json`
* 날짜 누락, 스키마 필드 누락, 또는 조회 실패 등의 내용이 업데이트된 `claim_review/unresolved_claims.md`

CLI 커맨드:
다음 인자들을 갖는 `orbhunt enrich-positive-censys` 명령을 추가합니다:

* `--positive-set data/processed/positive_set.parquet`
* `--mode api|snapshot|dry-run`
* `--snapshot-dir data/raw/censys/snapshots`
* `--config configs/censys.yaml`
* `--out data/processed/positive_feature_vectors.parquet`
* `--redacted-out data/redacted/positive_feature_vectors_redacted.csv`
* `--window-days-before 7`
* `--window-days-after 7`

수락 기준:
* dry-run 모드에서는 Censys 인증 정보가 없어도 실행되어야 합니다.
* 로컬 Censys JSON 응답 샘플 파일에 대해 동작해야 합니다.
* TLS 정보, 배너 정보 또는 ASN 정보가 누락되어도 크래시되지 않아야 합니다.
* 파싱하기 전에 원본 API 응답을 저장해야 합니다.
* 특징 벡터는 긍정 지표 세트로부터의 라벨 티어 및 소스 출처 정보를 그대로 보존해야 합니다.
* 마스킹 출력은 `raw_publishable = false`인 경우 원본 IP 노출을 기본적으로 배제해야 합니다.
