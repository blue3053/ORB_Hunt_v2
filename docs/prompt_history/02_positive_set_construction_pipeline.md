ORBHunt 긍정 지표 세트(Positive Set) 구축 파이프라인 구현에만 집중하십시오.

맥락 (Context):
ORBHunt 논문은 ORB와 유사한 인프라에 대해 옹호할 수 있는 긍정 지표 세트가 필요합니다. 긍정 지표 세트는 단순한 CTI IP 덤프여서는 안 됩니다. 인프라가 ORB, 릴레이, 프록시, 감염된 에지 장치, 또는 봇넷 C2 동작 중 어디에 매칭되는지 증거에 따라 분류해야 합니다.

작업 (Task):
CTI 소스 레지스트리 및 원본 IoC 파일을 읽고, 지표를 추출 및 정형화하며, 라벨 정책을 적용하고, 중복을 제거한 후 출처가 포함된 긍정 지표 세트를 내보내는 코드를 구현합니다.

입력 파일:

* `data_registry/positive_sources.csv`
* `configs/sources.yaml`
* `data/raw/cti/` 하위의 원본 IoC 파일들
* 선택 사항: 소스 전용 JSON, CSV, TXT, STIX, MISP 또는 API 내보내기 파일들

생성 또는 수정 대상:

* `src/orbhunt/cti/source_registry.py`
* `src/orbhunt/cti/ioc_extractors.py`
* `src/orbhunt/cti/normalizers.py`
* `src/orbhunt/cti/label_policy.py`
* `src/orbhunt/cti/validators.py`
* `src/orbhunt/pipelines/build_positive_set.py`
* 각 모듈에 대한 테스트 파일들

긍정 지표 세트 설계:
출력 결과는 각 레코드를 다음 중 하나로 분류해야 합니다:

* `orb_confirmed`
* `edge_relay_or_proxy_abuse`
* `botnet_c2_or_iot_c2`
* `candidate_seed_only`
* `exclude`

증거 레벨 (Evidence Levels):

* `primary_report_explicit_orb`
* `primary_report_edge_relay`
* `reported_cert_or_jarm_pivot`
* `multi_source_c2_plus_orb_features`
* `cert_sinkhole_or_partner_confirmed`
* `single_source_c2`
* `weak_or_context_only`
* `excluded_noise`

필수 기능 (Required functions):

1. `load_source_registry(path)`
2. `extract_iocs_from_file(path, source_metadata)`
3. `normalize_indicator(raw_indicator)`
4. `validate_indicator(indicator)`
5. `assign_label_tier(indicator, source_metadata, corroboration_context)`
6. `deduplicate_indicators(indicators)`
7. `compute_training_weight(label_tier, confidence, source_count, recency)`
8. `export_positive_set(records, output_path)`
9. `export_redacted_positive_set(records, output_path)`

표준 출력 컬럼 (Canonical output columns):

* indicator_id
* entity_key
* entity_type
* ip
* port
* protocol
* domain
* url
* cert_fingerprint_sha256
* jarm
* source_id
* source_name
* campaign
* original_reference
* publication_date
* collection_date
* first_seen
* last_seen
* label_tier
* evidence_level
* label_reason
* confidence_score
* source_count
* sources
* orb_specificity
* training_weight
* raw_publishable
* redaction_required
* notes

중복 제거 규칙 (Deduplication rules):

* IP 전용 엔티티 키: `ip`
* IP:port 엔티티 키: `ip:port/protocol`
* 인증서 엔티티 키: `cert_sha256:<fingerprint>`
* JARM 엔티티 키: `jarm:<hash>`
* 도메인 엔티티 키: `domain:<domain>`
* 모든 소스 참조(Source References)를 보존할 것.
* 소스 중첩 정보를 `source_count` 및 `sources` 필드로 보존할 것.
* first_seen/last_seen 정보를 잃지 말 것. 적절한 경우 min(first_seen) 및 max(last_seen)을 유지하십시오.
* 날짜 또는 라벨 충돌이 발생한 경우 경고(Warning) 필드에 마킹할 것.

긍정 지표로 채택하지 않는 기준 (Do not adopt as positive):

* 단순 가정용(Residential) ASN 목록
* 단순 공개 프록시(Open Proxy) 목록
* 악성 증거가 없는 단순 Tor/CDN/VPN/클라우드 노드
* 시간 제한이 없는 DNS 해상 정보만 있는 도메인 단독 IoC
* first_seen 또는 last_seen 값이 없는 오래된 IP
* 교차 검증 정보가 없는 단일 저신뢰 OSINT 피드 항목

품질 통제 (Quality controls):

* IP 주소를 검증하고 사설(Private), 루프백(Loopback), 링크 로컬(Link-local), 멀티캐스트(Multicast) 및 예약(Reserved) 대역을 제외합니다.
* 타임스탬프를 UTC ISO-8601 형식으로 정형화합니다.
* 포트 번호를 정수형으로 정형화합니다.
* 프로토콜명을 소문자로 정형화합니다.
* 추적성을 위해 원본 raw 값들을 유지합니다.
* 모호한 레코드에 대해 경고(Warning)를 발생시킵니다.
* 기본 참조 정보나 정확한 수집 날짜가 없는 소스의 경우 `claim_review/unresolved_claims.md`에 항목을 생성합니다.

CLI 커맨드:
다음 인자들을 갖는 `orbhunt build-positive-set` 명령을 추가합니다:

* `--sources data_registry/positive_sources.csv`
* `--raw-dir data/raw/cti`
* `--out data/processed/positive_set.parquet`
* `--redacted-out data/redacted/positive_set_redacted.csv`
* `--policy configs/labeling_policy.yaml`
* `--dry-run`

테스트 항목:
다음에 대한 테스트를 구현합니다:

* IPv4 및 IPv6 검증
* 사설 IP 대역 제외
* IP:port 파싱
* 도메인 단독 제외 로직
* 증거 레벨(Evidence Level) 할당
* 소스 중첩 보존
* 트레이닝 가중치(Training Weight) 계산
* 마스킹 처리된 내보내기 (Redacted Export)

수락 기준:

* 파이프라인이 외부 API 호출 없이 샘플 IoC 파일로 실행될 수 있어야 합니다.
* 출력 긍정 지표 세트는 모든 행에 대해 출처(Provenance) 정보를 포함해야 합니다.
* 제외된 레코드는 감사(Audit)를 위해 별도로 저장되어야 합니다.
* 의심되는 실제 피해자 IP 주소는 마스킹 출력에 포함되지 않아야 합니다.
* 코드는 나중에 새로운 CTI 소스를 쉽게 추가할 수 있도록 모듈식이어야 합니다.
