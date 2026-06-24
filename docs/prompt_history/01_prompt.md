제안해 드린 4가지 핵심 개선 사항(대규모 데이터 처리, API 모킹, UTC 시간대 강제, 데이터 재현성 확보)을 원본 프롬프트에 모두 반영하여 수정한 최종 버전입니다.

---

### 수정된 프롬프트 (Revised Prompt)

당신은 orbhunt-project 저장소 내부에서 작업하고 있습니다.

목표:
ORBHunt 논문을 위한 방어적 연구 데이터 파이프라인을 구축합니다. 이 파이프라인은 출처가 명시된 ORB 긍정 지표(Positive Set) 세트를 생성하고, 각 긍정 IoC를 CTI 최초 탐지 시간(first_seen) 전후의 Censys 과거 관측 데이터와 매칭하고, Censys 기반 특징 벡터(Feature Vector)를 추출해야 합니다. 또한 Stage 1 허용 목록(Allowlist) 필터링 및 Stage 2 ORB 시그널 스코어링을 위한 대규모 후보군 수집(Candidate Collection) 결과를 준비해야 합니다.

중요한 안전 및 윤리 제약 조건:

* 능동적인 스캔(Active Scanning)을 수행하지 마십시오.
* 후보 호스트에 직접 연결하지 마십시오.
* 감염되었거나 의심되는 C2 인프라를 익스플로잇, 인증 시도, 무작위 대입(Brute Force), 장비 수정 또는 상호 작용하지 마십시오.
* 수동적(Passive) 데이터셋, CTI 피드, 로컬 파일, Censys API 및 내보낸 Censys 스냅샷만 사용하십시오.
* 보고서용 표나 데이터셋을 대외 공개할 때, 감염된 것으로 의심되는 실제 피해자 IP 주소를 마스킹 없이 그대로 공개하지 마십시오.
* 원본 IoC는 접근이 통제된 파일에 보관하고, 대외 공개가 가능한 논문용 표에는 마스킹(Redacted) 처리되거나 집계(Aggregated)된 출력을 생성하십시오.
* 모델 출력은 확정된 악성 판정이 아니라 후보군 랭킹(Candidate Rankings)으로 취급하십시오.

보존해야 할 저장소 구조:

* data_registry/positive_sources.csv
* data_registry/censys_queries.csv
* data_registry/allowlists.csv
* data_registry/feature_schema.csv
* experiments/baselines.md
* experiments/ablation_plan.md
* experiments/evaluation_protocol.md
* claim_review/source_claim_matrix.csv
* claim_review/unresolved_claims.md

존재하지 않는 경우 다음과 같은 구현 구조를 생성하십시오:

* src/orbhunt/__init__.py
* src/orbhunt/config.py
* src/orbhunt/schemas.py
* src/orbhunt/logging_utils.py
* src/orbhunt/io_utils.py
* src/orbhunt/cti/ (__init__.py, source_registry.py, ioc_extractors.py, normalizers.py, label_policy.py, validators.py)
* src/orbhunt/censys/ (__init__.py, client.py, schema_probe.py, historical_lookup.py, adaptive_pivots.py, response_parsers.py)
* src/orbhunt/features/ (__init__.py, extractors.py, tls_features.py, banner_features.py, asn_features.py, temporal_features.py, ti_proximity_features.py)
* src/orbhunt/filters/ (__init__.py, allowlist.py, stage1_filter.py, stage2_scoring.py)
* src/orbhunt/pipelines/ (__init__.py, build_positive_set.py, enrich_positive_with_censys.py, collect_candidates.py, run_stage1_stage2.py)
* tests/ (test_ioc_normalizers.py, test_label_policy.py, test_censys_response_parsers.py, test_feature_extractors.py, test_stage1_filter.py, test_stage2_scoring.py)
* configs/ (sources.yaml, censys.yaml, labeling_policy.yaml, scoring_weights.yaml, allowlists.yaml)
* data/ (raw/, interim/, processed/, redacted/)

구현 요구사항:

* Python을 사용하십시오.
* pandas, polars 또는 DuckDB를 사용하십시오. 대용량 로컬 Censys 스냅샷을 처리할 때 메모리 고갈(OOM) 에러를 방지하기 위해 아웃오브코어(Out-of-core) 실행용 DuckDB 또는 청크 단위 처리를 엄격히 구현하십시오.
* 스키마에는 pydantic 또는 dataclasses를 사용하십시오.
* CLI 엔트리 포인트에는 typer 또는 argparse를 사용하십시오.
* 테스트에는 pytest를 사용하십시오. 모든 테스트 환경에서 Censys API 호출을 모킹하기 위해 `pytest-mock` 또는 `responses`를 엄격히 사용하십시오.
* 비밀 키/API 키 관리에는 python-dotenv 또는 환경 변수를 사용하십시오.
* Censys API 인증 정보를 코드에 절대 하드코딩하지 마십시오.
* 모든 데이터 소스에 걸쳐 모든 시간 필드에 대해 엄격한 UTC 시간대 파싱 및 포맷을 강제하십시오.
* 메타데이터 출력에 파이프라인 실행 타임스탬프를 기록하고 입력 데이터 레지스트리 파일의 해시 값을 로깅하여 데이터 출처(Provenance) 추적을 구현하십시오.
* 재현성을 위해 원본 API 응답을 JSONL 형식으로 저장하십시오.
* 정형화된 테이블은 Parquet 및 CSV 파일로 저장하십시오.
* 구조화된 로깅(Structured Logging)을 추가하십시오.
* API 클라이언트에 재시도, 지수 백오프, 페이지네이션 및 Rate limit 처리를 추가하십시오.
* 모든 API 워크플로우에 dry-run 모드를 추가하십시오.
* API 버전이나 계정 권한에 따라 실제 필드가 달라질 수 있으므로, Censys에 대한 스키마 프로빙(Schema-probing) 모드를 추가하십시오.
* 모든 출력 행에 데이터 출처(Provenance) 필드를 추가하십시오.

핵심 데이터 모델 - 다음의 정형 스키마를 생성하십시오:

**RawIndicator**
source_id, source_name, campaign, original_reference, indicator_type, indicator_value, port, protocol, first_seen (UTC), last_seen (UTC), publication_date (UTC), collection_date (UTC), confidence, raw_context, license_or_terms, raw_ip_publishable, notes

**PositiveLabel**
indicator_id, entity_key, entity_type, ip, port, protocol, label_tier, label_reason, confidence_score, orb_specificity, evidence_level, first_seen (UTC), last_seen (UTC), sources, source_count, publish_raw_allowed, training_weight

**CensysObservation**
entity_key, ip, port, protocol, lookup_time (UTC), observation_time (UTC), matched_time_window, censys_snapshot_id, raw_response_path, service_name, transport, banner, http_title, tls_jarm, tls_cert_fingerprint_sha256, tls_cert_not_before (UTC), tls_cert_not_after (UTC), tls_cert_validity_days, tls_cert_subject, tls_cert_issuer, asn, as_name, country, location, labels, parsed_ok, parse_errors

**FeatureVector**
entity_key, ip, port, protocol, feature_time (UTC), label, label_tier, training_weight, source_count, asn, as_name, country, is_residential_or_broadband_asn, is_cloud_or_cdn_asn, is_tor_exit, is_known_vpn, has_router_banner, has_vpn_banner, has_iot_banner, has_proxy_banner, has_eol_device_hint, has_high_port_tls, tls_jarm, jarm_seen_in_positive, cert_validity_days, cert_validity_le_30d, cert_self_signed, cert_reused_across_asns, cert_seen_in_positive, banner_similarity_to_positive, same_asn_as_positive, same_jarm_as_positive, same_cert_as_positive, reobserved_within_15d, stage1_removed, stage1_reason, stage2_score, stage2_score_breakdown, raw_publishable

긍정 지표 라벨 정책:

* 증거를 다음과 같이 분류하는 라벨 정책을 구현하십시오: orb_confirmed, edge_relay_or_proxy_abuse, botnet_c2_or_iot_c2, candidate_seed_only, exclude.

긍정 지표 채택 규칙 (다음 중 하나 이상이 참인 경우 긍정으로 채택):

* 1차 출처(Primary Source)가 해당 인프라를 ORB, covert relay network, operational relay network, compromised edge-device relay, proxy botnet, 또는 backconnect 인프라로 명시적으로 기술하는 경우.
* 지표가 1차 출처에서 보고한 정확한 인증서/공개 키/JARM/호스트 서비스 피벗으로부터 유도되었으며 유효한 시간 윈도우 내에서 Censys 관측치와 일치하는 경우.
* IP 또는 IP:port가 최소 두 개의 독립적인 C2/botnet CTI 소스에 나타나고, SOHO/IoT/라우터/프록시 배너, 하이 포트 TLS, 짧은 인증서 유효 기간 또는 가정용/브로드밴드 ASN 환경 등 ORB와 유사한 Censys 기능도 갖고 있는 경우.
* CERT, 싱크홀, 허니팟 또는 신뢰할 수 있는 파트너 소스가 이를 감염된 SOHO/IoT/라우터 인프라로 식별하는 경우(마스킹 규칙 적용 대상).

긍정 지표 제외 규칙 (다음 중 하나라도 해당하면 제외):

* 악성 증거가 없는 단순 가정용 ASN인 경우.
* 악성 증거가 없는 단순 공개 프록시인 경우.
* 단순 Tor, CDN, VPN 또는 클라우드 인프라인 경우.
* 시간 제한 수동 DNS(Time-bounded passive DNS) 해상도가 없는 도메인 단독 IoC인 경우.
* first_seen, last_seen 또는 시간 윈도우가 없는 오래된 IP IoC인 경우.
* 다른 교차 검증 정보가 없는 단일 저신뢰 OSINT 피드 항목인 경우.

Censys 과거 데이터 매칭:

* first_seen 값이 있는 각 긍정 IoC에 대해 first_seen 전후의 조회 시간 윈도우를 설정합니다.
* 기본 윈도우: first_seen - 7일 ~ first_seen + 7일 (설정 가능).
* publication_date만 있는 경우, publication_date - 30일 ~ publication_date + 7일을 사용하고 time_window_confidence = low로 기록합니다.
* Censys 과거 호스트/서비스 데이터 또는 제공된 경우 로컬 Censys 스냅샷을 쿼리합니다.
* 과거 API를 사용할 수 없는 경우 로컬 스냅샷 파일을 사용하고 한계점을 기록합니다.
* 파싱하기 전에 원본 Censys 응답을 저장하십시오.
* JARM, TLS 인증서 날짜, 인증서 지문, 배너, 서비스명, 포트, ASN, 지리 정보, 라벨, 최초/최종 관측 타임스탬프 및 사용 가능한 호스트/서비스 메타데이터를 추출합니다.
* 필드가 없는 경우 실패하지 말고 null과 parse_errors를 저장하십시오.
* 스키마 맵과 필드 폴백(Field Fallback) 로직을 유지하십시오.

Censys 적응형 피벗팅:

* 긍정 세트의 피처 속성을 기반으로 후보군 수집(Candidate Collection)을 구현합니다.
* 매칭 후보군 수색: 동일 TLS 인증서 지문, 동일 JARM, 동일 배너 패밀리, 동일 서비스명 및 이례적인 포트, 다른 시그널과 결합된 동일 또는 인접 ASN, 라우터/VPN/DVR/NVR/NAS/방화벽/프록시/SOCKS/UPnP/임베디드 웹 배너, 단기 또는 자가 서명 인증서, 하이 포트 TLS, 신규 또는 재관측된 호스트-서비스 쌍, 사용 가능하고 검증된 경우 Censys 위협 라벨.
* 모든 피벗 쿼리를 data_registry/censys_queries.csv에 다음 필드로 기록하십시오: query_id, query_family, query_text, query_date, snapshot_id, purpose, seed_source, expected_signal, raw_count, dedup_count, notes.

Stage 1 필터링:

* 허용 목록 필터링을 구현하십시오: Tor exit 노드, 알려진 CDN ASN, 주요 클라우드 제공업체, 신뢰 가능한 경우 합법적인 VPN 공급업체, 알려진 연구용 스캐너, 알려진 보안 업체 및 관리형 에지 플랫폼.
* 입력 파일: data_registry/allowlists.csv, data/raw/allowlists/ 하위의 선택적 로컬 허용 목록 파일.
* 출력 파일: stage1_removed, stage1_reason, stage1_allowlist_source, stage1_allowlist_match_type이 마킹된 후보군.

Stage 2 스코어링:

* configs/scoring_weights.yaml을 사용한 설명 가능한 가중치 스코어링을 구현하십시오.
* 스코어 그룹: ASN 및 네트워크 컨텍스트, 디바이스/배너 노출, TLS/인증서 동작, 시간적 동작, 위협 인텔리전스 인접성, ORB 전용 부정 증거.
* 출력 파일: 총점, 피처별 점수 기여도, 사람이 읽을 수 있는 점수 설명, 임계값 플래그.
* 명시적으로 요청되지 않는 한 아직 PU Learning 학습을 적용하지 마십시오. 이 태스크는 positive feature vector 생성, candidate collection, Stage 1 filtering, Stage 2 scoring 구현이 완료되면 끝납니다.

산출물:

* src/orbhunt/ 하위의 Python 패키지.
* CLI 명령어: orbhunt build-positive-set, orbhunt enrich-positive-censys, orbhunt collect-candidates, orbhunt run-stage1-stage2, orbhunt export-redacted.
* configs/ 하위의 설정 파일들.
* tests/ 하위의 테스트 파일들.
* 업데이트된 데이터 레지스트리 CSV 템플릿.
* 파이프라인 실행 방법을 설명하는 README 섹션.
* 예시 dry-run 명령어.
* 가설, TODO 및 검증이 필요한 스키마 필드를 명시한 짧은 구현 보고서.

수락 기준 (Acceptance Criteria):

* 단위 테스트가 통과해야 합니다 (API 모킹 사용).
* 파이프라인이 API 키 없이 dry-run 모드로 실행되어야 합니다.
* 파이프라인이 소형 IoC 샘플 CSV를 처리할 수 있어야 합니다.
* 대용량 로컬 스냅샷 파일 처리에 아웃오브코어(Out-of-core) 처리가 적용되어야 합니다.
* 재현성을 위해 원본 응답 및 파이프라인 입력 파일 해시가 보존되어야 합니다.
* 모든 타임스탬프는 UTC 기준이어야 합니다.
* Censys 필드 누락이 파싱 중 크래시를 유발하지 않아야 합니다.
* 모든 출력 행에 데이터 출처(Provenance) 필드가 있어야 합니다.
* 의심되는 피해자 인프라의 경우 원본 IP 노출 여부는 기본적으로 false여야 합니다.
* 능동적 스캔 코드가 추가되지 않아야 합니다.