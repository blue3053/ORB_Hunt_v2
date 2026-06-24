인터넷 규모의 후보군 수집(Internet-scale candidate collection), Stage 1 필터링 및 Stage 2 ORB 시그널 스코어링 구현에만 집중하십시오.

맥락 (Context):
ORBHunt는 적응형 Censys 피벗팅을 통해 대규모의 미라벨 후보군(Unlabeled Candidate Set)을 수집해야 합니다. 이 후보군은 긍정 세트 피처 및 ORB 가설에 따른 Censys 피벗 분석을 바탕으로 유도되어야 합니다. 수집 후 Stage 1에서 Tor, CDN, 클라우드, 합법적인 VPN 인프라와 같은 노이즈를 제거합니다. Stage 2에서는 해석 가능한 ORB 특징 기반 스코어링을 적용합니다.

안전 조치 (Safety):

* 능동 스캔을 수행하지 마십시오.
* Censys API, Censys 스냅샷 및 로컬 허용 목록(Allowlist)만 사용하십시오.
* 후보 IP에 접속하지 마십시오.
* 후보군을 악성으로 분류하지 마십시오.
* 출력 파일 내 라벨은 `unlabeled_candidate` 또는 `orb_like_candidate_for_review`로만 표시하십시오.

작업 (Task):
후보군 수집 및 필터링 파이프라인을 구현합니다.

생성 또는 수정 대상:

* `src/orbhunt/censys/adaptive_pivots.py`
* `src/orbhunt/filters/allowlist.py`
* `src/orbhunt/filters/stage1_filter.py`
* `src/orbhunt/filters/stage2_scoring.py`
* `src/orbhunt/pipelines/collect_candidates.py`
* `src/orbhunt/pipelines/run_stage1_stage2.py`
* 피벗 생성, 허용 목록 매칭 및 스코어링에 대한 테스트 파일들

입력 파일:

* `data/processed/positive_feature_vectors.parquet`
* `data_registry/censys_queries.csv`
* `data_registry/allowlists.csv`
* `data_registry/feature_schema.csv`
* `configs/censys.yaml`
* `configs/allowlists.yaml`
* `configs/scoring_weights.yaml`
* `data/raw/allowlists/` 하위의 로컬 허용 목록 파일들

적응형 Censys 피벗 생성 (Adaptive Censys pivot generation):
긍정 세트 피처 및 정적 ORB 가설로부터 쿼리 실행 계획을 생성합니다.

피벗 패밀리 (Pivot families):

1. `same_cert_fingerprint` (동일 인증서 지문)
2. `same_jarm` (동일 JARM)
3. `same_banner_family` (동일 배너 패밀리)
4. `same_service_unusual_port` (동일 서비스의 이례적인 포트)
5. `router_vpn_iot_banner` (라우터/VPN/IoT 배너)
6. `high_port_tls` (하이 포트 TLS)
7. `short_lived_certificate` (단기 인증서)
8. `self_signed_certificate` (자가 서명 인증서)
9. `residential_or_broadband_asn_plus_device_signal` (가정용/브로드밴드 ASN + 디바이스 시그널)
10. `positive_asn_plus_tls_or_banner_signal` (긍정 지표에 나타난 ASN + TLS 또는 배너 시그널)
11. `censys_threat_label_if_available` (Censys 위협 라벨 - 사용 가능 시)
12. `new_or_reobserved_service_if_supported` (신규 또는 재관측된 서비스 - 지원 시)

생성된 각 쿼리에 대해 `data_registry/censys_queries.csv`에 한 행씩 기록합니다:

* query_id, query_family, query_text, query_date, snapshot_id, seed_entity, seed_source, expected_signal, raw_count, dedup_count, execution_status, notes

중요 사항:

* Censys 필드명이 고정되어 있다고 가정하지 마십시오.
* 필드명을 유연하게 변경할 수 있도록 설정 가능한 쿼리 템플릿 레이어를 사용하십시오.
* `--validate-query-only` (쿼리 검증 단독) 모드를 추가하십시오.
* `--max-results-per-query` (쿼리당 최대 결과 수) 안전 장치를 추가하십시오.
* IP, IP:port/protocol, 인증서 지문 및 JARM을 기준으로 한 중복 제거 기능을 추가하십시오.

후보군 스키마 (Candidate schema):
각 후보군 행은 다음 필드를 포함해야 합니다:

* candidate_id, entity_key, ip, port, protocol, service_name, transport, banner, http_title, tls_jarm, tls_cert_fingerprint_sha256, tls_cert_not_before, tls_cert_not_after, tls_cert_validity_days, cert_self_signed, asn, as_name, country, observed_at, first_observed, last_observed, pivot_query_id, pivot_family, seed_source, raw_response_path, label = `unlabeled_candidate`

Stage 1 허용 목록 필터링 (Stage 1 allowlist filtering):
다음에 대한 허용 목록 매칭을 구현합니다:

* Tor exit 노드
* CDN ASN 대역
* 클라우드 제공업체 ASN 대역
* 합법적인 VPN 공급업체의 IP 대역
* 보안 조사 스캐너 네트워크
* 학술 연구용 스캐너 네트워크
* 관리형 에지/보안 플랫폼

허용 목록 매칭 유형 (Allowlist matching types):

* exact IP (정확한 IP)
* CIDR range (CIDR 대역)
* ASN (자율 시스템 번호)
* 도메인 또는 조직명 키워드
* 서비스 라벨 키워드

Stage 1 출력 컬럼:

* stage1_removed, stage1_reason, stage1_allowlist_source, stage1_match_type, stage1_match_value

기본 Stage 1 동작:

* 출력 테이블에 모든 행을 그대로 유지합니다.
* 제거 대상으로 분류된 행을 삭제하는 대신 플래그(`stage1_removed`)를 표시합니다.
* Stage 2를 위해 `stage1_removed = false`인 필터링된 뷰를 생성합니다.

Stage 2 스코어링:
설정 가능한 가중치를 가진 해석 가능한 가중 점수 시스템을 구현합니다.

점수 그룹 (Score groups):

1. 네트워크 컨텍스트 (Network context)
   * 가정용 또는 브로드밴드 ASN
   * 소규모 지역 ISP
   * 긍정 지표와 동일한 ASN
   * 클라우드/CDN 벌점(Penalty) 적용
2. 디바이스 노출 (Device exposure)
   * 라우터 배너
   * VPN 배너
   * DVR/NVR/NAS/웹캠 배너
   * 프록시/SOCKS 배너
   * EOL(단종) 장비 암시 배너
3. TLS 및 인증서 동작 (TLS and certificate behavior)
   * 하이 포트 TLS
   * 짧은 인증서 유효기간
   * 자가 서명 인증서
   * 복수의 ASN에 걸쳐 재사용된 인증서
   * 긍정 지표와 동일한 인증서
   * 긍정 지표와 동일한 JARM
4. 시간적 동작 (Temporal behavior)
   * 새로 관측된 서비스
   * 15일 이내에 재관측됨
   * 간헐적 노출
5. 위협 인텔리전스 인접성 (Threat-intelligence proximity)
   * 긍정 지표와 동일한 JARM
   * 긍정 지표와 동일한 인증서
   * 긍정 지표와 동일한 배너 패밀리
   * 긍정 지표와 동일한 ASN에 다른 시그널이 결합됨
6. 부정적 증거 (Negative evidence)
   * 알려진 CDN/클라우드
   * 알려진 Tor 노드
   * 알려진 합법적 VPN
   * 일반 웹 호스팅만 탐지됨
   * 디바이스/TLS/프록시 시그널 없음

출력 컬럼 (Output columns):

* stage2_score, stage2_score_band (low|medium|high|very_high), stage2_score_breakdown (JSON 형식), stage2_positive_feature_count, stage2_negative_feature_count, stage2_explanation, review_priority

기본 점수 대역 (Default score band):

* low: score < 3
* medium: 3 <= score < 6
* high: 6 <= score < 9
* very_high: score >= 9
* 임계값은 설정 파일에서 변경이 가능해야 합니다.

출력 파일:

* `data/processed/candidates_raw.parquet`
* `data/processed/candidates_stage1.parquet`
* `data/processed/candidates_stage2_scored.parquet`
* `data/redacted/candidates_stage2_scored_redacted.csv`
* 업데이트된 `data_registry/censys_queries.csv`
* 업데이트된 `claim_review/unresolved_claims.md`

CLI 커맨드:
다음 인자들을 갖는 `orbhunt collect-candidates` 명령을 추가합니다:

* `--positive-features data/processed/positive_feature_vectors.parquet`
* `--mode api|snapshot|dry-run`
* `--max-results-per-query 1000`
* `--validate-query-only`
* `--out data/processed/candidates_raw.parquet`

다음 인자들을 갖는 `orbhunt run-stage1-stage2` 명령을 추가합니다:

* `--candidates data/processed/candidates_raw.parquet`
* `--allowlists data_registry/allowlists.csv`
* `--weights configs/scoring_weights.yaml`
* `--out data/processed/candidates_stage2_scored.parquet`
* `--redacted-out data/redacted/candidates_stage2_scored_redacted.csv`

수락 기준:

* 후보군 수집이 API 키 없이 dry-run 모드로 실행 가능해야 합니다.
* 실행 전에 쿼리 실행 계획이 저장되어야 합니다.
* 파싱하기 전에 Censys 원본 응답이 저장되어야 합니다.
* Stage 1은 허용 목록에 매칭된 레코드를 삭제하지 않고 마킹만 해야 합니다.
* Stage 2는 해석 가능한 스코어링 세부 내역(Breakdowns)을 제공해야 합니다.
* 어떤 행도 악성으로 확정하여 라벨링하지 않아야 합니다.
* 마스킹 출력은 기본적으로 의심되는 실제 피해자 IP를 노출하지 않아야 합니다.
