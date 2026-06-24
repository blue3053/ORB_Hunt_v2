# Censys 텔레메트리와 다중 피처 휴리스틱을 이용한 ORB 인프라 후보 랭킹: ORBHunt 파이프라인 설계와 초기 실증

## 초록

운영 릴레이 박스(Operational Relay Box, ORB)는 위협 행위자가 공격 원점을 은닉하고 차단 정책을 우회하기 위해 침해된 SOHO 라우터, IoT 장비, NAS, VPN 게이트웨이 등을 중계 인프라로 활용하는 운용 방식이다. ORB 노드는 주거용 ISP 대역의 동적 IP 주소 위에서 짧은 수명으로 관측되는 경우가 많아, 단순 IP 블랙리스트나 단일 시그니처 기반 탐지는 오탐과 누락을 동시에 유발한다.

본 논문은 방어 연구 목적의 ORB 후보 발굴 파이프라인인 ORBHunt를 제안한다. ORBHunt는 공개 및 연구용 위협 인텔리전스(CTI) 원천에서 양성 지표 세트를 구축하고, Censys 관측 데이터를 시간 윈도우 기반으로 매칭한 뒤, JARM, TLS 인증서, 배너 패밀리, ASN 토폴로지, 시간적 재관측 여부를 결합하여 후보 인프라를 랭킹한다. 파이프라인은 능동 스캔 없이 수동적 텔레메트리와 로컬 스냅샷만 사용하며, 피해자 IP는 외부 산출물에서 자동 비식별화한다.

현재 프로젝트 산출물 기준으로 ORBHunt는 130개의 양성 CTI 엔티티를 구축하고, 241개의 양성 Censys 관측치를 생성했으며, 67개의 피벗 질의를 통해 237개의 후보 관측치를 수집했다. Stage 1 토폴로지 필터는 클라우드, CDN, Microsoft 허용 목록 자산 10개(4.2%)를 제거했고, Stage 2 스코어링은 남은 227개 후보의 평균 점수 9.81점, 표준편차 7.19점, 최대 29.0점을 산출했다. 20점 이상 관찰군은 27개였으며, 상위 후보는 한국 Korea Telecom 및 프랑스 Orange S.A. 대역의 주거용 또는 접근망 특성을 보이는 비식별화 노드로 정렬되었다.

본 연구의 기여는 세 가지다. 첫째, 이종 CTI 원천을 UTC 기반의 추적 가능한 양성 세트로 정형화한다. 둘째, Censys API 및 로컬 스냅샷을 모두 지원하는 시간 인접성 기반 매칭 구조를 제공한다. 셋째, 클라우드/스캐너 노이즈를 먼저 제거하고 다중 약신호를 가중 합산하는 실무형 ORB 후보 랭킹 모델을 제시한다.

**주요어:** Operational Relay Box, ORB, Censys, CTI, JARM, TLS Certificate, SOHO Router, Threat Infrastructure, Passive Detection

---

## 1. 서론

국가 지원 위협 행위자와 장기 지속 위협(APT) 그룹은 방어자의 관측 지점을 회피하기 위해 점점 더 일반 인터넷 환경과 유사한 인프라를 활용한다. 특히 ORB 네트워크는 공격자가 직접 소유한 서버가 아니라 침해된 가정용 라우터, 소규모 사무실 장비, IoT 장치, VPN 장비 등을 중계 경로로 사용하는 방식이다. 이러한 구조는 공격 트래픽을 주거용 ISP 대역이나 합법적 장비 배너 뒤에 숨기므로, 전통적인 데이터센터 기반 C2 탐지나 정적 IP 차단 정책을 어렵게 만든다.

정적 침해지표(IoC) 차단은 ORB 환경에서 두 가지 문제를 낳는다. 첫째, 동적 IP 주소의 소유권이 바뀌면 과거 악성 IP가 정상 사용자에게 재할당될 수 있다. 둘째, ORB 노드는 라우터, 프록시, VPN, 임베디드 HTTP 서버처럼 정상 장비에서도 흔히 보이는 신호를 노출하므로, 단일 배너나 단일 포트 조건만으로는 충분히 구분하기 어렵다. 따라서 방어자는 특정 IP를 즉시 차단하기보다, 관측 가능한 여러 약신호를 결합하여 조사 우선순위를 산정하는 랭킹 체계가 필요하다.

본 연구는 이 문제를 다루기 위해 ORBHunt를 설계하고 구현했다. ORBHunt는 CTI 원천에서 양성 지표를 수집하고, Censys 원격 관측 데이터를 결합하며, 후보 탐색을 위한 적응형 피벗을 수행하고, 2단계 필터링 및 스코어링으로 잠재적 ORB 후보를 정렬한다. 연구 범위는 공격 수행이나 능동 스캔이 아니라 방어적 분석과 재현 가능한 데이터 파이프라인 구축에 한정한다.

---

## 2. 배경 및 문제 정의

### 2.1 ORB 인프라의 특성

ORB 인프라는 전통적인 전용 VPS 기반 C2 인프라와 달리 다음과 같은 특징을 갖는다.

1. **주거용 또는 소규모 접근망 분포:** 일반 ISP, broadband, fiber, DSL, cable 대역에서 관측될 수 있다.
2. **정상 장비와 유사한 서비스 표면:** 라우터 관리 페이지, 임베디드 HTTP 서버, VPN 포털, NAS, DVR/NVR 배너를 노출할 수 있다.
3. **암호학적 또는 구현상 재사용 흔적:** 동일 JARM, 자체 서명 인증서, 짧은 인증서 유효기간, 동일 인증서 재사용 등이 나타날 수 있다.
4. **짧은 시간 수명:** CTI 보고 시점과 실제 관측 시점 사이의 불일치가 잦아 시간 윈도우 기반 매칭이 필요하다.

### 2.2 기존 접근의 한계

본 연구가 비교 대상으로 삼는 기본 탐지 접근은 세 가지다.

1. **JARM 단일 피벗:** 특정 TLS 핸드셰이크 지문과 일치하는 모든 호스트를 찾는다. 그러나 정상 호스팅 서비스나 유사 스택을 사용하는 장비가 함께 수집될 수 있다.
2. **주거용 ASN + 하이 포트 TLS:** 주거망에서 1024번 이상 포트의 TLS 서비스를 찾는다. 개인 서버나 합법적 원격 관리 장비를 대량 포함할 수 있다.
3. **다중 CTI 중첩:** 둘 이상의 CTI 출처에 나타난 IP만 신뢰한다. 정밀도는 높일 수 있으나, 새 후보를 선제적으로 찾는 능력은 제한된다.

ORBHunt는 이 한계를 줄이기 위해 단일 규칙이 아니라 ASN, 배너, TLS, 인증서, CTI 인접성, 시간적 특징을 함께 사용한다.

---

## 3. 시스템 개요

ORBHunt는 다음 네 개의 CLI 단계로 구성된다.

```text
CTI 원천
  -> build-positive-set
  -> enrich-positive-censys
  -> collect-candidates
  -> run-stage1-stage2
  -> 비식별화된 후보 랭킹 산출물
```

각 단계는 중간 산출물을 CSV 및 Parquet 형태로 저장하므로, 연구자는 특정 단계의 입력과 출력을 독립적으로 검토할 수 있다.

### 3.1 Positive Set 구축

`build-positive-set` 단계는 `data_registry/positive_sources.csv`에 등록된 CTI 원천을 읽고, 원본 파일에서 IP, IP:Port, 도메인, 인증서 지문, JARM 등 네트워크 관측 가능한 지표를 추출한다. 정형화 과정은 다음을 포함한다.

1. 난독화된 지표의 refanging
2. 사설, 루프백, 예약, 멀티캐스트 주소 제외
3. UTC ISO 8601 시간 정규화
4. `entity_key` 기반 중복 제거
5. 라벨 정책 기반 `label_tier`, `confidence_score`, `training_weight` 산정
6. `raw_publishable` 및 `redaction_required` 기반 비식별화

현재 데이터 기준 양성 세트는 130개 엔티티이며, 라벨 분포는 `candidate_seed_only` 107개, `orb_confirmed` 17개, `edge_relay_or_proxy_abuse` 6개다. 사설 대역, 부적합 지표, 파일 해시 등 Censys 매칭에 적합하지 않은 항목 241개는 제외 감사 테이블에 보존된다.

#### 3.1.1 Positive Set 생성을 위한 CTI 원천 구성

Positive Set 생성을 위해 사용한 CTI 원천은 `data_registry/positive_sources.csv`에 등록된 10개 항목이다. 원천은 공개 OSINT 보고서, 정부 공동 권고문, 연구용 감염 장비 피드, 제한 공유 MISP 피드, 상용 APT 보고서로 구성되어 있으며, 각 원천은 `source_id`, `source_type`, `licensing`, `confidence_default` 값을 가진다. 이 메타데이터는 단순 출처 표시가 아니라 라벨 채택, 신뢰도 계산, 중복 병합 과정의 입력으로 사용된다.

| `source_id` | CTI 원천 | 유형 | 라이선스/공유 범위 | 기본 신뢰도 | Positive Set 내 역할 |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `lumen_2023` | Lumen Black Lotus Labs ORB Report | report | public_osint | 0.95 | ORB 네트워크와 중계 인프라의 고신뢰 시드 |
| `lumen_raptor_train` | Lumen Black Lotus Labs Raptor Train | csv | public_osint | 0.95 | Raptor Train 관련 IoT 봇넷/C2 시드 |
| `cisa_volt_typhoon` | CISA Volt Typhoon Joint Advisory | csv | public_osint | 0.95 | Volt Typhoon SOHO 프록시 악용 지표 |
| `fbi_pdf` | FBI IC3 Flax Typhoon Advisory | pdf | public_osint | 0.90 | PDF 권고문 기반 Flax Typhoon 인프라 지표 |
| `sekoia_html` | Sekoia PolarEdge Blog | html | public_osint | 0.85 | HTML 블로그 기반 라우터/프록시 인프라 맥락 |
| `shadowserver_iot` | Shadowserver IoT Botnet Feeds | feed | research_use | 0.85 | 감염 SOHO/IoT 장비 관측 피드 |
| `misp_feed_01` | MISP Shared C2 Indicators | misp | restricted_sharing | 0.80 | 공동 대응 과정에서 공유된 C2 지표 |
| `mandiant_apt_report` | Mandiant APT Operational Relay | report | commercial | 0.90 | APT 프록시/릴레이 인프라 근거 |
| `mstic_flax_typhoon` | Microsoft Flax Typhoon Infrastructure | csv | public_osint | 0.90 | VPN 및 웹셸 C2 관련 인프라 맥락 |
| `orb_hunt_project` | ORB_Hunt Project CTI | report | public_osint | 1.00 | 연구자가 수집한 보강 시드 |

원본 파일은 `data/raw/cti/` 아래에 보존되며, CSV, TXT, JSON/MISP/STIX, PDF, HTML 형식을 모두 포함한다. 예를 들어 CISA와 Lumen Raptor Train 지표는 CSV, Shadowserver와 Raptor Train 목록은 TXT, MISP 공유 피드는 JSON, FBI 권고문은 PDF, Sekoia 보고서는 HTML로 처리된다. 같은 디렉터리의 `tor_exit_list.txt`, `vpn_ranges.txt`, `residential_asns.txt` 같은 보조 목록은 Positive Set 자체의 양성 근거라기보다 필터링과 네트워크 문맥 판단을 보조하는 자료로 분리해 사용한다.

#### 3.1.2 CTI 파싱 및 정형화 절차

CTI 원천은 형식이 서로 다르므로, ORBHunt는 파일 유형별 파서를 적용한 뒤 공통 정규화 스키마로 변환한다. CSV는 헤더 기반 행을 직접 읽고, MISP 및 STIX JSON은 이벤트 속성 또는 indicator object에서 지표 값을 추출한다. PDF는 텍스트를 추출한 뒤 IP와 도메인을 식별하며, FBI Flax Typhoon 권고문처럼 표 구조가 알려진 경우에는 도메인, IP, 날짜가 함께 나타나는 패턴을 별도 처리한다. HTML은 script/style을 제거한 본문 텍스트에서 IP, 해시, 도메인을 추출하되, `github.com`, `virustotal.com`, `censys.io`처럼 보고서 문맥상 일반 참조 도메인은 제외한다. TXT 목록은 줄 단위로 읽으면서 CIDR, 날짜, 첫 번째 지표 토큰을 해석한다.

정형화 단계는 다음 규칙을 적용한다.

1. `hxxp`, `[.]`, `(dot)` 등 defanged 표기를 표준 표기로 복원한다.
2. `IP`, `IP:Port`, `domain`, `cert_sha256`, `jarm` 유형을 구분한다.
3. `IP:Port` 지표는 포트 범위와 프로토콜을 검증하고 `ip:port/protocol` 형태의 `entity_key`로 만든다.
4. 모든 `first_seen`, `last_seen`, `publication_date`, `collection_date`는 UTC ISO 8601 형식으로 직렬화한다.
5. 원본 파일 해시를 `provenance_input_file_hashes`에 남겨 재현성과 감사 가능성을 확보한다.
6. 기본적으로 원시 IP는 공개 불가로 간주하며, 명시적으로 허용된 경우에만 `raw_publishable`을 참으로 둔다.

이 과정을 거친 지표는 `indicator_id`, `entity_key`, `entity_type`, 네트워크 식별자, 출처, 시간 필드, 라벨 필드, 공개 가능 여부를 갖는 표준 레코드로 변환된다.

#### 3.1.3 라벨 채택 및 제외 정책

Positive Set 라벨은 `configs/labeling_policy.yaml`과 `orbhunt.cti.label_policy`의 규칙을 함께 사용해 산정한다. 라벨 계층은 `orb_confirmed`, `edge_relay_or_proxy_abuse`, `botnet_c2_or_iot_c2`, `candidate_seed_only`, `exclude` 순으로 정의된다. 중복 병합 시에는 더 높은 양성 근거를 갖는 라벨이 우선되며, 서로 다른 출처에서 같은 엔티티가 발견되면 출처 수와 신뢰도가 함께 반영된다.

채택 규칙은 다음과 같이 요약된다.

| 규칙 | 조건 | 라벨 |
| :--- | :--- | :--- |
| Rule A | 1차 보고서가 ORB, covert relay network, operational relay network 등을 명시 | `orb_confirmed` |
| Rule B | 1차 보고서가 라우터, DVR/NVR, 카메라, NAS, VPN 등 edge relay 장비 맥락을 제시 | `orb_confirmed` |
| Rule C | 1차 보고서가 인증서 또는 JARM 피벗 지표를 제공 | `orb_confirmed` |
| Rule D | 2개 이상 출처에서 관측되고 SOHO/라우터 특징이 함께 나타남 | `edge_relay_or_proxy_abuse` |
| Rule E | Shadowserver, CERT, sinkhole, honeypot 계열 신뢰 파트너가 감염 SOHO/IoT 맥락을 제공 | `botnet_c2_or_iot_c2` |
| Rule F | 단일 출처 C2 지표지만 명시적 ORB 근거가 부족함 | `candidate_seed_only` |

반대로 다음 조건은 `exclude`로 처리한다.

1. 도메인만 있고 시간 제한이 있는 passive DNS 또는 해석 근거가 없는 경우
2. `first_seen`과 `last_seen`이 모두 없어 시간 매칭 기준점이 없는 경우
3. 신뢰도 낮은 단일 출처 항목인 경우
4. 악성 근거 없이 단순 주거망, 클라우드, CDN, VPN, Tor 문맥만 존재하는 경우
5. 사설, 루프백, 링크 로컬, 멀티캐스트, 예약 IP 대역에 속하는 경우
6. 파일 해시처럼 Censys 기반 네트워크 관측과 직접 연결하기 어려운 지표인 경우

학습 또는 점수 보정에 사용할 수 있는 `training_weight`는 라벨 계수, 출처 기본 신뢰도, 출처 중첩 계수, 최신성 감쇠 계수를 곱해 계산된다. 이 방식은 명시적 ORB 보고와 다중 출처 중복 지표에 더 높은 가중치를 주고, 오래되었거나 약한 단일 출처 지표의 영향은 낮춘다.

#### 3.1.4 Positive Set 내 CTI 기여 분포

중복 제거 후 Positive Set의 출처 기여는 단일 출처와 복수 출처 병합 레코드가 함께 존재한다. 현재 산출물 기준 `source_id` 병합 분포는 다음과 같다.

| 병합된 `source_id` | 엔티티 수 | 해석 |
| :--- | ---: | :--- |
| `fbi_pdf, shadowserver_iot` | 78 | FBI 권고문과 Shadowserver IoT 관측이 겹친 고밀도 지표군 |
| `shadowserver_iot` | 21 | Shadowserver 단독 감염 SOHO/IoT 관측 지표 |
| `cisa_volt_typhoon, lumen_2023` | 20 | Volt Typhoon 관련 CISA 권고와 Lumen ORB 보고서가 중첩된 지표 |
| `fbi_pdf` | 4 | FBI PDF 권고문 단독 지표 |
| `lumen_raptor_train` | 3 | Raptor Train 관련 Lumen 지표 |
| `lumen_2023` | 2 | Lumen ORB 보고서 단독 지표 |
| `mandiant_apt_report` | 1 | Mandiant APT 릴레이 보고서 단독 지표 |
| `orb_hunt_project` | 1 | 연구 프로젝트 보강 지표 |

전체 130개 Positive Set 엔티티 중 98개는 2개 출처가 병합된 레코드이고, 32개는 단일 출처 레코드다. 이 분포는 ORBHunt가 단순히 하나의 보고서에서 IP 목록을 복사한 것이 아니라, 서로 다른 CTI 원천의 중첩과 충돌을 정규화하여 양성 세트를 구성했음을 보여준다. 또한 `claim_review/unresolved_claims.md`에는 라벨 충돌이나 Censys 매칭 실패가 남아 있어, 논문 제출 전 검토가 필요한 지표를 추적할 수 있다.

### 3.2 Censys 관측 보강

`enrich-positive-censys` 단계는 양성 지표의 시간 기준점을 중심으로 Censys 관측치를 매칭한다. 시간 앵커는 다음 우선순위를 따른다.

| 시간 앵커 | 매칭 윈도우 | 신뢰도 |
| :--- | :--- | :--- |
| `first_seen` | 전후 7일 | 높음 |
| `last_seen` | 이전 14일, 이후 1일 | 중간 |
| `publication_date` | 이전 30일, 이후 7일 | 낮음 |

IP 지표는 50개 단위로 묶어 `host.ip = "..." or host.ip = "..."` 형태의 Bulk CenQL 질의를 생성한다. 인증서와 JARM 같은 비 IP 지표는 별도 검색 질의로 처리한다. API 비용과 속도 제한을 줄이기 위해 로컬 Censys 스냅샷을 스트리밍 방식으로 읽는 `snapshot` 모드도 제공한다.

현재 산출물에는 241개의 양성 Censys 관측치가 있으며, 이 중 236개는 IP 기준 전체 서비스 관측(`ip_only_all_services`), 4개는 특정 서비스 매칭(`exact_service_match`), 1개는 비 IP observable 매칭이다.

### 3.3 적응형 피벗 기반 후보 수집

`collect-candidates` 단계는 양성 관측치에서 다음 피벗 키를 추출한다.

1. TLS 인증서 지문
2. JARM 지문
3. 배너 키워드 패밀리

피벗 생성 과정에서는 널 JARM, 신뢰된 공개 CA 인증서, 과도하게 일반적인 배너 키워드를 가지치기한다. 생성된 질의는 최대 50개 단위로 OR 결합되어 실행되며, 7일 이내 캐시가 있으면 API 호출 대신 `data/cache/censys`의 캐시를 사용한다. 현재 `data_registry/censys_queries.csv`에는 67개 질의가 기록되어 있으며, `banner_family` 23개, `tls_jarm` 22개, `cert_fingerprint` 22개로 구성된다.

### 3.4 Stage 1 토폴로지 필터

Stage 1은 후보군 중 탐지 목적에 부적합한 대형 인프라 또는 알려진 중계 서비스를 제거한다. 제거 조건은 다음과 같다.

1. 명시적 allowlist IP 또는 ASN
2. 클라우드/CDN ASN
3. Tor exit 노드
4. 알려진 VPN 노드

현재 후보 237개 중 10개(4.2%)가 Stage 1에서 제거되었다. 제거 사유는 Major Cloud or CDN ASN 9개, Microsoft ASN allowlist 1개다.

### 3.5 Stage 2 다중 피처 스코어링

Stage 2는 Stage 1을 통과한 후보에 대해 가중 합산 점수 \(S(x)\)를 계산한다.

\[
S(x) = \sum_{i=1}^{n} w_i f_i(x) + M \cdot \text{sim}_{banner}(x, P)
\]

여기서 \(w_i\)는 설정 파일의 피처 가중치, \(f_i(x)\)는 후보 \(x\)에서 피처가 활성화되었는지를 나타내는 이진값, \(M\)은 배너 유사도 승수다. 현재 구현에서 배너 유사도는 Levenshtein 거리가 아니라 토큰 집합의 Jaccard 유사도를 사용한다.

\[
\text{sim}_{banner}(x, P) =
\max_{p \in P}
\frac{|T(x) \cap T(p)|}{|T(x) \cup T(p)|}
\]

주요 가중치는 다음과 같다.

| 피처 그룹 | 대표 피처 | 가중치 |
| :--- | :--- | ---: |
| 네트워크 컨텍스트 | `is_residential_or_broadband_asn` | +15 |
| 네트워크 컨텍스트 | `is_cloud_or_cdn_asn` | -20 |
| 네트워크 컨텍스트 | `is_tor_exit` | -30 |
| 디바이스/배너 | `has_router_banner` | +20 |
| 디바이스/배너 | `has_proxy_banner` | +25 |
| 디바이스/배너 | `has_eol_device_hint` | +10 |
| TLS/인증서 | `jarm_seen_in_positive` | +25 |
| TLS/인증서 | `cert_seen_in_positive` | +35 |
| TLS/인증서 | `cert_validity_le_30d` | +15 |
| CTI 인접성 | `same_cert_as_positive` | +30 |
| CTI 인접성 | `same_jarm_as_positive` | +15 |
| 시간성 | `reobserved_within_15d` | +15 |
| 배너 유사도 | `banner_similarity_to_positive` | 유사도 × 20 |

---

## 4. 구현

ORBHunt는 Python 패키지 `orbhunt`로 구현되며, `pyproject.toml`은 `pandas`, `pydantic`, `pyyaml`, `requests`, `httpx`, `pyarrow`, `beautifulsoup4`, `pypdf`, `censys-platform` 등을 의존성으로 선언한다. 주요 모듈은 다음과 같다.

| 영역 | 모듈 | 역할 |
| :--- | :--- | :--- |
| CTI 수집 | `orbhunt.cti.ioc_extractors` | CSV, TXT, PDF, HTML, JSON, STIX/MISP 원천에서 지표 추출 |
| 정규화 | `orbhunt.cti.normalizers` | 지표 타입 판별, 포트/프로토콜 파싱, UTC 정규화 |
| 검증 | `orbhunt.cti.validators` | 사설/예약 IP 및 부적합 지표 제외 |
| Censys | `orbhunt.censys.historical_lookup` | 시간 윈도우 기반 IP 및 observable 매칭 |
| Censys | `orbhunt.censys.adaptive_pivots` | 인증서, JARM, 배너 기반 피벗 질의 생성 |
| 피처 | `orbhunt.features.*` | ASN, 배너, TLS, 시간, CTI 인접성 피처 추출 |
| 필터링 | `orbhunt.filters.stage1_filter` | allowlist 및 토폴로지 기반 후보 제거 |
| 스코어링 | `orbhunt.filters.stage2_scoring` | 설정 기반 가중 합산 점수 계산 |

스키마는 Pydantic 모델로 정의된다. `RawIndicator`, `PositiveLabel`, `CensysObservation`, `FeatureVector`는 데이터 생명주기별 필드를 명확히 분리하며, 모든 datetime 필드는 UTC 직렬화를 강제한다.

---

## 5. 실험 설정

### 5.1 데이터셋

분석에는 다음 산출물을 사용했다.

| 산출물 | 행 수 | 설명 |
| :--- | ---: | :--- |
| `data/processed/positive_set.csv` | 130 | 정형화 및 중복 제거된 양성 CTI 엔티티 |
| `data/processed/positive_set_excluded.csv` | 241 | 제외된 지표 감사 로그 |
| `data/processed/positive_censys_observations.csv` | 241 | 양성 지표 기반 Censys 관측치 |
| `data_registry/censys_queries.csv` | 67 | 적응형 피벗 질의 로그 |
| `data/processed/candidate_observations.csv` | 237 | 피벗으로 수집된 후보 관측치 |
| `data/processed/feature_vectors.csv` | 237 | Stage 1/2 결과가 포함된 후보 피처 벡터 |
| `data/redacted/redacted_features.csv` | 237 | IP가 비식별화된 외부 공유용 피처 벡터 |

### 5.2 평가지표

현재 프로젝트 산출물은 후보 랭킹 및 분포 분석 중심의 초기 실증 결과를 제공한다. 향후 독립 검증 세트가 확보되면 다음 지표로 성능을 검증한다.

1. **Recall @ K:** 상위 K개 후보 중 실제 ORB로 확인되는 비율
2. **Precision at Threshold:** 특정 점수 임계값 이상 후보의 정밀도
3. **False Positive Rate:** 허니팟, allowlist, 정상 SOHO 기준 세트에 대한 오탐률
4. **Temporal Stability:** 동일 후보가 15일, 30일, 60일 윈도우에서 재관측되는 비율

현재 원고의 결과는 독립 검증 완료 성능이라기보다, 구현된 파이프라인이 후보를 어떻게 압축하고 정렬하는지 보여주는 초기 실증으로 해석해야 한다.

---

## 6. 결과

### 6.1 Stage 1 필터링 결과

전체 후보 관측치 237개 중 10개가 Stage 1에서 제거되었다.

| Stage 1 결과 | 개수 | 비율 |
| :--- | ---: | ---: |
| 제거됨 | 10 | 4.2% |
| 생존 | 227 | 95.8% |

제거 사유는 Major Cloud or CDN ASN 9개, Microsoft Corporation ASN allowlist 1개다. 이는 Censys 피벗 과정에서 수집되는 대형 클라우드 및 CDN 노이즈가 후속 점수 계산 전에 제거될 수 있음을 보여준다.

### 6.2 Stage 2 점수 분포

Stage 1을 통과한 227개 후보의 Stage 2 점수 통계는 다음과 같다.

| 통계 | 값 |
| :--- | ---: |
| 후보 수 | 227 |
| 평균 | 9.81 |
| 표준편차 | 7.19 |
| 최소 | 2.15 |
| 최대 | 29.00 |

점수 구간별 분포는 다음과 같다.

| 구간 | 해석 | 개수 | 비율 |
| :--- | :--- | ---: | ---: |
| 75 이상 | 고신뢰 후보 | 0 | 0.0% |
| 45 이상 75 미만 | 중신뢰 후보 | 0 | 0.0% |
| 20 이상 45 미만 | 관찰 우선 후보 | 27 | 11.9% |
| 10 이상 20 미만 | 저위험 후보 | 62 | 27.3% |
| 10 미만 | 배경 후보 | 138 | 60.8% |

현재 점수 분포에서는 설정상 `high_confidence`와 `medium_confidence` 임계값을 넘는 후보가 없다. 이는 임계값이 차단 자동화보다 조사 우선순위 큐에 적합하도록 보수적으로 설정되어 있음을 시사한다.

### 6.3 국가 및 ASN 분포

Stage 1을 통과한 후보의 상위 국가 분포는 다음과 같다.

| 국가 | 개수 | 비율 |
| :--- | ---: | ---: |
| US | 142 | 62.6% |
| KR | 15 | 6.6% |
| DE | 14 | 6.2% |
| HK | 14 | 6.2% |
| FR | 11 | 4.8% |
| CN | 9 | 4.0% |

상위 ASN은 미국 Department of Defense 대역 69개(30.4%), GoDaddy 49개(21.6%), Korea Telecom 15개(6.6%), Tcloudnet 14개(6.2%), Orange S.A. 10개(4.4%) 순이다. 흥미로운 점은 미국 대형망 후보가 수량상 우세하지만, 최상위 점수는 주거용 또는 접근망 특성을 갖는 한국 및 프랑스 후보에서 나타났다는 점이다.

### 6.4 상위 후보 프로파일

외부 공유용 결과는 마지막 옥텟을 마스킹한 비식별화 IP만 사용한다.

| 순위 | 비식별 IP | 포트 | 국가 | ASN/사업자 | 점수 | 주요 기여 피처 |
| ---: | :--- | ---: | :---: | :--- | ---: | :--- |
| 1 | `14.84.5.xxx` | 7162 | KR | Korea Telecom | 29.0 | 주거/브로드밴드 ASN +15, 배너 유사도 +14.0 |
| 2 | `14.84.5.xxx` | 7163 | KR | Korea Telecom | 29.0 | 주거/브로드밴드 ASN +15, 배너 유사도 +14.0 |
| 3 | `14.84.5.xxx` | 7547 | KR | Korea Telecom | 28.3 | 주거/브로드밴드 ASN +15, 배너 유사도 +13.33 |
| 4 | `149.62.152.xxx` | 5001 | FR | NAITWAYS SAS | 27.9 | EOL 장비 힌트 +10, 배너 유사도 +17.94 |
| 5 | `92.158.236.xxx` | 50995 | FR | Orange S.A. | 26.1 | 주거/브로드밴드 ASN +15, 배너 유사도 +11.11 |
| 6 | `14.84.5.xxx` | 8080 | KR | Korea Telecom | 26.1 | 주거/브로드밴드 ASN +15, 배너 유사도 +11.11 |
| 7 | `14.84.5.xxx` | 8084 | KR | Korea Telecom | 26.1 | 주거/브로드밴드 ASN +15, 배너 유사도 +11.11 |
| 8 | `92.158.236.xxx` | 50999 | FR | Orange S.A. | 26.1 | 주거/브로드밴드 ASN +15, 배너 유사도 +11.11 |
| 9 | `86.193.236.xxx` | 50995 | FR | Orange S.A. | 26.1 | 주거/브로드밴드 ASN +15, 배너 유사도 +11.11 |
| 10 | `92.158.236.xxx` | 51004 | FR | Orange S.A. | 26.1 | 주거/브로드밴드 ASN +15, 배너 유사도 +11.11 |

상위 후보의 공통점은 단일 결정적 지표만으로 점수가 높아진 것이 아니라, 접근망 위치와 양성 배너와의 토큰 유사도가 결합되었다는 점이다. 따라서 이 결과는 즉시 차단 목록이라기보다 추가 패시브 검증, 소유자 통지, 시간 재관측, 관련 인증서/JARM 검토의 우선순위를 정하는 데 적합하다.

---

## 7. 논의

### 7.1 방어 운영상 의미

ORBHunt는 후보를 악성으로 단정하지 않고 조사 우선순위를 산정한다. 이는 ORB 환경에서 중요하다. 피해 노드가 일반 가입자망에 위치할 수 있기 때문에, 높은 점수는 차단 결정이 아니라 보강 관찰과 검증의 근거로 해석되어야 한다.

Stage 1과 Stage 2의 분리는 운영적으로 유용하다. Stage 1은 알려진 대형 클라우드, CDN, VPN, Tor, scanner 노이즈를 정책적으로 제거한다. Stage 2는 남은 후보를 약신호의 조합으로 점수화한다. 이 구조는 SOC 환경에서 오탐 피로를 줄이고, 분석가가 검토할 후보 수를 줄이는 데 기여할 수 있다.

### 7.2 데이터 윤리

ORB 후보는 공격자가 소유한 서버가 아니라 침해된 피해자 장비일 가능성이 있다. 따라서 본 파이프라인은 원시 IP를 공개 가능한 결과물에 그대로 노출하지 않는다. `raw_publishable`이 거짓인 지표는 마지막 옥텟을 `xxx`로 마스킹하고, URL 필드는 피해자 IP 노출을 피하도록 대체한다. 논문 본문과 부록 역시 비식별화된 후보만 사용해야 한다.

### 7.3 구현상 한계

현재 구현에는 다음 한계가 있다.

1. `cert_reused_across_asns`는 스키마와 가중치에는 포함되어 있으나, 현재 피처 추출 경로에서는 보수적으로 비활성화되어 있다.
2. Stage 2의 `confidence_flag`는 `high_confidence`와 `medium_confidence` 임계값만 실질적으로 구분하며, `low_confidence` 설정값은 별도 구간 분석에서 보완적으로 사용된다.
3. 배너 유사도는 토큰 Jaccard 방식이므로 짧은 배너나 일반 키워드에 민감할 수 있다.
4. 현재 실험은 독립 정답 세트를 이용한 정밀도/재현율 검증이 아니라 랭킹 산출물의 초기 실증이다.
5. Censys API 스키마 변화와 검색 필드 차이로 일부 observable 질의는 실패 로그에 남을 수 있다.

---

## 8. 향후 연구

향후 연구는 다음 방향으로 확장한다.

1. **독립 검증 세트 구축:** 비공개 CTI, 파트너 검증, 허니팟 자료를 분리하여 Precision, Recall @ K, FPR을 산정한다.
2. **시간 수명 모델링:** 후보가 15일, 30일, 60일 후에도 재관측되는지 추적해 동적 IP의 세션 TTL을 추정한다.
3. **인증서 재사용 그래프:** 동일 인증서가 여러 ASN과 국가에서 재사용되는 패턴을 그래프로 모델링한다.
4. **임계값 보정:** 운영 환경별 위험 허용도에 맞춰 20점, 45점, 75점 임계값의 의미를 재보정한다.
5. **배너 유사도 개선:** Jaccard 기반 비교에 n-gram, edit distance, BM25 또는 임베딩 기반 유사도를 결합해 일반 키워드 편향을 줄인다.
6. **재현성 패키징:** 원시 피해 IP를 제외한 redacted dataset, 설정 파일, 실행 명령, 테스트 결과를 논문 부록으로 정리한다.

---

## 9. 결론

본 논문 초안은 ORBHunt 프로젝트를 방어 연구용 ORB 후보 탐지 파이프라인으로 정리했다. ORBHunt는 이종 CTI 원천에서 양성 지표를 구축하고, Censys 관측 데이터를 시간 윈도우로 보강하며, 적응형 피벗으로 후보를 수집한 뒤, 토폴로지 필터와 다중 피처 스코어링으로 조사 우선순위를 산정한다.

초기 실증 결과, ORBHunt는 237개 후보 중 10개의 클라우드/CDN성 노이즈를 제거하고, 남은 227개 후보를 평균 9.81점, 최대 29.0점의 점수 분포로 정렬했다. 상위 후보는 Korea Telecom 및 Orange S.A. 등 접근망 성격을 갖는 대역에 집중되었으며, 이는 단순 수량 분포와 위험 우선순위가 다를 수 있음을 보여준다.

다만 현재 결과는 독립 검증 완료 모델의 최종 성능이 아니라, 파이프라인과 랭킹 방식의 초기 실증이다. 향후 독립 검증 세트, 시간 수명 관찰, 인증서 재사용 그래프, 임계값 보정이 추가되면 ORBHunt는 ORB 인프라 조사 우선순위 산정과 피해자 노출을 최소화하는 방어 연구 도구로 발전할 수 있다.

---

## 참고문헌 후보

> 아래 항목은 현재 프로젝트의 CTI 소스 레지스트리와 문서 구조를 바탕으로 한 참고문헌 후보이며, 최종 제출 전 정확한 제목, 발행일, URL, 접근일을 확인해 서지 형식에 맞춰 정리해야 한다.

1. Lumen Black Lotus Labs, ORB 및 Raptor Train 관련 위협 인텔리전스 보고서.
2. CISA, Volt Typhoon 관련 공동 보안 권고 및 SOHO 라우터 악용 지표.
3. FBI IC3, Flax Typhoon 관련 공동 사이버보안 권고.
4. Microsoft MSTIC, Flax Typhoon 인프라 분석 보고서.
5. Sekoia, PolarEdge 및 라우터 기반 프록시 인프라 분석 블로그.
6. Shadowserver Foundation, IoT botnet 및 감염 장비 관측 피드.
7. Censys Platform, Host Search 및 Internet telemetry API 문서.

---

## 부록 A. 재현 명령

```powershell
orbhunt build-positive-set --sources data_registry/positive_sources.csv --raw-dir data/raw/cti --out data/processed/positive_set.parquet --redacted-out data/redacted/positive_set_redacted.csv --policy configs/labeling_policy.yaml
```

```powershell
orbhunt enrich-positive-censys --mode api --positive-set data/processed/positive_set.parquet --config configs/censys.yaml --out data/processed/positive_feature_vectors.parquet --redacted-out data/redacted/positive_feature_vectors_redacted.csv
```

```powershell
orbhunt collect-candidates --config-dir configs --output-dir data
```

```powershell
orbhunt run-stage1-stage2 --config-dir configs --output-dir data
```

## 부록 B. 분석에 사용한 주요 파일

| 파일 | 용도 |
| :--- | :--- |
| `README.md` | 프로젝트 목적, 안전 제약, 실행 흐름 |
| `pyproject.toml` | 패키지 및 의존성 정의 |
| `configs/scoring_weights.yaml` | Stage 2 가중치 및 임계값 |
| `configs/allowlists.yaml` | Stage 1 allowlist 기본 설정 |
| `configs/labeling_policy.yaml` | 양성 세트 라벨 정책 |
| `data_registry/positive_sources.csv` | CTI 원천 레지스트리 |
| `data_registry/feature_schema.csv` | 피처 설명 |
| `experiments/baselines.md` | 비교 베이스라인 |
| `experiments/ablation_plan.md` | 어블레이션 계획 |
| `experiments/evaluation_protocol.md` | 평가 지표 계획 |
| `data/redacted/redacted_features.csv` | 논문용 비식별화 후보 결과 |
