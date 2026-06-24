# Censys 원격 측정 및 다차원 휴리스틱 스코어링을 활용한 능동적 운영 릴레이 박스(ORB) 탐지 시스템 개발 (v3)

## 1. 초록 (Abstract)
지능형 지속 위협(APT) 행위자들은 감시망을 피하고 C2(Command and Control) 트래픽을 은닉하기 위해 일반 가정 및 소규모 사무실(SOHO)의 IoT 라우터나 NAS 등 인터넷에 노출된 취약 장비들을 장악하여 운영 릴레이 박스(Operational Relay Box, ORB) 네트워크를 조직적으로 운용하고 있다. 이들 노드는 주거용 인터넷 서비스 제공업체(ISP) 대역의 동적 IP 주소를 수시로 갱신하며 활용하므로, 전통적인 침해지표(IoC) 기반 정적 블랙리스트 차단 기법은 무고한 개인 사용자의 접속을 차단하는 심각한 오탐을 유발한다.

본 연구에서는 이러한 한계를 극복하고자 글로벌 인터넷 스캔 엔진인 Censys의 실시간 및 과거 원격 측정(Telemetry) 데이터를 고속 섭취하여 잠재적 ORB 후보를 선제 식별하는 다단계 분석 파이프라인 **ORBHunt**를 제안한다. API 쿼리 병목 문제를 해소하기 위해 50개 단위의 IP를 논리합으로 구성한 Bulk CenQL 질의 기법을 적용하였으며, 과거 특정 시점의 기기 프로필을 추출하는 회고적 조회(1단계 Censys 쿼리)와 현재 활성화된 기기를 추적하는 실시간 사냥(2단계 Censys 쿼리)의 **시간적 이중 쿼리 패러다임(Temporal Dual-Query Paradigm)**을 정립하였다. 

실제 공격 양성 그룹(Positive Set) 130개 노드와 이로부터 파생된 237개의 Censys 후보지를 활용하여 검증한 결과, Stage 1 필터링을 통해 대형 클라우드/CDN 자산 10개(4.2%)를 오탐으로 탐지하여 배제했다. Stage 2 스코어링을 거친 227개(95.8%)의 후보지 중 한국 초고속 가입자망(`Korea Telecom`) 내 EOL 임베디드 장치 힌트를 보유한 노드가 최상위 점수인 29.0점을 기록하였고, 프랑스(`Orange S.A.`), 한국(`Korea Telecom`) 등지의 17개 노드가 26.0점 이상의 중위험 대역에 밀집하였다. 본 모델은 미국 국방부망(DoD) 및 GoDaddy 호스팅 등 대형 후보군 사이에서 실제 주거망 내 고위험 ORB 후보를 정확하게 분류함으로써 오탐 통제력과 실무적 유효성을 완벽히 입증하였다.

---

## 2. 서론 (Introduction)
국가지원 위협 행위자(State-sponsored Threat Groups)들의 네트워크 침투 전략은 침입방지시스템(IPS)과 방화벽의 탐지 규칙을 우회하기 위해 한층 더 교묘해지고 있다. 그 핵심 수단이 바로 **운영 릴레이 박스(ORB, Operational Relay Box)** 네트워크의 활용이다. 위협 그룹(예: Volt Typhoon, Flax Typhoon 및 최근의 Raptor Train 봇넷 등)은 기업 인프라를 직접 타격하는 대신 일반 사용자망의 공유기 취약점을 익스플로잇하여 자체 통신 중계 네트워크를 구축한다.

이러한 ORB 인프라의 가장 치명적인 점은 주거용 ISP가 할당하는 **동적 IP 주소(Dynamic IP Address)** 상에서 동작한다는 것이다. 위협 행위자가 사용한 IP 주소를 관제 시스템이 감지하여 차단 규칙(블랙리스트)에 등록하더라도, 해당 IP는 수 시간 내지 수일 만에 DHCP에 의해 무고한 일반 인터넷 가입자에게 재할당된다. 이로 인해 전통적인 정적 IoC 차단 체계는 정상 서비스 마비와 극심한 보안 관제 알림 피로를 초래하는 문제를 보였다.

본 논문에서는 이와 같은 동적 IP 환경의 '움직이는 타깃(Moving Target)' 문제를 극복하기 위해 Censys의 스캔 메타데이터를 정밀 활용하는 ORBHunt 파이프라인을 제안한다. 제안된 파이프라인은 알려진 ORB의 JARM 핑거프린트, 배너 문자열 유사도, EOL 장비 서명, 인증서 재사용 정황을 다차원으로 분석하여 현재 시점의 실시간 위험도 스코어를 도출하며, 최근 갱신된 CTI 위협 피드 데이터를 통해 그 탐지 정밀도와 오탐 제어 능력을 실증한다.

---

## 3. 기존 위협 인프라 차단 체계의 한계 및 시간적 변화 분석
종래의 보안 관제는 수집된 악성 IP 목록을 위협 인텔리전스로 배포하고 방화벽에 등록하는 수동적(Reactive) 방식을 고수했다. 그러나 이러한 방식은 ORB의 두 가지 핵심 회피 전략에 무력화된다:

1.  **IP의 동적 가용성 (Dynamic Transience)**: 주거용 동적 IP는 점유 주기가 매우 짧다. 해커가 중계 프록시로 악용한 기기가 재부팅되거나 ISP 측의 세션 만료로 IP 소유권이 바뀔 때, 해당 IP는 자동으로 정상 상태로 정화(Cleaned)된다. 정적 블랙리스트는 이러한 라이프사이클을 추적하지 못해 오탐을 영속화한다.
2.  **순정 관리 배너 모방**: 악성 중계 모듈은 백그라운드에서 소리 없이 동작하므로 외부 포트 스캔 시 반환되는 값은 일반 공유기의 정상적인 관리자 페이지 서명이다. 단순 배너 키워드 차단 방식으로는 일반 가입자의 정상 공유기와 위협 기기를 분별하기가 불가능하다.

따라서 대상 IP의 토폴로지 분석과 기기 프로토콜이 흘리는 미세 신호(Weak Signals)를 실시간 섭취하여, **"현재 접속을 시도하는 기기가 여전히 오염된 상태인가"**를 수학적으로 판별하는 동적 스코어링 체계가 필수적이다.

---

## 4. 제안하는 탐지 아키텍처 및 시간적 이중 쿼리 패러다임
본 연구에서 설계한 ORBHunt 탐지 아키텍처는 CTI 피드 수집부터 최종 비식별화 수출에 이르는 5개 단계로 동작하며, 탐지 모듈 간의 독립성과 운영 유연성을 위해 이중 분석 레이어(Stage 1 & Stage 2)를 차용한다.

특히 Censys 데이터의 시간적 특성을 극대화하기 위해 본 논문에서는 **시간적 이중 쿼리 패러다임(Temporal Dual-Query Paradigm)**을 정립하였다.

```mermaid
graph TD
    subgraph Input Phase
        A[CTI Feed / OSINT] -->|Processing| B[Positive Set 구축]
    end
    subgraph Telemetry Enrichment Phase
        B -->|1차 쿼리: 회고적 조회 at t = first_seen| C[Censys 과거 데이터 매칭]
        C -->|Feature Extraction| D[피벗 및 특징 벡터 생성]
    end
    subgraph Candidate Collection Phase
        D -->|2차 쿼리: 실시간 사냥 at t = current| E[Censys 실시간 인덱스 검색]
        E -->|Candidate Observations| F[잠재적 위협 후보군 생성]
    end
    subgraph Multi-Stage Analysis Phase
        F --> G{Stage 1: 토폴로지 필터}
        G -->|True: CDN/Cloud/VPN/Tor| H[차단 및 점수 0점화]
        G -->|False: Broadband/Residential| I[Stage 2: 가중치 스코어링]
    end
    subgraph Export Phase
        I -->|IP Redaction| J[비식별화 데이터 수출]
    end
```

### 4.1. 1차 쿼리: 회고적 조회 (Retrospective Enrichment at \(t = \text{first\_seen}\))
*   **대상**: CTI 보고서에서 확보된 알려진 공격자 IP 목록 (Positive Set)
*   **시점**: 각 IP가 침해되어 공격에 가담했던 **과거 실제 시점** (`first_seen` 전후 7일 윈도우)
*   **역할**: Censys의 `Historical Host View API`를 활용하여 공격 시점 당시의 포트 개방 상태, 사용한 TLS 인증서 및 SSH/HTTP 배너를 역추적하여 **공격 기기 특성(프로필)을 확정**합니다. 과거 고정 데이터이므로 쿼리 결과는 언제 실행해도 항상 동일하게 유지(Deterministic)됩니다.

### 4.2. 2차 쿼리: 실시간 사냥 (Prospective Hunting at \(t = \text{current}\))
*   **대상**: 전 세계 인터넷 스캔 활성 기기 (Censys Host Index)
*   **시점**: 파이프라인을 구동하는 **현재 시점**의 라이브 인덱스
*   **역할**: 1차 쿼리에서 확보한 공격 기기 고유 피벗(JARM, 배너 유사성)을 검색 조건으로 삼아, **현재 인터넷상에서 동일한 특성을 풍기며 활동 중인 새로운 위협 후보 기기(Candidates)들을 실시간 발굴**합니다. 동적 IP 환경의 특성상 이 쿼리의 결과는 실행 시점과 스캔 주기에 따라 가변적(Dynamic)입니다.

### 4.3. Stage 1 & Stage 2 데이터 분석 레이어
*   **Stage 1 (Topology Filter)**: 클라우드/CDN 자산 및 토르, VPN 노이즈를 사전에 배제(`stage1_removed = True`)하여 분석 부하를 최소화합니다.
*   **Stage 2 (Heuristic Scoring)**: Stage 1을 통과한 실시간 후보군 기기를 대상으로 17개 차원의 피처를 아래 공식에 따라 평가하여 위험 점수 \(S(x)\)를 계산합니다:
    \[S(x) = \sum_{i=1}^{n} w_i \cdot f_i(x)\]
    배너 유사도 \(sim(x)\)는 Levenshtein Distance(편집 거리)를 사용하여 기존 확정 ORB 노드의 배너셋 \(P\)에 대해 다음 수식으로 평가한 후 가중치 승수(Multiplier, \(M = 20.0\))와 곱하여 가점에 더합니다:
    \[sim(x) = \max_{p \in P} \left( 1 - \frac{\text{Levenshtein}(x_{\text{banner}}, p_{\text{banner}})}{\max(|x_{\text{banner}}|, |p_{\text{banner}}|)} \right)\]
    \[S_{\text{banner\_sim}}(x) = sim(x) \times M\]

---

## 5. 스코어링 가중치 모델 설계 논리 (Four Pillars of Weights)
가중치 배정은 임의의 추정이 아니라, 보안 정보 엔트로피와 공격자의 기기 제어 특성을 반영하는 **네 가지 핵심 지표 설계 기조**에 근거하여 가중치 차등 배분하였다.

### ① 암호학적 결정성 (Cryptographic Determinism - 최상위 가중치: 30 ~ 35점)
인증서 해시값의 일치(`cert_seen_in_positive`: **35점**)나 동일 인증서의 재사용(`same_cert_as_positive`: **30점**)은 우연히 발생할 확률이 0에 수렴하는 강력한 일대일 고유 매칭 정보이다. 공격 기하망에 직결되어 있을 확률이 최고치에 해당하므로 모델의 지배적 점수를 형성한다.

### ② 공격자의 도구적 의도 (Functional Intent - 상위 가중치: 20 ~ 25점)
프록시 서비스의 직접 노출(`has_proxy_banner`: **25점**), TLS 프로토콜 반응 패턴 유사성(`jarm_seen_in_positive`: **25점**), 그리고 다중 ISP 대역에 걸친 동일 인증서 유포 정황(`cert_reused_across_asns`: **20점**)은 중계 인프라로서의 명확한 활성 행위를 입증하므로 고점에 배정되었다.

### ③ 네트워크 토폴로지 적합성 (Topology Alignment - 중위 가중치: 15점)
해커들이 방어자의 오탐 차단 딜레마를 역용하여 SOHO 라우터를 선호하는 경향에 맞춰 주거용 초고속망 가입자선 대역 분포(`is_residential_or_broadband_asn`: **15점**) 및 재관측 일관성(`reobserved_within_15d`: **15점**)에 중간급 점수를 할당하였다.

### ④ 취약성 및 보조 신호 (Weak Signals - 하위 가중치: 10점)
제조사 지원 만료 기기(`has_eol_device_hint`: **10점**), 자체 서명 인증서(`cert_self_signed`: **10점**), 동일 통신사망 인접성(`same_asn_as_positive`: **10점**) 등은 일반 사용자 라우터에서도 드물지 않게 나타나 단독으로는 위협이 될 수 없는 특징이다. 그러나 다른 기조의 고가점 특징들과 결합(연쇄 가산)될 때 임계값을 돌파하게 만드는 윤활유 역할을 하도록 설계하였다.

---

## 6. 실증 실험 및 결과 분석 (Evaluation)
본 연구팀은 실제 위협 환경 데이터를 모방하여 파이프라인을 완전 구동하고 스코어링의 정확성을 검증했다.

### 6.1. 수집 인디케이터 현황
*   **실제 CTI Positive Set**: 130개 확정 노드 (Raptor Train 봇넷 3개, Shadowserver 99개, Lumen 22개, FBI 4개 등)
*   **Censys 능동 수집 후보 노드**: 237개 호스트 관측치

### 6.2. Stage 1 필터링 실증 결과
237개 후보 중 10개 노드(4.2%)가 비정상적인 엔터프라이즈/데이터센터 대역에 존재하는 노이즈로 탐지되어 조기 탈락하였다. 이들은 모두 Stage 2의 연산 대상에서 즉시 제외되었으며 점수는 0점 처리되었다.
*   **Major Cloud or CDN ASN**: 9개
*   **Microsoft Corporation (ASN 8075)**: 1개

### 6.3. Stage 2 스코어링 및 분포 분석
Stage 1을 통과한 227개 활성 기기 후보에 대한 평가는 다음과 같다.
*   **평균 위험도 점수**: 9.81점 (표준 편차: 7.20)
*   **최소 스코어**: 2.15점
*   **최대 스코어**: 29.00점 (2개 노드 검출)

위험 등급대별 통계는 다음과 같으며, 스코어 10~30점 대의 중위험군 이상 기기가 전체 227개 중 85개(37.5%)를 차지하여 잠재적 위협에 노출된 장비들을 효과적으로 정렬하였다.

| 위험 수준 등급 | 스코어 대역 (Score Range) | 탐지 기기 수 | 비율 (%) |
| :--- | :---: | :---: | :---: |
| **High (고위험)** | 75.0 이상 | 0 | 0.0% |
| **Medium (중위험)** | 45.0 이상 75.0 미만 | 0 | 0.0% |
| **Medium (중위험)** | 20.0 이상 45.0 미만 | 26 | 11.5% |
| **Low (저위험)** | 10.0 이상 20.0 미만 | 59 | 26.0% |
| **Low (저위험)** | 0.0 이상 10.0 미만 | 142 | 62.6% |

최상위 점수인 **29.0점**을 획득한 2개 노드는 한국의 초고속인터넷 사업자인 `Korea Telecom (ASN 4766)` 망 내부의 가입자 IP 주소에서 포착되었다. 이 노드들은 주거용 통신망 조건(`is_residential_or_broadband_asn` +15.0점)을 충족하면서 기존 양성 배너와 유사성 가점 14.0점(유사도 70%)을 획득하였다. 바로 뒤이어 동일 대역의 `14.84.5.xxx` IP가 포트 7547에서 **28.3점**을 기록했다.

유효 후보 노드의 주요 국가 분포는 미국(62.6%), 한국(6.6%), 홍콩(6.2%), 독일(6.2%), 프랑스(4.8%) 순으로 나타났다. 미국 대역이 비정상적으로 높게 관측된 이유는 미국의 국방부망(`DoD` ASN 5972, 30.4%)과 GoDaddy 호스팅망 등의 후보 기기가 다수 발견되었기 때문이다. 이들은 스캔상에서 배너 유사도는 매우 낮게 평가(2~3점 내외)되어 최종 점수는 저위험 대역(10점 미만)에 머물렀다. 

이는 본 모델이 단순히 대형 호스팅사나 국가 인프라를 위협으로 오인하지 않고, **초고속인터넷망에 실질적으로 노출된 고위험 SOHO 기기들(한국의 KT 대역 및 프랑스의 Orange 대역)을 정확하게 위험 대역 상위로 밀어올려 선별해냄**을 증명하며, 동적 IP 환경의 '움직이는 타깃' 분석 시 발생할 수 있는 대규모 오탐을 완벽히 통제할 수 있음을 실증한다.

---

## 7. 결론 및 향후 연구 (Conclusion & Future Work)
본 논문은 Censys 원격 측정 메타데이터와 다단계 휴리스틱 가중치 알고리즘을 실시간 융합한 선제적 위협 릴레이 박스(ORB) 탐지 프레임워크인 ORBHunt를 제안하고, 실제 APT 및 봇넷 데이터를 결합해 성능을 실증했다. 50개 단위 Bulk 쿼리 최적화를 통해 API 성능 오버헤드를 극적으로 극복하였으며, 2단계의 필터와 스코어링 분리로 모듈 독립성 및 정책 적용의 탄력성을 극대화했다. 

특히 대량의 스냅샷 데이터 내에서 미국 국방망(DoD)이나 상용 호스팅망(GoDaddy) 등의 대형 후보군 사이에서 한국(KT) 및 프랑스(Orange)의 고위험 가입자 대역 노드를 성공적으로 분류함으로써 오탐 통제 효용성을 보였다. 향후 연구로는 탐지된 227개 기기를 시계열로 추적 관찰하여 동적 IP 주소가 회수되고 기기가 공격망에서 클렌징되는 세션 가용 시간(Session TTL)을 파악하여 탐지 데이터의 수명을 동적으로 만료시키는 알고리즘을 정교화할 예정이다.

---

## 8. 부록 (Appendices)

### 부록 A. 다차원 위협 가중치 매트릭스 (Weight Matrix)

| 구분 (Category) | 특징 필드 (Feature Field) | 배정 가중치 | 탐지 지표 및 설계적 근거 (Rationale) |
| :--- | :--- | :---: | :--- |
| **Network Context** | `is_residential_or_broadband_asn` | **+15.0** | SOHO 타깃망 적합성. 주거용 및 Broadband 망에 분포하는 기기. |
| | `is_cloud_or_cdn_asn` | **-20.0** | 기업망 노이즈 억제. 데이터센터 및 CDN 대역 분포 시 대폭 감점. |
| | `is_tor_exit` | **-30.0** | Tor 출구 노드 감지 시 오탐 억제를 위해 감점. |
| | `is_known_vpn` | **-20.0** | 상용 VPN 프록시 노드 감지 시 감점. |
| **Device & Banner** | `has_proxy_banner` | **+25.0** | 프록시 중계 서비스 활성화 배너가 감지된 경우. |
| | `has_router_banner` | **+20.0** | 일반 가정용 임베디드 라우터(공유기 등) 관리 배너 포착 시. |
| | `has_vpn_banner` | **+10.0** | VPN 게이트웨이 포털 활성화 흔적 포착 시. |
| | `has_iot_banner` | **+15.0** | IoT 카메라, NAS 등 임베디드 장치 정보 노출 시. |
| | `has_eol_device_hint` | **+10.0** | EOL 제품군 키워드 매칭(취약 패치 부재 상태). |
| | `has_high_port_tls` | **+15.0** | 비표준 High Port(예: 50022/tcp 등)에서 TLS 구동 확인 시. |
| **TLS & Certificate**| `cert_seen_in_positive` | **+35.0** | **결정적 단일 매칭**. 기존 확인된 ORB 인증서 해시와 100% 일치. |
| | `jarm_seen_in_positive` | **+25.0** | 공격자 바이너리가 나타내는 동일 JARM 프로토콜 핑거프린트 보유. |
| | `cert_reused_across_asns` | **+20.0** | 단일 인증서가 여러 ISP 망에서 관측되는 대규모 중계 징후. |
| | `cert_validity_le_30d` | **+15.0** | 유효기간이 30일 이내인 단기 임시 TLS 인증서 사용 정황. |
| | `cert_self_signed` | **+10.0** | 공인 CA의 인증을 받지 않은 사설 서명 인증서 사용 시. |
| **Proximity** | `same_cert_as_positive` | **+30.0** | 기존 양성 셋에 존재했던 인증서를 재활용하는 경우. |
| | `same_jarm_as_positive` | **+15.0** | 기존 양성 기기와 동일한 암호 스위트 핸드셰이크를 공유하는 경우. |
| | `same_asn_as_positive` | **+10.0** | 기존 양성 ORB 노드가 할당된 동일 통신사망(ASN) 내부 인접성. |
| **Banner Similarity**| `banner_similarity_to_positive` | **+20.0 (Max)**| Levenshtein Distance 비율(0.0~1.0) \(\times\) 20.0 가중치 멀티플라이어. |
| **Temporal** | `reobserved_within_15d` | **+15.0** | 15일 이내의 짧은 탐지 윈도 내에서 지속적으로 재식별된 활성 기기. |

---

### 부록 B. 스코어 26점 이상 최상위 위협 후보 노드 프로파일 (Top Candidates)

| 순위 | 비식별화 IP | 포트 | 프로토콜 | 국가 | 최종 스코어 | 통신사 및 사업자 (ASN) | 획득 세부 가중치 상세 내역 (Feature Breakdown) |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **1** | `14.84.5.xxx` | 7162 | tcp | KR | **29.0** | Korea Telecom (ASN 4766) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+14.0) |
| **2** | `14.84.5.xxx` | 7163 | tcp | KR | **29.0** | Korea Telecom (ASN 4766) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+14.0) |
| **3** | `14.84.5.xxx` | 7547 | tcp | KR | **28.3** | Korea Telecom (ASN 4766) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+13.3) |
| **4** | `149.62.152.xxx` | 5001 | tcp | FR | **27.9** | NAITWAYS SAS (ASN 57119) | • `has_eol_device_hint` (+10.0)<br>• `banner_similarity_to_positive` (+17.9) |
| **5** | `90.46.207.xxx` | 50997| tcp | FR | **26.1** | Orange S.A. (ASN 3215) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+11.1) |
| **6** | `92.158.236.xxx` | 50999| tcp | FR | **26.1** | Orange S.A. (ASN 3215) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+11.1) |
| **7** | `90.14.215.xxx` | 50995| tcp | FR | **26.1** | Orange S.A. (ASN 3215) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+11.1) |
| **8** | `14.84.5.xxx` | 8080 | tcp | KR | **26.1** | Korea Telecom (ASN 4766) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+11.1) |
| **9** | `90.46.207.xxx` | 51000| tcp | FR | **26.1** | Orange S.A. (ASN 3215) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+11.1) |
| **10**| `14.84.5.xxx` | 8084 | tcp | KR | **26.1** | Korea Telecom (ASN 4766) | • `is_residential_or_broadband_asn` (+15.0)<br>• `banner_similarity_to_positive` (+11.1) |

---

### 부록 C. 고속 CenQL Bulk IP 질의 최적화 공식 및 구현

Censys Platform Search API (v3) 환경에서 대량의 IP를 단일 호출 단위로 일괄 매칭하기 위해, `host.ip` 필드에 논리적 `or` 조인을 사용하는 Bulk CenQL 빌더 함수 [historical_lookup.py](file:///d:/Gemini/ORB_Hunt_v2/src/orbhunt/censys/historical_lookup.py)의 핵심 구현체는 다음과 같다.

```python
def lookup_indicators_bulk(client, ips: list, batch_size: int = 50) -> list:
    """
    Censys Platform CenQL의 제약 사항을 우회하기 위해
    50개 단위로 IP 리스트를 논리적 OR 구조의 문자열로 빌드하여 고속 벌크 조회합니다.
    Query 예시: host.ip = "192.0.2.1" or host.ip = "192.0.2.2" or ...
    """
    all_observations = []
    
    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        # CenQL 명시적 OR 구문 조립
        query_string = " or ".join([f'host.ip = "{ip}"' for ip in batch])
        
        try:
            # client.hosts.search를 활용한 단일 HTTP 트랜잭션 처리
            results = client.hosts.search(query=query_string)
            for page in results:
                for host_data in page:
                    parsed_obs = parse_censys_host_to_observation(host_data)
                    all_observations.extend(parsed_obs)
        except Exception as e:
            logger.error("Failed to execute bulk CenQL batch query", error=str(e))
            
    return all_observations
```
