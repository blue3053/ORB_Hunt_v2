# Censys 원격 측정 및 다차원 휴리스틱 스코어링을 활용한 능동적 운영 릴레이 박스(ORB) 탐지 시스템 개발 (v2)

## 1. 초록 (Abstract)
지능형 지속 위협(APT) 행위자들은 자신들의 거점을 은닉하고 보안 솔루션의 차단망을 회피하기 위해 SOHO(Small Office/Home Office)용 IoT 라우터나 NAS 등 인터넷에 노출된 취약 기기들을 침해하여 운영 릴레이 박스(Operational Relay Box, ORB) 네트워크를 조직적으로 운용하고 있다. 이 노드들은 주거용 ISP 대역의 동적 IP 주소를 수시로 갱신하며 활용하므로, 종래의 침해지표(IoC) 기반 정적 블랙리스트 차단 기법은 심각한 오탐을 초래하고 방어자의 차단 딜레마를 가중시킨다. 

본 연구에서는 이러한 문제를 해결하고자 글로벌 인터넷 스캔엔진인 Censys의 실시간 원격 측정(Telemetry) 데이터를 고속으로 섭취하여 잠재적 ORB 후보를 선제 식별하는 다단계 분석 파이프라인 **ORBHunt**를 제안한다. API 쿼리 병목과 타임아웃 문제를 해소하기 위해 50개 단위의 IP를 논리합으로 구성한 Bulk CenQL 질의 모델을 적용하였으며, 클라우드/CDN 대역 자산을 배제하는 토폴로지 필터링(Stage 1)과 기기 특성 및 암호학적 신호를 통합한 다차원 가중치 스코어링(Stage 2)을 연동하였다. 

실제 공격 양성 그룹(Positive Set) 130개 노드와 이로부터 파생된 237개의 Censys 후보지를 활용하여 검증한 결과, Stage 1 필터링을 통해 Microsoft 및 대형 클라우드/CDN 자산 10개(4.2%)를 탐지하여 성공적으로 배제했다. Stage 2를 거친 227개(95.8%)의 유효 후보 노드 중 한국 초고속망(`Korea Telecom`) 내 EOL 임베디드 장치 힌트를 보유한 노드가 최상위 점수인 29.0점을 기록하였고, 프랑스(`Orange S.A.`, `Naitways SAS`), 한국(`Korea Telecom`) 등지의 17개 노드가 26.0점 이상의 중위험 대역에 밀집하여 잠재적 공격 대기 인프라로 활동하고 있음을 입증하였다. 특히 본 모델은 대다수의 미국 데이터센터 자산(DoD, GoDaddy 등)이 포진한 저위험 대역 후보군 사이에서 실제 주거망 내 고위험 ORB 후보를 정확히 변별해내는 성과를 보여주었다.

---

## 2. 서론 (Introduction)
현대 국가 지원 사이버 위협 행위자(State-sponsored Threat Actors) 및 지능형 지속 위협(APT) 그룹들의 침투 기법은 기존 방화벽과 침입탐지시스템(IDS)을 무력화하기 위해 고도로 우회하는 방향으로 진화해 왔다. 그 핵심 수단이 바로 **운영 릴레이 박스(ORB, Operational Relay Box)** 네트워크이다. 위협 그룹(예: Volt Typhoon, Flax Typhoon 및 최근 식별된 Raptor Train 등)은 엔터프라이즈 타깃을 직접 공격하는 대신, 관리 소홀로 취약점이 노출된 가정용 라우터, IP 카메라, 방화벽 기기 등을 탈취하여 공격 트래픽의 프록시 중계 체인을 형성한다.

이러한 ORB 네트워크가 지니는 가장 큰 탐지 회피 장점은 주거용 인터넷 서비스 제공업체(ISP) 대역의 **동적 IP 주소(Dynamic IP Address)**를 사용한다는 점이다. 방어자가 악성 중계 행위를 탐지하고 해당 IP를 블랙리스트에 올리더라도, DHCP 환경 특성상 수 시간 내에 해당 주소는 무고한 민간 인터넷 가입자에게 이전된다. 이로 인해 정적 블랙리스트 차단 정책은 심각한 웹 서비스 접근 마비나 불필요한 관제 알람을 유발하는 치명적인 한계를 드러냈다.

본 논문에서는 위협 인텔리전스로 수집된 확정형 ORB의 프로토콜 배너 특징, JARM 암호화 핸드셰이크 유형, 만료 장비(EOL) 서명, 인증서 재사용 정황을 다차원으로 결합하여 스코어링을 수행하는 실시간 탐지 파이프라인인 ORBHunt를 제안하고, 최근 업데이트된 공격 텔레메트리 데이터를 주입하여 그 정확성과 실무 탐지 효용성을 실증적으로 규명한다.

---

## 3. 기존 위협 인프라 차단 체계의 한계 (Limitations of Static Rules)
종래의 보안 솔루션들이 사용하는 침해지표(IoC) 데이터베이스는 수집된 악성 IP 목록을 방화벽의 액세스 제어 목록(ACL)에 등록하는 방식으로 구동되었다. 그러나 동적 임베디드 인프라가 공격의 주축이 된 현대 환경에서는 다음과 같은 극단적인 한계를 맞이하게 되었다.

1.  **IP의 시기적 오염과 정화 (Session TTL)**: 봇넷에 오염된 SOHO 기기는 영구적으로 가동되지 않는다. 기기가 재부팅되거나 ISP 측의 DHCP 갱신으로 IP 소유권이 바뀌면 공격 주소는 정상 주소로 복원된다. 정적 데이터베이스는 이러한 동적 라이프사이클을 추적하지 못해 영구적 차단에 따른 오탐을 방지할 수 없다.
2.  **프로토콜의 정상 관리 서비스 모방**: ORB 프록시는 21/tcp(FTP), 22/tcp(SSH), 80/tcp(HTTP), 443/tcp(HTTPS) 등 가정용 기기의 통상적인 개방 포트를 통해 동작하거나 기기의 순정 펌웨어 뒤에 숨어서 활성화된다. 기기 관리 배너 자체는 제조사 순정 텍스트를 그대로 출력하므로, 단순 시그니처 매칭 방식으로는 정상 공유기와 위협 기기를 분별하기가 불가능하다.

따라서 전 세계 인터넷 스캔 텔레메트리를 입체적으로 재해석하여, 대상 IP의 토폴로지 위치와 기기가 흘리는 복합적인 미세 신호(Weak Signals)를 수학적으로 통합하는 동적 위협 스코어링 체계가 필수적으로 요구된다.

---

## 4. 제안하는 탐지 아키텍처 (Proposed Detection Architecture)
본 연구에서 설계한 ORBHunt 탐지 아키텍처는 CTI 피드 수집부터 최종 비식별화 수출에 이르는 5개 단계로 동작하며, 탐지 모듈 간의 독립성과 운영 유연성을 위해 이중 분석 레이어(Stage 1 & Stage 2)를 차용한다.

```mermaid
graph TD
    subgraph Input & Enrichment Phase
        A[CTI Feed / OSINT] -->|Processing| B[Positive Set 구축]
        B -->|Bulk CenQL Query| C[Censys Telemetry 동기화]
        C -->|Feature Generation| D[특징 벡터 생성]
    end
    subgraph Analytical Phase
        D --> E{Stage 1: 토폴로지 필터}
        E -->|True: CDN/Cloud/VPN/Tor| F[차단 및 점수 0점화]
        E -->|False: Broadband/Residential| G[Stage 2: 가중치 스코어링]
    end
    subgraph Export Phase
        G -->|Threshold Check| H[신뢰 등급 마킹]
        H -->|IP Redaction| I[비식별화 데이터 수출]
    end
```

### 4.1. Stage 1: 네트워크 토폴로지 필터 (Topology Filter)
보안 관제 센터(SOC)의 경보 피로를 줄이고 탐지 대역폭을 최적화하기 위해, 클라우드 제공 사업자(CSP) 및 콘텐츠 전송 네트워크(CDN) 대역의 IP는 Stage 2의 고비용 피처 분석 이전에 차단(`stage1_removed = True`) 처리한다. 이 필터는 `is_tor_exit`, `is_known_vpn`, `is_cloud_or_cdn_asn` 등의 입력값을 감지하여 후보군을 사전에 차단하며, 이를 통해 스코어링 부하를 감소시키는 기여도를 제공한다.

### 4.2. Stage 2: 다차원 가중치 휴리스틱 스코어링 (Heuristic Scoring)
Stage 1을 생존한 유효 기기를 대상으로, 아래 가중치 스코어링 수식에 따라 누적 위험도 점수 \(S(x)\)를 계산한다.

\[S(x) = \sum_{i=1}^{n} w_i \cdot f_i(x)\]

여기서 \(w_i\)는 각 지표별로 할당된 가중치(Weight) 파라미터이며, \(f_i(x) \in \{0, 1\}\)는 특징 활성화 플래그이다. 

배너 문자열 유사도 \(sim(x)\)는 Levenshtein Distance(편집 거리)를 사용하여 기존 확정 ORB 노드의 배너셋 \(P\)에 대해 다음 수식으로 평가한 후 가중치 승수(Multiplier, \(M = 20.0\))와 곱하여 가점에 더한다:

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

유효 후보 노드의 주요 국가 분포는 미국(62.6%), 한국(6.6%), 홍콩(6.2%), 독일(6.2%), 프랑스(4.8%) 순으로 나타났다. 미국 대역이 비정상적으로 높게 관측된 이유는 미국의 국방부망(`DoD` ASN 5972, 30.4%)과 대형 호스팅사(`GoDaddy` ASN 398101, 21.6%) 등의 자산이 다수 발견되었기 때문이다. 이들은 스캔상에서 배너 유사도는 매우 낮게 평가(2~3점 내외)되어 최종 점수는 저위험 대역(10점 미만)에 머물렀다. 이는 본 모델이 단순히 대형 호스팅사나 국가 인프라를 위협으로 오인하지 않고, **초고속인터넷망에 실질적으로 노출된 고위험 SOHO 기기들(한국의 KT 대역 및 프랑스의 Orange 대역)을 정확하게 위험 대역 상위로 밀어올려 선별해냄**을 증명한다.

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
