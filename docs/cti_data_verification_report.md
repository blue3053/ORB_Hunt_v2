# [학술 논문 초안] 3. CTI 데이터 수집 및 신뢰성 검증 방법론 (Threat Intelligence Ingest & Verification Methodology)

이 문서는 ORBHunt 논문의 방법론(Methodology) 또는 데이터 세트 구축(Dataset Construction) 장에 바로 삽입할 수 있도록 학술적 어조(Academic Tone)와 체계적인 분석 구조로 작성된 CTI 데이터 검증 보고서입니다.

---

## 3.1. 위협 인텔리전스(CTI) 수집 및 데이터셋 다원화
본 연구는 제안하는 중계 서버(Operational Relay Box, ORB) 탐지 프레임워크의 성능을 평가하기 위해 다원적인 위협 인텔리전스(Cyber Threat Intelligence, CTI) 피드를 통합 및 검증한다. 

안정적이고 방어적인 긍정 지표(Positive Ground-Truth) 세트를 구축하기 위해 수집한 CTI 데이터 소스는 라이선스 형태, 수집 주기 및 구조적 포맷에 따라 다음과 같이 분류된다:

1.  **정형 CSV 피드 (Structured CSV Feeds):**
    *   **Lumen Black Lotus Labs (`lumen_2023` / `lumen_raptor_train`):** 고도화된 타깃형 ORB 인프라 추적 보고서. 높은 출처 신뢰도($\text{Confidence} = 0.95$)를 제공하며 포트 정보와 장비 속성(JARM, TLS)이 상세히 포함되어 있다.
    *   **Mandiant APT Report (`mandiant_apt_report`):** APT 공격 그룹이 실전 배포한 중계 노드 데이터셋으로, 침투 식별 정보와 운영 가이드가 상세히 설명되어 있다.
2.  **공동 보안 공유 피드 및 원본 텍스트 리스트 (MISP & TXT Lists):**
    *   **MISP Shared C2 Indicators (`misp_feed_01`):** 실시간 침해 사고 조사 과정에서 공유된 C2 지표들로, 다수 공격 캠페인의 중복 정보를 포함한다.
    *   **Raptor Train & Shadowserver TSV (`Raptor_Train_IOCs.txt`, `shadowserver_iot.txt`):** 300개 이상의 IP 및 최초/최종 관측일(First/Last Seen) 정보를 정합하여 실시간 봇 감염 추이를 추적한다.
3.  **비정형 정부 권고안 및 웹 리포트 (Unstructured Advisories & Blogs):**
    *   **FBI Joint Cybersecurity Advisory (`fbi_pdf`):** Flax Typhoon 등 국가 지원 위협 행위자들의 중계망 정보를 추적한 PDF 보안 권고안.
    *   **Sekoia PolarEdge Blog (`sekoia_html`):** 라우터 기반 프록시망 동향을 기술한 HTML 블로그 포스트.

---

## 3.2. CTI 정형화 및 데이터 무결성 검증 (Ingestion & Normalization)
수집된 CTI 원본 데이터는 형태가 매우 다원적이므로, 파이프라인 투입 전 엄격한 전처리(Normalization) 및 무결성 검증 단계를 거친다. 본 연구는 다음과 같은 알고리즘적 무결성 규칙을 적용하였다:

```
[CTI Raw Feeds] ──> [Refanging Engine] ──> [RFC1918 & IANA Filtering] ──> [UTC Timestamp Alignment] ──> [Canonical Entity Key Generation]
```

1.  **리팽 엔진(Refanging Engine):**
    *   외부 보고서 상의 난독화 표기(`192.168.1[.]1`, `hxxps://`, `[dot]`)를 탐지하여 표준 IP 주소 및 URL 포맷으로 복원한다.
2.  **IP 주소 유효성 검사 및 사설 대역 필터링:**
    *   IANA 기준에 따라 RFC 1918 사설 IP 주소(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Loopback, Link-Local, Multicast 및 예약 대역을 강제 배제하여 데이터 노이즈를 1차 차단한다.
    *   단, 테스트 및 데이터 재현성을 위해 IANA 문서용 테스트 대역(TEST-NET: `192.0.2.0/24` 등)에 대해서는 조건부 통과를 승인하는 예외 처리 엔진을 배치하였다.
3.  **UTC 시간대 표준화:**
    *   다양한 날짜 표기법(ISO 8601, M/D/YYYY, YYYY-MM-DD 등)을 탐지하여, 모든 시간 필드를 엄격히 **UTC ISO 8601 포맷 (`%Y-%m-%dT%H:%M:%SZ`)**으로 단일 직렬화한다.
4.  **고유 엔티티 키(Canonical Entity Key) 모델링:**
    *   지표 속성에 따라 중복 제거 기준 키를 모델링하여 데이터 일관성을 유지한다:
        $$\text{Entity Key} = \begin{cases} \text{IP}, & \text{if IP-only} \\ \text{IP:Port/Protocol}, & \text{if IP with service port} \\ \text{cert\_sha256:}\langle\text{fingerprint}\rangle, & \text{if Certificate} \\ \text{jarm:}\langle\text{hash}\rangle, & \text{if JARM} \end{cases}$$

---

## 3.3. 식별자 유형별 Censys 매칭 적합성 평가
Censys 과거 호스트 스캔 데이터를 활용하여 중계 인프라 특징 벡터를 추출하기 위해, CTI 지표들의 물리적 적합성(Feasibility)을 다음과 같이 평가하였다.

```mermaid
graph TD
    CTI_Input["CTI 수집 지표"] --> IP_Port_Domain{"식별자 유형"}
    IP_Port_Domain -->|IP / Port / Cert / JARM| Censys_Suitable["Censys 매칭 적합 (High)"]
    IP_Port_Domain -->|파일 해시 MD5 / SHA256| Censys_Unsuitable["Censys 매칭 불가능 (Excluded)"]
    
    Censys_Suitable --> Matching_Pipeline["과거 매칭 & 특징 추출 수행"]
    Censys_Unsuitable --> Audit_Log["감사 및 예외 로그 저장"]
```

*   **적합군 (High Suitability): IP 주소, IP:Port, 도메인, JARM, 인증서 지문**
    *   Censys는 전 세계 활성 포트와 TLS 정보를 스캔하므로, 이러한 식별자들은 매칭 성공률이 매우 높으며 위협 인프라의 과거 시그널(배너, ASN)을 역산하는 데 핵심적인 지표가 된다.
*   **부적합군 (Low Suitability): 파일 해시 (MD5, SHA-256 등)**
    *   `MAR-10448362.json` 등 STIX 2.x 포맷에서 다수 유입된 악성코드 파일 해시들은 네트워크 포트 스캐너인 Censys 상에 존재할 수 없다. 
    *   따라서 이러한 지표들은 검증 단계에서 감지되어 `positive_set_excluded.csv`로 예외 아카이빙되며, 파이프라인의 오버헤드를 낮추는 데 기여한다.

---

## 3.4. 시간적 인접성 검증 (Temporal Alignment)
공격 행위자가 사용하는 IP 주소는 주기적으로 순환(Rotation)되므로, 과거 스캔 정보와 매칭 시 **시간 불일치로 인한 오염(Temporal Mismatch / Stale Data)**을 엄격하게 방지해야 한다. 본 연구는 CTI 탐지 신뢰도를 바탕으로 동적 시간 매칭 윈도우(Temporal Window)를 산출하여 매칭 무결성을 검증한다.

적용된 시간 윈도우 검증 수식은 다음과 같다:

$$\text{Scan Match Range} = [\text{Anchor Time} - \Delta t_{\text{before}}, \text{Anchor Time} + \Delta t_{\text{after}}]$$

*   **최우선 매칭 (High Confidence):** `first_seen`을 Anchor Time으로 설정하고, $\Delta t = \pm 7\text{일}$ 윈도우를 탐색하여 인프라 활성화 상태를 복원한다.
*   **차선 매칭 (Medium Confidence):** `first_seen`이 누락되고 `last_seen`만 존재하는 경우, $\Delta t_{\text{before}} = -14\text{일}$, $\Delta t_{\text{after}} = +1\text{일}$을 적용한다.
*   **최소 매칭 (Low Confidence):** 보고서 발행일(`publication_date`)만 있는 경우, $\Delta t_{\text{before}} = -30\text{일}$, $\Delta t_{\text{after}} = +7\text{일}$ 범위를 지정하여 지표 생성 전후의 인프라 상태를 추적한다.

---

## 3.5. 학술적 한계 및 방어 전략적 권장사항

1.  **동적 IP 순환(Dynamic IP Rotation)에 의한 한계:**
    *   중계 인프라 노드들은 일반적으로 60~90일 주기로 소멸하거나 폐기된다. 이 때문에 CTI 수집 시점과 Censys 스캔 시점 사이에 관측 불일치(Recall Loss)가 발생할 수 있다. 본 연구는 이를 방어하기 위해 Stage 2 스코어링 시 시간적 재관측 빈도(`reobserved_within_15d`)를 특징 벡터에 통합하여 가중치를 부여한다.
2.  **피해자 인프라 IP 비노출 및 윤리 규정 준수:**
    *   수집된 긍정 지표 중 다수는 일반 가정집의 무고하게 감염된 SOHO 라우터(피해자 노드)이다. 
    *   본 연구는 학술지 배포 및 공유 데이터셋 구축 시 개인정보 침해와 2차 해킹 위협을 방어하기 위해, `raw_publishable` 플래그가 거짓(`false`)인 모든 엔티티의 최종 IP 주소 마지막 옥텟을 강제 마스킹(`xxx` 처리)하는 윤리적 정형화 절차를 필수로 수반한다.
