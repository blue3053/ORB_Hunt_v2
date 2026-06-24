# 베이스라인 규칙 vs 스코어링 비교 (Baseline Heuristics vs Scoring Comparison)

이 문서는 ORB(Operational Relay Box) 인프라 식별을 위한 기존 베이스라인 탐지 휴리스틱을 설명하고, 이를 당사의 Stage 2 스코어링 모델과 비교합니다.

## 베이스라인 (Baselines)

1. **JARM 단일 피벗 (JARM-only Pivot):**
   * CTI 보고서에서 관측된 특정 JARM 서명을 노출하는 모든 IP를 매칭합니다.
   * *한계:* 동일한 JARM을 공유하는 일반 호스팅/서비스에서 발생하는 오탐(False Positive) 비율이 매우 높습니다.

2. **가정용 ASN + 하이 포트 TLS (Residential ASN + High Port TLS):**
   * 가정용 ASN 대역 내에서 하이 포트(>1024)로 TLS 서비스를 실행 중인 IP를 식별합니다.
   * *한계:* 합법적인 SOHO 장비, 게임 서버, 또는 개인 자가 호스팅 서비스까지 모두 수집해 오탐이 발생합니다.

3. **다중 소스 CTI 중첩 (Multi-Source CTI Overlay):**
   * 최소 두 개 이상의 독립적인 OSINT 위협 인텔리전스 보고서에 나타난 IP를 ORB로 분류합니다.
   * *한계:* 재현율(Recall)이 매우 낮습니다. 새로운 후보 노드가 CTI 보고서에 등록되기 전에 선제적으로 탐지하지 못합니다.

## 스코어링 모델의 장점 (Scoring Model Advantages)
당사의 Stage 2 스코어링 모델은 네트워크 블록 평판, TLS 인증서 유효기간 이상 현상(예: 자가 서명 여부, 유효 기간 30일 이하), 배너 유사도, 시간적 재관측 패턴 등을 종합적으로 연동하여 후보군 점수를 계산합니다. 이를 통해 높은 재현율과 낮은 오탐율을 동시에 달성하는 랭킹 시스템을 제공합니다.
