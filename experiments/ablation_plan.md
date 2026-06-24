# 어블레이션 연구 계획 (Ablation Study Plan)

이 계획은 ORB 스코어링 모델에서 다양한 피처 그룹의 영향을 격리하여 평가하기 위해 설계된 실험 상세 내역입니다.

## 피처 그룹 (Feature Groups)
1. **네트워크 컨텍스트 (ASN):** 가정용(Residential) 대 클라우드/CDN 분류.
2. **디바이스 배너 (Device Banners):** 라우터, VPN, DVR, IoT 서명(Signature).
3. **TLS/인증서 (TLS/Certificates):** JARM 지문, 자가 서명(Self-signatures), 유효 기간, 인증서 재사용.
4. **시간적 패턴 (Temporal Patterns):** 시간 윈도우 매칭, 재관측 빈도.
5. **CTI 인접성 (CTI Proximity):** 보고 밀도, 신뢰도 계수.

## 실험 내용 (Experiments)

* **실험 1: 네트워크 컨텍스트 제외 (No Network Context)**
  * ASN 분류 기능을 비활성화합니다. 클라우드 제공업체로부터 발생하는 오탐(False Positive)의 증가율을 측정합니다.
* **실험 2: TLS/인증서 피처 제외 (No TLS/Cert Features)**
  * 인증서 유효 기간 및 JARM 매칭 기능을 비활성화합니다. 모델의 정밀도(Precision)에 미치는 영향을 측정합니다.
* **실험 3: 디바이스 배너 제외 (No Device Banners)**
  * 네트워크 및 TLS 피처에만 의존합니다. IoT 기반 ORB 라우터에 대한 재현율(Recall) 저하 수준을 평가합니다.
