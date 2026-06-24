# 평가 프로토콜 (Evaluation Protocol)

이 프로토콜은 ORBHunt 논문에서 사용할 평가지표 및 검증 방법론을 정의합니다.

## 평가 지표 (Evaluation Metrics)

* **Recall @ K:** 상위 $K$개의 후보군 중에서 실제로 발견된 진양성(True Positive) ORB 노드의 비율.
* **Precision at Threshold:** 타겟 스코어 임계값 이상으로 플래그가 지정된 후보군들의 정밀도(Precision).
* **False Positive Rate (FPR):** 별도의 허니팟(Honeypot)/허용 목록(Allowlist) 세트를 사용하여 지속적으로 모니터링하는 오탐율.

## 검증 방법론 (Validation Methodologies)

1. **교차 검증 (Cross-Validation):** 피처 스코어 검증 시 미래의 데이터가 유출되는 것(Temporal Leakage)을 방지하기 위해, 시간 윈도우 기준으로 분할한 5-Fold 시계열 교차 검증을 적용합니다.
2. **독립 검증 세트 (Independent Verification Set):** 비공개 위협 인텔리전스 보고서 및 파트너사 정보로부터 별도로 분리해 확보한, 검증 완료된 ORB IP 세트를 사용하여 성능을 검증합니다.
