# AGENTS.md

이 문서는 ORB_Hunt_v2 프로젝트에서 AI 에이전트나 자동화 도구가 작업할 때 따라야 하는 프로젝트 지침입니다.

## 실수로 인한 파일 손상 방지

- 기존 파일을 삭제, 덮어쓰기, 이름 변경하기 전에 변경될 내용을 먼저 보여주고 확인을 기다린다.
- 사용자가 명시적으로 요청하지 않는 한, 현재 작업 폴더 외부의 파일은 수정하지 않는다.
- 사용자가 만든 것으로 보이는 변경사항은 임의로 되돌리지 않는다.
- 산출물을 재생성해 기존 파일을 갱신해야 하는 경우, 갱신 대상 파일 목록을 먼저 명확히 알린다.

## 파일 정리 유지

- 새 문서나 보조 파일을 생성할 때는 가능한 한 `YYYY-MM-DD-설명적이름` 형식의 이름을 사용한다.
- 단, `AGENTS.md`, `README.md`, `.gitignore`처럼 생태계에서 고정 이름을 기대하는 파일은 표준 이름을 우선한다.
- 작업이 끝나면 생성하거나 수정한 모든 파일을 위치와 함께 목록으로 정리한다.

## CTI/CTI2 데이터셋 관리 규칙

- `cti`와 `cti2` 입력 파일은 분리해서 관리한다.
- `cti` 원천 파일은 `data/raw/cti` 아래에 둔다.
- `cti2` 원천 파일은 `data/raw/cti2` 아래에 둔다.
- `cti` 산출물은 `data/processed/cti`와 `data/redacted/cti` 아래에 저장한다.
- `cti2` 산출물은 `data/processed/cti2`와 `data/redacted/cti2` 아래에 저장한다.
- 후속 파이프라인은 `--dataset-id cti` 또는 `--dataset-id cti2`를 명시해서 실행한다.
- 논문 비교 목적상 `cti`는 historical baseline, `cti2`는 recent detection seed로 취급한다.
- 데이터셋 행에는 가능한 한 `dataset_id`, `dataset_role`, `lookback_window_years`, `evaluation_as_of`, `dataset_notes`를 유지한다.

## CTI2 현재 기준

- CTI2 manifest 파일: `data/raw/cti2/ORB 보고서.xlsx`
- CTI2 빌드 명령:

```powershell
orbhunt build-cti2-positive-set --raw-dir data/raw/cti2 --out data/processed/cti2/positive_set.parquet --redacted-out data/redacted/cti2/positive_set_redacted.csv
```

- `pyarrow`가 없으면 Parquet 대신 CSV fallback이 생성된다.
- CTI2 주요 산출물:
  - `data/processed/cti2/positive_set.csv`
  - `data/processed/cti2/positive_set_excluded.csv`
  - `data/processed/cti2/unresolved_claims.md`
  - `data/processed/cti2/*-dataset_manifest.json`
  - `data/redacted/cti2/positive_set_redacted.csv`

## 작업 종료 시 인수인계 로그 갱신

모든 작업이 끝나면 아래 문서의 `작업 로그` 섹션 맨 위에 새 항목을 추가한다.

- `docs/2026-06-22-cti2-인수인계-요약.md`

로그에는 다음 항목을 포함한다.

```markdown
### YYYY-MM-DD HH:mm KST - 작업 제목

- 작업 요약:
- 수정/생성 파일:
- 실행한 검증:
- 남은 이슈:
- 다음 단계:
```

주의사항:

- 최신 로그가 위에 오도록 추가한다.
- 수정/생성 파일은 가능한 한 경로를 명확히 적는다.
- 테스트를 실행하지 못했으면 이유를 적는다.
- 산출물을 덮어썼다면 어떤 파일을 갱신했는지 적는다.

## 검증 기록 원칙

- `pytest`를 실행하지 못했으면 패키지 미설치, 네트워크 제한, 인증 부재 등 구체적인 이유를 남긴다.
- `pyarrow`가 없어 Parquet을 만들지 못한 경우 CSV fallback 생성 여부를 확인한다.
- Censys API 기반 단계는 인증 정보와 의존성이 필요하므로, dry-run과 실제 API 실행을 구분해 기록한다.

## 권장 후속 작업 흐름

1. 코드나 데이터 변경 전 대상 파일과 산출물 범위를 확인한다.
2. 필요한 최소 범위만 수정한다.
3. 가능한 검증을 실행한다.
4. 생성/수정 파일 목록을 정리한다.
5. `docs/2026-06-22-cti2-인수인계-요약.md`의 `작업 로그`를 갱신한다.
6. 사용자에게 결과와 남은 이슈를 간단히 보고한다.
