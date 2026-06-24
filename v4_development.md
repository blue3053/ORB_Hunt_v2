🟢 아래 설계도는 **바로 Python 패키지로 구현할 수 있게** 모듈, 입력/출력 파일, 핵심 함수, 데이터 모델, 테스트 기준까지 나눈 것입니다.
🟡 냉정하게 말하면, v4는 v3의 `CTI 수집 → Censys 보강 → 피벗 → Stage 1/2 스코어링` 구조를 그대로 재사용하되, 논문 주제에 맞게 **cluster-first, non-IP pivot-first, common scoring, persistence/evaluation**을 추가하는 리팩터링입니다. v3도 이미 CTI 수집부터 후보 랭킹까지의 다단계 파이프라인과 CSV/Parquet 중간 산출물 구조를 갖고 있었으므로, 완전 신규 구현이라기보다 연구 질문에 맞춘 구조 재설계입니다. 

---

# 1. 전체 패키지 구조

```text
orbhunt_v4/
  pyproject.toml
  README.md

  configs/
    censys.yaml
    labeling_policy_v4.yaml
    scoring_weights_common_v4.yaml
    cluster_policy_v4.yaml
    query_templates_v4.yaml
    allowlists.yaml
    evaluation.yaml

  data_registry/
    cti_sources.csv
    source_aliases.csv
    known_cloud_asns.csv
    known_vpn_asns.csv
    tor_exit_nodes.csv
    benign_sources.csv

  data/
    raw/cti/
    interim/
    processed/
    validation/
    redacted/
    reports/

  orbhunt/
    __init__.py

    schemas/
      models.py
      enums.py

    cti/
      source_registry.py
      ioc_extractors.py
      normalizers.py
      validators.py
      deduplicate.py
      build_positive_set.py

    clustering/
      cluster_builder.py
      cluster_resolver.py
      pivot_extractor.py

    censys/
      client.py
      query_builder.py
      query_cache.py
      candidate_collector.py
      response_parser.py

    features/
      extractors.py
      topology.py
      tls.py
      http.py
      dns.py
      temporal.py
      similarity.py

    scoring/
      common_matrix.py
      score_candidate.py
      thresholds.py

    persistence/
      metrics.py
      decay.py
      reobservation.py

    evaluation/
      baselines.py
      ablation.py
      sensitivity.py
      manual_review_sampler.py
      metrics.py

    privacy/
      redaction.py
      publishable_export.py

    cli.py
```

🟢 **핵심 원칙:** `positive_set`은 CTI에서 온 원천 지표이고, `orb_clusters`는 ORB/campaign evidence cluster이며, `cluster_pivots`는 Censys query에 쓰는 비-IP pivot, `candidate_observations`는 Censys에서 현재 관측된 후보 service입니다.
🟡 IP는 여전히 저장하지만, v4에서는 **IP가 주 pivot이 아니라 provenance anchor**입니다.

---

# 2. 데이터 모델 설계

## 2.1 `schemas/models.py`

```python
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class EntityType(str, Enum):
    IP = "ip"
    IP_PORT = "ip_port"
    FQDN = "fqdn"
    REGISTERED_DOMAIN = "registered_domain"
    URL = "url"
    CERT_SHA256 = "cert_sha256"
    JARM = "jarm"
    FAVICON_HASH = "favicon_hash"
    HTTP_BANNER = "http_banner"
    PORT_PROTOCOL = "port_protocol"
    UNKNOWN = "unknown"


class PivotType(str, Enum):
    CERT_SHA256 = "cert_sha256"
    FQDN = "fqdn"
    REGISTERED_DOMAIN = "registered_domain"
    DOMAIN_PATTERN = "domain_pattern"
    JARM = "jarm"
    FAVICON_HASH = "favicon_hash"
    HTTP_TITLE = "http_title"
    HTTP_HEADER = "http_header"
    HTTP_BANNER = "http_banner"
    PORT_PROTOCOL = "port_protocol"
    CONTEXT_KEYWORD = "context_keyword"


class RawIndicator(BaseModel):
    source_id: str
    source_name: str
    raw_value: str
    raw_context: Optional[str] = None
    extracted_from: Optional[str] = None
    publication_date: Optional[datetime] = None


class PositiveIndicator(BaseModel):
    indicator_id: str
    entity_type: EntityType
    entity_key: str

    ip: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None

    fqdn: Optional[str] = None
    registered_domain: Optional[str] = None
    domain_pattern: Optional[str] = None

    cert_sha256: Optional[str] = None
    jarm: Optional[str] = None
    favicon_hash: Optional[str] = None
    http_title: Optional[str] = None
    http_banner: Optional[str] = None

    source_id: str
    source_name: str
    campaign_name: Optional[str] = None
    publication_date: Optional[datetime] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    label_tier: str
    evidence_level: str
    confidence_score: float = 0.0

    queryable_in_censys: bool = False
    exclude_reason: Optional[str] = None
    raw_publishable: bool = False
    notes: Optional[str] = None


class OrbCluster(BaseModel):
    orb_cluster_id: str
    orb_cluster_name: str
    source_id: str
    source_name: str
    campaign_name: Optional[str] = None
    cluster_type: str
    publication_date: Optional[datetime] = None
    queryable_pivot_count: int = 0
    indicator_count: int = 0


class ClusterPivot(BaseModel):
    pivot_id: str
    orb_cluster_id: str
    pivot_type: PivotType
    pivot_value: str
    pivot_strength: str
    query_template_id: str
    queryable_in_censys: bool = True
    source_indicator_ids: list[str] = Field(default_factory=list)


class CensysCandidateObservation(BaseModel):
    candidate_id: str
    orb_cluster_id: str
    pivot_id: str
    pivot_type: PivotType
    pivot_value: str

    ip: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    service_name: Optional[str] = None

    dns_names: list[str] = Field(default_factory=list)
    cert_sha256: Optional[str] = None
    jarm: Optional[str] = None
    favicon_hash: Optional[str] = None
    http_title: Optional[str] = None
    http_banner: Optional[str] = None

    asn: Optional[int] = None
    asn_name: Optional[str] = None
    country: Optional[str] = None
    observed_at: datetime


class FeatureVector(BaseModel):
    candidate_id: str
    orb_cluster_id: str

    # cluster link
    cti_cert_exact_match: bool = False
    cti_fqdn_exact_match: bool = False
    cti_registered_domain_match: bool = False
    cti_domain_pattern_match: bool = False
    cti_jarm_match: bool = False
    cti_favicon_match: bool = False
    cti_http_banner_match: bool = False
    cti_rare_port_protocol_match: bool = False

    # topology
    is_soho_or_iot: bool = False
    is_residential_or_broadband_asn: bool = False
    has_proxy_like_banner: bool = False
    has_router_or_vpn_or_nas_hint: bool = False
    has_tls_on_non_standard_port: bool = False

    # temporal
    still_observable_after_publication: bool = False
    reobserved_within_30d: bool = False
    reobserved_within_60d: bool = False

    # negative
    is_cloud_or_cdn_asn: bool = False
    is_known_vpn: bool = False
    is_tor_exit: bool = False
    is_reserved_or_test_ip: bool = False

    banner_similarity: float = 0.0


class CandidateScore(BaseModel):
    candidate_id: str
    orb_cluster_id: str
    cluster_link_score: float
    orb_likeness_score: float
    persistence_score: float
    negative_score: float
    final_score: float
    priority_label: str
    matched_features: list[str]
```

🟢 v3에서도 Pydantic 모델로 `RawIndicator`, `PositiveLabel`, `CensysObservation`, `FeatureVector` 같은 생명주기별 스키마를 분리하고 UTC 직렬화를 강제하는 구조가 제안되어 있습니다. v4도 이 방향을 유지하되 `OrbCluster`, `ClusterPivot`, `CandidateScore`를 추가해야 합니다. 

---

# 3. Stage별 코드 작성 설계도

---

## Stage 0. 설정 로딩

### 목적

🟢 모든 정책을 코드에 박지 않고 YAML로 분리합니다.
🟡 특히 scoring weight는 논문에서 sensitivity analysis가 필요하므로 반드시 외부 설정이어야 합니다.

### 입력

```text
configs/*.yaml
```

### 출력

```python
PipelineConfig
```

### 핵심 함수

```python
# orbhunt/config.py

def load_yaml(path: str) -> dict:
    ...

def load_pipeline_config(config_dir: str) -> PipelineConfig:
    ...
```

### 최소 YAML 예시

```yaml
# configs/scoring_weights_common_v4.yaml

direct_pivots:
  cti_cert_exact_match: 45
  cti_fqdn_exact_match: 38
  cti_registered_domain_match: 30
  cti_domain_pattern_match: 24
  cti_favicon_match: 28
  cti_jarm_match: 22
  cti_http_banner_match: 20
  cti_rare_port_protocol_match: 12

topology:
  is_soho_or_iot: 18
  is_residential_or_broadband_asn: 14
  has_proxy_like_banner: 20
  has_router_or_vpn_or_nas_hint: 16
  has_tls_on_non_standard_port: 12

temporal:
  still_observable_after_publication: 10
  reobserved_within_30d: 15
  reobserved_within_60d: 20

negative:
  is_cloud_or_cdn_asn: -25
  is_known_vpn: -30
  is_tor_exit: -35
  is_reserved_or_test_ip: exclude

similarity:
  banner_similarity_multiplier: 20
```

---

## Stage 1. CTI source registry 구축

### 목적

🟢 CTI 원천 단위로 `source_id`, `source_name`, `publication_date`, `campaign_name`을 고정합니다.
🟡 이 단계가 없으면 나중에 “CTI 공개 후 잔존성” 분석이 불가능합니다.

### 입력

```text
data_registry/cti_sources.csv
data/raw/cti/*
```

### 출력

```text
data/interim/source_registry.parquet
```

### `cti_sources.csv` 스키마

```csv
source_id,source_name,publisher,publication_date,campaign_name,source_type,raw_path,confidence
lumen_raptor_train,Lumen Raptor Train,Lumen,2024-09-18,Raptor Train,report,data/raw/cti/raptor_train.pdf,high
fbi_pdf,FBI IC3 Flax Typhoon,FBI,2024-09-18,Flax Typhoon,advisory,data/raw/cti/fbi_flax.pdf,medium
```

### 핵심 함수

```python
# orbhunt/cti/source_registry.py

def load_source_registry(path: str) -> pd.DataFrame:
    """Validate and load CTI source registry."""

def validate_source_registry(df: pd.DataFrame) -> pd.DataFrame:
    """Check required fields, dates, duplicate source_id."""
```

### 테스트

```python
def test_source_registry_requires_publication_date_for_persistence():
    ...
```

🔴 냉정한 지적: `publication_date`가 없는 CTI는 persistence 분석에서 약합니다. 없는 경우 `collection_date`로 대체할 수는 있지만 논문에서는 한계로 써야 합니다.

---

## Stage 2. IoC 추출

### 목적

🟢 PDF, TXT, CSV, HTML, JSON, STIX/MISP에서 raw IoC를 추출합니다. v3도 CSV, TXT, PDF, HTML, JSON, STIX/MISP 파서를 적용해 공통 정규화 스키마로 변환하는 구조를 제안했습니다. 

### 입력

```text
data/raw/cti/*
source_registry.parquet
```

### 출력

```text
data/interim/raw_indicators.parquet
```

### 핵심 함수

```python
# orbhunt/cti/ioc_extractors.py

def extract_from_source(source: SourceRecord) -> list[RawIndicator]:
    if source.source_type == "csv":
        return extract_from_csv(source)
    if source.source_type == "txt":
        return extract_from_txt(source)
    if source.source_type == "pdf":
        return extract_from_pdf_text(source)
    if source.source_type == "html":
        return extract_from_html(source)
    if source.source_type in {"json", "stix", "misp"}:
        return extract_from_json(source)
    raise ValueError(f"Unsupported source type: {source.source_type}")


def extract_iocs_from_text(text: str, source: SourceRecord) -> list[RawIndicator]:
    """Extract IP, FQDN, URL, cert SHA256, JARM, port/protocol and context snippets."""
```

### 정규식 범위

```python
IPV4_RE = r"\b(?:\d{1,3}\[?\.\]?){3}\d{1,3}\b"
DOMAIN_RE = r"\b(?:[a-zA-Z0-9-]+\[?\.\]?)+[a-zA-Z]{2,}\b"
SHA256_RE = r"\b[a-fA-F0-9]{64}\b"
JARM_RE = r"\b[0-9a-fA-F]{62}\b"
IP_PORT_RE = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})/(?P<proto>tcp|udp)"
```

### 추가로 반드시 넣을 기능

🟢 `notes` 안의 `mapped with domain <fqdn>` 같은 패턴을 구조화해야 합니다.

```python
def extract_embedded_domains_from_notes(notes: str) -> list[str]:
    patterns = [
        r"mapped with domain\s+([A-Za-z0-9.-]+)",
        r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
    ]
    ...
```

---

## Stage 3. 정규화·검증·중복 제거

### 목적

🟢 난독화 해제, entity type 판별, public routable IP 검증, 날짜 UTC 변환, 중복 제거를 수행합니다. v3의 Positive Set 구축도 refanging, 사설·루프백·예약·멀티캐스트 제외, UTC 정규화, `entity_key` 기반 중복 제거를 포함했습니다. 

### 입력

```text
raw_indicators.parquet
configs/labeling_policy_v4.yaml
```

### 출력

```text
data/processed/positive_set.parquet
data/processed/positive_set_excluded.parquet
```

### 핵심 함수

```python
# orbhunt/cti/normalizers.py

def refang(value: str) -> str:
    return (
        value.replace("[.]", ".")
             .replace("(.)", ".")
             .replace("hxxp", "http")
    )

def classify_entity(value: str) -> EntityType:
    ...

def normalize_domain(value: str) -> tuple[str, str, str]:
    """
    Return fqdn, registered_domain, domain_pattern.
    Example: abc.w8510.com -> abc.w8510.com, w8510.com, *.w8510.com
    """

def parse_ip_port(value: str) -> tuple[str, int, str]:
    ...


# orbhunt/cti/validators.py

def is_public_routable_ip(ip: str) -> bool:
    ...

def exclusion_reason(indicator: PositiveIndicator) -> str | None:
    ...
```

### 중복 병합

```python
# orbhunt/cti/deduplicate.py

def deduplicate_positive_set(rows: list[PositiveIndicator]) -> list[PositiveIndicator]:
    """
    Merge by entity_key.
    Keep strongest label_tier.
    Merge sources, source_count, notes, date ranges.
    """
```

### 테스트

```python
def test_testnet_ips_are_excluded():
    assert exclusion_reason(ip="192.0.2.55") == "reserved_or_documentation_ip"
    assert exclusion_reason(ip="198.51.100.42") == "reserved_or_documentation_ip"
```

🔴 냉정한 지적: 이 단계는 논문 기여가 아니라 기본 데이터 위생입니다. 하지만 이게 부실하면 결과 전체가 무너집니다.

---

## Stage 4. ORB/campaign evidence cluster 생성

### 목적

🟢 모든 positive indicator를 하나로 섞지 않고 ORB/campaign별 evidence cluster로 분리합니다.

### 입력

```text
positive_set.parquet
configs/cluster_policy_v4.yaml
data_registry/source_aliases.csv
```

### 출력

```text
data/processed/orb_clusters.parquet
data/processed/positive_set_with_cluster.parquet
```

### Cluster key 우선순위

```text
1. campaign_name
2. malware_family / infrastructure_family
3. source_id + source_name
4. publisher + publication_date + source_name
```

### 핵심 함수

```python
# orbhunt/clustering/cluster_builder.py

def build_orb_clusters(positive: pd.DataFrame, policy: dict) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Return:
      orb_clusters
      positive_set_with_cluster_id
    """

def derive_cluster_key(row: pd.Series, policy: dict) -> str:
    if row.get("campaign_name"):
        return normalize_key(row["campaign_name"])
    return normalize_key(f'{row["source_id"]}::{row["source_name"]}')

def classify_cluster_type(group: pd.DataFrame) -> str:
    """
    campaign_confirmed_orb
    campaign_proxy_relay
    campaign_iot_botnet
    domain_family_cluster
    cert_family_cluster
    ip_only_context_cluster
    """
```

### Cluster policy 예시

```yaml
cluster_key_priority:
  - campaign_name
  - infrastructure_family
  - source_id_source_name

cluster_type_rules:
  campaign_confirmed_orb:
    label_tier_any:
      - orb_confirmed
  campaign_proxy_relay:
    notes_keywords:
      - proxy router c2
      - router proxy c2
      - covert relay
  domain_family_cluster:
    min_registered_domain_count: 3
  cert_family_cluster:
    min_cert_count: 1
```

🟡 냉정한 지적: `source_id + source_name = 동일 ORB`가 아닙니다. 코드 변수명도 `orb_cluster`보다 엄밀하게는 `evidence_cluster`가 더 맞습니다. 논문용 명칭은 `ORB/campaign evidence cluster`로 유지하세요.

---

## Stage 5. Cluster별 non-IP pivot 추출

### 목적

🟢 각 cluster에서 Censys query 가능한 pivot을 추출합니다.
🟢 v4의 핵심입니다.

### 입력

```text
positive_set_with_cluster.parquet
orb_clusters.parquet
```

### 출력

```text
data/processed/cluster_pivots.parquet
data/processed/cluster_pivot_summary.csv
```

### 핵심 함수

```python
# orbhunt/clustering/pivot_extractor.py

def extract_cluster_pivots(positive: pd.DataFrame) -> pd.DataFrame:
    pivots = []
    for cluster_id, group in positive.groupby("orb_cluster_id"):
        pivots.extend(extract_cert_pivots(cluster_id, group))
        pivots.extend(extract_domain_pivots(cluster_id, group))
        pivots.extend(extract_jarm_pivots(cluster_id, group))
        pivots.extend(extract_favicon_pivots(cluster_id, group))
        pivots.extend(extract_http_pivots(cluster_id, group))
        pivots.extend(extract_port_protocol_pivots(cluster_id, group))
        pivots.extend(extract_context_keyword_pivots(cluster_id, group))
    return pd.DataFrame([p.model_dump() for p in pivots])


def pivot_strength(pivot_type: PivotType, value: str, support_count: int) -> str:
    ...
```

### Pivot strength 규칙

```python
PIVOT_STRENGTH = {
    "cert_sha256": "very_strong",
    "fqdn": "strong",
    "registered_domain": "strong_but_broad",
    "domain_pattern": "medium",
    "favicon_hash": "medium",
    "jarm": "medium",
    "http_banner": "weak_to_medium",
    "port_protocol": "weak",
    "context_keyword": "context_only",
}
```

### Filtering 규칙

```python
def should_drop_pivot(pivot: ClusterPivot) -> bool:
    if pivot.pivot_type == PivotType.JARM and pivot.pivot_value in NULL_JARMS:
        return True
    if pivot.pivot_type == PivotType.REGISTERED_DOMAIN and is_public_suffix_only(pivot.pivot_value):
        return True
    if pivot.pivot_type == PivotType.HTTP_BANNER and is_generic_banner(pivot.pivot_value):
        return True
    return False
```

🔴 냉정한 지적: 현재 positive set의 비-IP pivot이 `w8510.com` 계열과 Raptor Train cert/port에 집중되어 있다면, 실험 결과도 그 두 cluster에 편향될 가능성이 큽니다. 코드는 이 편향을 summary로 드러내야 합니다.

---

## Stage 6. Censys query 생성

### 목적

🟢 Cluster별 pivot을 Censys query로 변환합니다. v3에서도 인증서, JARM, 배너 기반 피벗 질의를 생성하고 OR 결합·캐시 사용 구조를 제안했습니다. 

### 입력

```text
cluster_pivots.parquet
configs/query_templates_v4.yaml
```

### 출력

```text
data_registry/censys_queries_v4.csv
```

### 핵심 함수

```python
# orbhunt/censys/query_builder.py

def build_query_for_pivot(pivot: ClusterPivot, templates: dict) -> str:
    match pivot.pivot_type:
        case PivotType.CERT_SHA256:
            return templates["cert_sha256"].format(value=pivot.pivot_value)
        case PivotType.FQDN:
            return templates["fqdn"].format(value=pivot.pivot_value)
        case PivotType.REGISTERED_DOMAIN:
            return templates["registered_domain"].format(value=pivot.pivot_value)
        case PivotType.DOMAIN_PATTERN:
            return templates["domain_pattern"].format(value=pivot.pivot_value)
        case PivotType.JARM:
            return templates["jarm"].format(value=pivot.pivot_value)
        case PivotType.PORT_PROTOCOL:
            port, proto = pivot.pivot_value.split("/")
            return templates["port_protocol"].format(port=port, proto=proto)
        case _:
            raise ValueError(f"Unsupported pivot type for Censys query: {pivot.pivot_type}")
```

### Query templates 예시

```yaml
cert_sha256: 'host.services.tls.certificates.leaf_data.fingerprint: "{value}"'
fqdn: 'host.names: "{value}"'
registered_domain: 'host.names: "*.{value}"'
domain_pattern: 'host.names: "{value}"'
jarm: 'host.services.jarm.fingerprint: "{value}"'
port_protocol: 'host.services.port: {port} and host.services.transport_protocol: "{proto}"'
```

🟡 주의: Censys Platform/Legacy 필드명이 다를 수 있으므로 `query_templates_v4.yaml`을 실험 환경별로 분리해야 합니다. 코드에 필드명을 박으면 유지보수성이 떨어집니다.

---

## Stage 7. Censys 후보 수집

### 목적

🟢 query를 실행해 현재 관측 가능한 후보 service를 수집합니다.
🟡 논문 주제상 “현재 악용 중”이 아니라 **현재 관측 가능한 후보**입니다.

### 입력

```text
censys_queries_v4.csv
configs/censys.yaml
```

### 출력

```text
data/processed/candidate_observations.parquet
data/interim/censys_raw_responses/
```

### 핵심 함수

```python
# orbhunt/censys/client.py

class CensysClient:
    def __init__(self, api_id: str, api_secret: str, base_url: str):
        ...

    def search(self, query: str, fields: list[str], page_size: int = 100) -> list[dict]:
        ...


# orbhunt/censys/candidate_collector.py

def collect_candidates(
    queries: pd.DataFrame,
    client: CensysClient,
    cache: QueryCache,
    fields: list[str],
) -> pd.DataFrame:
    rows = []
    for _, q in queries.iterrows():
        result = cache.get(q.query_hash)
        if result is None:
            result = client.search(q.query, fields=fields)
            cache.set(q.query_hash, result)

        observations = parse_censys_results(
            raw_results=result,
            orb_cluster_id=q.orb_cluster_id,
            pivot_id=q.pivot_id,
            pivot_type=q.pivot_type,
            pivot_value=q.pivot_value,
        )
        rows.extend(observations)

    return pd.DataFrame([r.model_dump() for r in rows])
```

### Cache 설계

```python
class QueryCache:
    def get(self, query_hash: str) -> list[dict] | None:
        ...

    def set(self, query_hash: str, response: list[dict]) -> None:
        ...
```

🟢 v3에서도 동일 질의가 7일 이내 반복되면 캐시를 우선 사용해 재현성과 비용 효율성을 높이는 구조가 제안되어 있습니다. 

---

## Stage 8. Feature extraction

### 목적

🟢 후보 observation을 scoring 가능한 feature vector로 변환합니다.

### 입력

```text
candidate_observations.parquet
cluster_pivots.parquet
orb_clusters.parquet
allowlists.yaml
```

### 출력

```text
data/processed/feature_vectors.parquet
```

### 핵심 함수

```python
# orbhunt/features/extractors.py

def build_feature_vectors(
    candidates: pd.DataFrame,
    pivots: pd.DataFrame,
    clusters: pd.DataFrame,
    context: FeatureContext,
) -> pd.DataFrame:
    vectors = []
    for _, row in candidates.iterrows():
        fv = FeatureVector(
            candidate_id=row["candidate_id"],
            orb_cluster_id=row["orb_cluster_id"],
            **extract_direct_pivot_features(row, pivots),
            **extract_topology_features(row, context),
            **extract_temporal_features(row, clusters),
            **extract_negative_features(row, context),
            banner_similarity=compute_banner_similarity(row, context.positive_banners),
        )
        vectors.append(fv)
    return pd.DataFrame([v.model_dump() for v in vectors])
```

### Direct pivot features

```python
def extract_direct_pivot_features(row, pivots) -> dict:
    return {
        "cti_cert_exact_match": row.cert_sha256 == row.pivot_value and row.pivot_type == "cert_sha256",
        "cti_fqdn_exact_match": row.pivot_value in row.dns_names and row.pivot_type == "fqdn",
        "cti_registered_domain_match": domain_matches(row.dns_names, row.pivot_value),
        "cti_jarm_match": row.jarm == row.pivot_value and row.pivot_type == "jarm",
        "cti_rare_port_protocol_match": port_protocol_matches(row),
    }
```

### Topology features

```python
def is_soho_or_iot(row) -> bool:
    text = " ".join([
        row.get("http_title", "") or "",
        row.get("http_banner", "") or "",
        row.get("service_name", "") or "",
    ]).lower()

    keywords = [
        "router", "nas", "dvr", "nvr", "camera", "ip camera",
        "vpn", "gateway", "mikrotik", "asus", "qnap",
        "synology", "zyxel", "tplink", "tp-link"
    ]
    return any(k in text for k in keywords)
```

### Banner similarity

```python
# orbhunt/features/similarity.py

def tokenize_banner(text: str) -> set[str]:
    ...

def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

def max_banner_similarity(candidate_banner: str, positive_banners: list[str]) -> float:
    c = tokenize_banner(candidate_banner)
    return max((jaccard(c, tokenize_banner(p)) for p in positive_banners), default=0.0)
```

🟡 v3에서도 배너 유사도를 Levenshtein이 아니라 token Jaccard로 계산하도록 정리했습니다. 다만 짧은 배너나 일반 키워드에 민감하다는 한계가 있어 v4에서는 BM25/n-gram 비교 실험을 넣는 것이 좋습니다. 

---

## Stage 9. Stage 1 필터링

### 목적

🟢 후보군에서 대형 클라우드/CDN, Tor, VPN, reserved/test IP를 제거하거나 강하게 감점합니다. v3도 Stage 1에서 allowlist, cloud/CDN ASN, Tor exit, VPN 노드를 제거하는 구조를 사용했습니다. 

### 입력

```text
feature_vectors.parquet
allowlists.yaml
```

### 출력

```text
data/processed/feature_vectors_stage1.parquet
data/processed/stage1_excluded.parquet
```

### 핵심 함수

```python
# orbhunt/filters/stage1_filter.py

def apply_stage1_filter(features: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    excluded_mask = (
        features["is_reserved_or_test_ip"]
        | features["is_cloud_or_cdn_asn"]
        | features["is_tor_exit"]
        | features["is_known_vpn"]
    )
    return features[~excluded_mask].copy(), features[excluded_mask].copy()
```

🟡 냉정한 지적: Stage 1을 “제외”로 할지 “감점”으로 할지는 실험으로 결정해야 합니다. 무조건 제외하면 일부 VPS 기반 ORB를 놓칠 수 있고, 감점만 하면 노이즈가 많아집니다.

---

## Stage 10. 공통 scoring matrix 적용

### 목적

🟢 모든 ORB/campaign cluster에 동일 가중치를 적용해 cluster 간 비교가 가능하게 합니다.

### 입력

```text
feature_vectors_stage1.parquet
configs/scoring_weights_common_v4.yaml
```

### 출력

```text
data/processed/candidate_scores.parquet
data/processed/candidate_scores.csv
```

### 핵심 함수

```python
# orbhunt/scoring/common_matrix.py

def score_feature_vector(row: pd.Series, weights: dict) -> CandidateScore:
    matched = []

    cluster_link_score = 0.0
    for feature, weight in weights["direct_pivots"].items():
        if bool(row.get(feature, False)):
            cluster_link_score += weight
            matched.append(feature)

    orb_likeness_score = 0.0
    for feature, weight in weights["topology"].items():
        if bool(row.get(feature, False)):
            orb_likeness_score += weight
            matched.append(feature)

    persistence_score = 0.0
    for feature, weight in weights["temporal"].items():
        if bool(row.get(feature, False)):
            persistence_score += weight
            matched.append(feature)

    negative_score = 0.0
    for feature, weight in weights["negative"].items():
        if weight == "exclude" and bool(row.get(feature, False)):
            return excluded_score(row, feature)

        if bool(row.get(feature, False)):
            negative_score += float(weight)
            matched.append(feature)

    similarity_score = (
        row.get("banner_similarity", 0.0)
        * weights["similarity"]["banner_similarity_multiplier"]
    )

    final = cluster_link_score + orb_likeness_score + persistence_score + negative_score + similarity_score

    return CandidateScore(
        candidate_id=row["candidate_id"],
        orb_cluster_id=row["orb_cluster_id"],
        cluster_link_score=cluster_link_score,
        orb_likeness_score=orb_likeness_score + similarity_score,
        persistence_score=persistence_score,
        negative_score=negative_score,
        final_score=final,
        priority_label=assign_priority(final),
        matched_features=matched,
    )
```

### Thresholds

```python
def assign_priority(score: float) -> str:
    if score >= 80:
        return "A_high_priority"
    if score >= 60:
        return "B_strong_candidate"
    if score >= 40:
        return "C_multi_signal"
    if score >= 25:
        return "D_watchlist"
    return "E_background"
```

🔴 냉정한 지적: threshold는 아직 근거가 약합니다. 처음부터 “고신뢰” 같은 표현을 쓰지 말고 `priority bucket`으로만 쓰세요. v3도 점수는 자동 차단값이 아니라 추가 검증 우선순위로 해석해야 한다고 정리했습니다. 

---

## Stage 11. Persistence / decay metrics

### 목적

🟢 CTI 공개일 이후 현재까지 후보가 얼마나 남아 있는지 ORB/campaign별로 비교합니다.
🟡 단, 이건 “악용 지속”이 아니라 **post-disclosure observability**입니다.

### 입력

```text
candidate_scores.parquet
orb_clusters.parquet
cluster_pivots.parquet
```

### 출력

```text
data/processed/persistence_metrics.csv
```

### 핵심 함수

```python
# orbhunt/persistence/metrics.py

def compute_persistence_metrics(
    scores: pd.DataFrame,
    clusters: pd.DataFrame,
    pivots: pd.DataFrame,
    now: datetime,
) -> pd.DataFrame:
    rows = []

    for cluster_id, g in scores.groupby("orb_cluster_id"):
        cluster = clusters.loc[clusters["orb_cluster_id"] == cluster_id].iloc[0]
        pivot_count = pivots[pivots["orb_cluster_id"] == cluster_id]["pivot_id"].nunique()

        high = g[g["final_score"] >= 60]
        watch = g[g["final_score"] >= 25]

        rows.append({
            "orb_cluster_id": cluster_id,
            "orb_cluster_name": cluster["orb_cluster_name"],
            "publication_date": cluster["publication_date"],
            "days_since_publication": days_since(cluster["publication_date"], now),
            "queryable_pivot_count": pivot_count,
            "current_candidate_count": len(g),
            "watchlist_candidate_count": len(watch),
            "high_priority_candidate_count": len(high),
            "active_pivot_ratio": active_pivot_ratio(g, pivot_count),
            "high_priority_ratio": safe_div(len(high), len(g)),
            "mean_final_score": g["final_score"].mean(),
            "max_final_score": g["final_score"].max(),
        })

    return pd.DataFrame(rows)
```

### Decay-adjusted metric

```python
def decay_adjusted_score(mean_score: float, days_since_publication: int) -> float:
    return mean_score * math.log1p(max(days_since_publication, 0))
```

🟡 냉정한 지적: pivot 수가 적은 cluster는 `active_pivot_ratio`가 왜곡됩니다. 반드시 후보 수, 평균 점수, pivot 수를 같이 보고해야 합니다.

---

## Stage 12. Cross-cluster overlap 분석

### 목적

🟢 같은 후보가 여러 ORB/campaign cluster에서 잡히는지 확인합니다.

### 입력

```text
candidate_observations.parquet
candidate_scores.parquet
```

### 출력

```text
data/processed/cross_cluster_overlap.csv
```

### 핵심 함수

```python
# orbhunt/persistence/overlap.py

def compute_cross_cluster_overlap(candidates: pd.DataFrame) -> pd.DataFrame:
    key_cols = ["ip", "port", "protocol"]
    grouped = (
        candidates.groupby(key_cols)
        .agg(
            cross_cluster_count=("orb_cluster_id", "nunique"),
            clusters=("orb_cluster_id", lambda x: sorted(set(x))),
            pivot_types=("pivot_type", lambda x: sorted(set(x))),
        )
        .reset_index()
    )
    return grouped[grouped["cross_cluster_count"] >= 2]
```

🟢 중복 후보는 무조건 제거하지 말고 별도 신호로 보존하세요.
🟡 다만 동일 보고서가 여러 source로 중복 수집된 것일 수도 있으니, 논문에서는 overlap을 강한 악성 신호로 과장하면 안 됩니다.

---

## Stage 13. Baseline 실험

### 목적

🟢 v4가 단순 Censys 검색 자동화가 아니라는 것을 보여주기 위한 최소 실험입니다. v3도 JARM 단일 피벗, 주거용 ASN+하이포트 TLS, 다중 CTI 중첩 방식의 한계를 문제로 제시했으므로, 이를 그대로 baseline으로 구현할 수 있습니다. 

### 입력

```text
cluster_pivots.parquet
candidate_observations.parquet
feature_vectors.parquet
validation_labels.csv
```

### 출력

```text
data/reports/baseline_comparison.csv
```

### Baseline 모듈

```python
# orbhunt/evaluation/baselines.py

def run_ip_only_baseline(positive_set: pd.DataFrame, censys_client: CensysClient) -> pd.DataFrame:
    ...

def run_cert_only_baseline(cluster_pivots: pd.DataFrame, censys_client: CensysClient) -> pd.DataFrame:
    ...

def run_domain_only_baseline(cluster_pivots: pd.DataFrame, censys_client: CensysClient) -> pd.DataFrame:
    ...

def run_port_only_baseline(cluster_pivots: pd.DataFrame, censys_client: CensysClient) -> pd.DataFrame:
    ...

def run_generic_soho_iot_baseline(censys_client: CensysClient) -> pd.DataFrame:
    ...

def run_unified_positive_set_baseline(cluster_pivots: pd.DataFrame) -> pd.DataFrame:
    ...
```

### 비교 지표

```python
def compare_methods(results: dict[str, pd.DataFrame], labels: pd.DataFrame) -> pd.DataFrame:
    return pd.DataFrame([
        {
            "method": method,
            "candidate_count": len(df),
            "precision_at_10": precision_at_k(df, labels, 10),
            "precision_at_20": precision_at_k(df, labels, 20),
            "candidate_reduction_ratio": reduction_ratio(df),
            "mean_score": df["final_score"].mean() if "final_score" in df else None,
        }
        for method, df in results.items()
    ])
```

🔴 냉정한 지적: validation label이 없으면 baseline 비교는 반쪽짜리입니다. 후보 수 감소만으로는 “좋은 방법”을 증명할 수 없습니다.

---

## Stage 14. Ablation study

### 목적

🟢 어떤 feature group이 실제로 점수와 순위에 영향을 주는지 확인합니다.

### 입력

```text
feature_vectors_stage1.parquet
scoring_weights_common_v4.yaml
```

### 출력

```text
data/reports/ablation_results.csv
```

### 핵심 함수

```python
# orbhunt/evaluation/ablation.py

ABLATION_CONFIGS = {
    "full_v4": [],
    "no_non_ip_pivots": ["direct_pivots"],
    "no_topology": ["topology"],
    "no_temporal": ["temporal"],
    "no_negative": ["negative"],
    "no_banner_similarity": ["similarity"],
}


def run_ablation(features: pd.DataFrame, base_weights: dict) -> pd.DataFrame:
    rows = []
    for name, removed_groups in ABLATION_CONFIGS.items():
        weights = remove_weight_groups(base_weights, removed_groups)
        scores = score_all(features, weights)
        rows.append(summarize_scores(name, scores))
    return pd.DataFrame(rows)
```

### 반드시 봐야 할 값

```text
top_10_overlap_with_full
mean_score_change
high_priority_count_change
cluster_rank_shift
```

🟢 `No cluster` 실험도 별도로 구현해야 합니다. 이 실험이 v4의 핵심 검증입니다.

---

## Stage 15. Sensitivity analysis

### 목적

🟢 가중치가 임의적이라는 비판을 줄입니다.

### 입력

```text
feature_vectors_stage1.parquet
scoring_weights_common_v4.yaml
```

### 출력

```text
data/reports/sensitivity_results.csv
```

### 핵심 함수

```python
# orbhunt/evaluation/sensitivity.py

def perturb_weights(weights: dict, factor: float, groups: list[str]) -> dict:
    ...

def run_sensitivity(features: pd.DataFrame, weights: dict) -> pd.DataFrame:
    experiments = []
    for group in ["direct_pivots", "topology", "temporal", "negative", "similarity"]:
        for factor in [0.7, 0.8, 1.2, 1.3]:
            w = perturb_weights(weights, factor, [group])
            scores = score_all(features, w)
            experiments.append(summarize_sensitivity(group, factor, scores))
    return pd.DataFrame(experiments)
```

### 핵심 지표

```text
top_k_stability
spearman_rank_correlation
cluster_level_rank_stability
score_bucket_migration_count
```

🔴 냉정한 지적: sensitivity에서 순위가 크게 흔들리면 common scoring matrix의 타당성이 약합니다. 그 경우 논문 주장을 낮춰야 합니다.

---

## Stage 16. Manual review sampler

### 목적

🟢 Precision@K 또는 analyst review를 위한 샘플을 자동 생성합니다.

### 입력

```text
candidate_scores.parquet
candidate_observations.parquet
```

### 출력

```text
data/validation/manual_review_sample.csv
```

### 핵심 함수

```python
# orbhunt/evaluation/manual_review_sampler.py

def sample_for_manual_review(scores: pd.DataFrame, n_per_bucket: int = 20) -> pd.DataFrame:
    high = scores.sort_values("final_score", ascending=False).head(n_per_bucket)
    mid = scores[(scores["final_score"] >= 25) & (scores["final_score"] < 60)].sample(n_per_bucket)
    low = scores[scores["final_score"] < 25].sample(n_per_bucket)

    return pd.concat([high, mid, low], ignore_index=True)
```

### Manual label schema

```csv
candidate_id,reviewer,label,investigation_value,reason,notes
cand_001,analyst_1,likely_relevant,4,cti_domain_plus_soho,redacted
```

### Metrics

```python
def precision_at_k(scores: pd.DataFrame, labels: pd.DataFrame, k: int) -> float:
    top = scores.sort_values("final_score", ascending=False).head(k)
    joined = top.merge(labels, on="candidate_id")
    return (joined["label"].isin(["likely_relevant", "confirmed_relevant"])).mean()
```

🟡 수동 검증은 확정 ORB 검증이 아니라 **조사 가치 검증**입니다. 표현을 잘못 쓰면 심사에서 공격받습니다.

---

## Stage 17. Privacy / redaction

### 목적

🟢 ORB 후보는 피해자 장비일 수 있으므로 원시 IP를 공개하지 않습니다. v3도 외부 공유 결과에서 마지막 옥텟 마스킹과 URL 대체를 수행하도록 설계했습니다. 

### 입력

```text
candidate_scores.parquet
candidate_observations.parquet
```

### 출력

```text
data/redacted/redacted_candidate_scores.csv
data/redacted/redacted_persistence_metrics.csv
```

### 핵심 함수

```python
# orbhunt/privacy/redaction.py

def redact_ip(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["xxx"])
    return "redacted"

def redact_candidate_table(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out["ip_redacted"] = out["ip"].apply(redact_ip)
    out = out.drop(columns=["ip"], errors="ignore")
    return out
```

🔴 원시 IP가 논문 표나 부록에 들어가면 윤리 리스크가 큽니다. 이건 기능이 아니라 필수 안전장치입니다.

---

# 4. CLI 설계

```python
# orbhunt/cli.py

import typer

app = typer.Typer()

@app.command()
def build_positive_set(
    sources: str = "data_registry/cti_sources.csv",
    raw_dir: str = "data/raw/cti",
    out: str = "data/processed/positive_set.parquet",
    excluded_out: str = "data/processed/positive_set_excluded.parquet",
    policy: str = "configs/labeling_policy_v4.yaml",
):
    ...

@app.command()
def build_clusters(
    positive_set: str = "data/processed/positive_set.parquet",
    out_clusters: str = "data/processed/orb_clusters.parquet",
    out_positive: str = "data/processed/positive_set_with_cluster.parquet",
    policy: str = "configs/cluster_policy_v4.yaml",
):
    ...

@app.command()
def extract_pivots(
    positive_set: str = "data/processed/positive_set_with_cluster.parquet",
    out: str = "data/processed/cluster_pivots.parquet",
):
    ...

@app.command()
def build_censys_queries(
    pivots: str = "data/processed/cluster_pivots.parquet",
    out: str = "data_registry/censys_queries_v4.csv",
    templates: str = "configs/query_templates_v4.yaml",
):
    ...

@app.command()
def collect_candidates(
    queries: str = "data_registry/censys_queries_v4.csv",
    out: str = "data/processed/candidate_observations.parquet",
    config: str = "configs/censys.yaml",
):
    ...

@app.command()
def extract_features(
    candidates: str = "data/processed/candidate_observations.parquet",
    pivots: str = "data/processed/cluster_pivots.parquet",
    clusters: str = "data/processed/orb_clusters.parquet",
    out: str = "data/processed/feature_vectors.parquet",
):
    ...

@app.command()
def score_candidates(
    features: str = "data/processed/feature_vectors.parquet",
    out: str = "data/processed/candidate_scores.parquet",
    weights: str = "configs/scoring_weights_common_v4.yaml",
):
    ...

@app.command()
def compute_persistence(
    scores: str = "data/processed/candidate_scores.parquet",
    clusters: str = "data/processed/orb_clusters.parquet",
    pivots: str = "data/processed/cluster_pivots.parquet",
    out: str = "data/processed/persistence_metrics.csv",
):
    ...

@app.command()
def run_evaluation(
    scores: str = "data/processed/candidate_scores.parquet",
    features: str = "data/processed/feature_vectors.parquet",
    validation_labels: str = "data/validation/manual_labels.csv",
    out_dir: str = "data/reports",
):
    ...
```

### 실행 순서

```bash
orbhunt build-positive-set
orbhunt build-clusters
orbhunt extract-pivots
orbhunt build-censys-queries
orbhunt collect-candidates
orbhunt extract-features
orbhunt score-candidates
orbhunt compute-persistence
orbhunt run-evaluation
orbhunt export-redacted
```

🟢 v3의 재현 명령도 `build-positive-set`, `enrich-positive-censys`, `collect-candidates`, `run-stage1-stage2` 형태였으므로, v4 CLI는 기존 흐름을 분해해 cluster/pivot/evaluation 단계를 추가하는 방향입니다. 

---

# 5. 산출물 파일 설계

| 단계       | 파일                                  | 설명                            |
| -------- | ----------------------------------- | ----------------------------- |
| Stage 1  | `source_registry.parquet`           | CTI source metadata           |
| Stage 2  | `raw_indicators.parquet`            | 추출 직후 raw IoC                 |
| Stage 3  | `positive_set.parquet`              | 정규화·검증 완료 positive set        |
| Stage 3  | `positive_set_excluded.parquet`     | 제외 감사 로그                      |
| Stage 4  | `orb_clusters.parquet`              | ORB/campaign evidence cluster |
| Stage 4  | `positive_set_with_cluster.parquet` | cluster ID가 붙은 positive set   |
| Stage 5  | `cluster_pivots.parquet`            | cluster별 non-IP pivot         |
| Stage 6  | `censys_queries_v4.csv`             | query log                     |
| Stage 7  | `candidate_observations.parquet`    | Censys 후보 observation         |
| Stage 8  | `feature_vectors.parquet`           | feature vector                |
| Stage 9  | `stage1_excluded.parquet`           | 필터 제외 후보                      |
| Stage 10 | `candidate_scores.parquet`          | 공통 matrix 점수                  |
| Stage 11 | `persistence_metrics.csv`           | cluster별 잔존성 지표               |
| Stage 12 | `cross_cluster_overlap.csv`         | cluster 중복 후보                 |
| Stage 13 | `baseline_comparison.csv`           | baseline 비교                   |
| Stage 14 | `ablation_results.csv`              | ablation 결과                   |
| Stage 15 | `sensitivity_results.csv`           | sensitivity 결과                |
| Stage 16 | `manual_review_sample.csv`          | 수동 검증 샘플                      |
| Stage 17 | `redacted_candidate_scores.csv`     | 논문 공개용 결과                     |

---

# 6. 구현 우선순위

## MVP 1: 논문 실험 최소 구현

🟢 먼저 이 7개만 구현하세요.

```text
1. build-positive-set
2. build-clusters
3. extract-pivots
4. build-censys-queries
5. collect-candidates
6. extract-features + score-candidates
7. compute-persistence
```

🟡 이 단계까지는 “파이프라인 구현”입니다. 논문 실험으로는 아직 부족합니다.

## MVP 2: 논문 검증 최소 구현

🟢 그다음 이 4개가 필요합니다.

```text
1. run-baselines
2. run-ablation
3. run-sensitivity
4. sample-manual-review + precision@k
```

🔴 이 검증 파트가 없으면 v4는 여전히 “Censys query 자동화 + 휴리스틱 scoring”으로 보일 가능성이 큽니다.

---

# 7. 테스트 설계

```text
tests/
  test_refang.py
  test_indicator_classification.py
  test_reserved_ip_exclusion.py
  test_cluster_builder.py
  test_pivot_extractor.py
  test_query_builder.py
  test_feature_extraction.py
  test_scoring.py
  test_persistence_metrics.py
  test_redaction.py
```

### 핵심 테스트 예시

```python
def test_cluster_key_uses_campaign_before_source():
    ...

def test_cert_pivot_gets_very_strong_strength():
    ...

def test_registered_domain_pivot_is_not_created_for_public_suffix():
    ...

def test_common_scoring_same_features_same_score_across_clusters():
    ...

def test_redacted_export_removes_raw_ip():
    ...
```

🟢 특히 `test_common_scoring_same_features_same_score_across_clusters`는 v4 논문의 핵심 전제입니다. 같은 feature면 ORB/campaign이 달라도 같은 점수가 나와야 비교가 가능합니다.

---

# 8. 냉정한 구현 리스크

| 리스크                         | 심각도 | 코드 차원의 대응                                       |
| --------------------------- | --: | ----------------------------------------------- |
| 🔴 Censys field mismatch    |  높음 | query template을 YAML로 분리하고 query failure log 저장 |
| 🔴 비-IP pivot 부족            |  높음 | cluster_pivot_summary에서 pivot coverage 보고       |
| 🔴 scoring 임의성              |  높음 | ablation/sensitivity 자동화                        |
| 🔴 benign SOHO 오탐           |  높음 | benign baseline과 negative feature 필수            |
| 🟡 source_id 기준 cluster 부정확 |  중간 | cluster resolver와 source_aliases.csv 도입         |
| 🟡 domain-heavy cluster 편향  |  중간 | pivot type별 후보 수와 score contribution 보고         |
| 🟡 privacy risk             |  높음 | redacted export만 논문 표에 사용                       |
| 🟡 Censys API 비용·rate limit |  중간 | query cache, batch, dry-run mode 구현             |

---

# 9. 최종 코드 흐름 요약

```python
def run_orbhunt_v4(config_dir: str) -> None:
    cfg = load_pipeline_config(config_dir)

    sources = load_source_registry(cfg.sources)
    raw = extract_all_sources(sources)
    positive, excluded = normalize_validate_deduplicate(raw, cfg.labeling_policy)

    clusters, positive_clustered = build_orb_clusters(positive, cfg.cluster_policy)
    pivots = extract_cluster_pivots(positive_clustered)

    queries = build_censys_queries(pivots, cfg.query_templates)
    candidates = collect_candidates(queries, cfg.censys)

    features = build_feature_vectors(candidates, pivots, clusters, cfg.feature_context)
    stage1_survivors, stage1_excluded = apply_stage1_filter(features)

    scores = score_all(stage1_survivors, cfg.scoring_weights)
    persistence = compute_persistence_metrics(scores, clusters, pivots, now=cfg.run_time)
    overlap = compute_cross_cluster_overlap(candidates)

    baseline_results = run_baselines(cfg, positive_clustered, pivots)
    ablation_results = run_ablation(stage1_survivors, cfg.scoring_weights)
    sensitivity_results = run_sensitivity(stage1_survivors, cfg.scoring_weights)

    export_redacted(scores, candidates, persistence)
```

🟢 이 흐름이 v4 논문 주제와 가장 잘 맞습니다.
🟡 단, 실제 논문에서는 `collect_candidates` 결과보다 `run_baselines`, `run_ablation`, `run_sensitivity`, `manual_review` 결과가 더 중요합니다. 파이프라인만 완성하면 실무 도구이고, 검증까지 해야 논문입니다.

---

## 플래그 / 후속 질문

🟡 **플래그:** 이 설계는 ORB 확정 탐지 코드가 아니라 ORB/campaign별 후보 우선순위화 코드입니다.
🟡 **플래그:** Censys query 필드명은 계정/Platform 버전에 따라 달라질 수 있으므로 `query_templates_v4.yaml`로 추상화해야 합니다.
🟡 **플래그:** 공통 scoring matrix는 반드시 ablation과 sensitivity analysis로 검증해야 합니다.
🟡 **플래그:** `source_id + source_name` cluster는 실제 ORB 단위가 아니라 evidence cluster입니다.
🟢 **후속 질문:** 다음 단계에서는 위 설계도를 실제 파일로 만들 수 있도록 `pyproject.toml`, `models.py`, `cli.py`, `scoring_weights_common_v4.yaml`부터 뼈대 코드를 작성하는 것이 좋습니다.
