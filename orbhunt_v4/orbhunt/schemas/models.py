from datetime import datetime, timezone
from typing import Any, Optional, Dict, List
from dateutil import parser as date_parser
from pydantic import BaseModel, Field, field_validator, model_serializer, ConfigDict

from orbhunt.schemas.enums import EntityType, PivotType

def parse_utc_datetime(v: Any) -> Optional[datetime]:
    if v is None or (isinstance(v, float) and v != v):  # handle NaN
        return None
    if isinstance(v, datetime):
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v, tz=timezone.utc)
    
    # string parsing
    s = str(v).strip()
    if not s or s.lower() in ("none", "null", "nan", ""):
        return None
        
    try:
        dt = date_parser.parse(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt
    except Exception as e:
        raise ValueError(f"Could not parse '{s}' as UTC datetime: {e}")

class UTCBaseModel(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    @model_serializer(mode="wrap")
    def serialize_utc_datetimes(self, handler) -> Dict[str, Any]:
        data = handler(self)
        for k, v in data.items():
            if isinstance(v, datetime):
                data[k] = v.strftime("%Y-%m-%dT%H:%M:%SZ")
            elif isinstance(self.__dict__.get(k), datetime):
                dt_val = self.__dict__.get(k)
                if dt_val:
                    data[k] = dt_val.strftime("%Y-%m-%dT%H:%M:%SZ")
        return data

class RawIndicator(UTCBaseModel):
    source_id: str
    source_name: str
    raw_value: str
    raw_context: Optional[str] = None
    extracted_from: Optional[str] = None
    publication_date: Optional[datetime] = None

    @field_validator("publication_date", mode="before")
    @classmethod
    def validate_publication_date(cls, v):
        return parse_utc_datetime(v)

class PositiveIndicator(UTCBaseModel):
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

    @field_validator("publication_date", "first_seen", "last_seen", mode="before")
    @classmethod
    def validate_datetimes(cls, v):
        return parse_utc_datetime(v)

class OrbCluster(UTCBaseModel):
    orb_cluster_id: str
    orb_cluster_name: str
    source_id: str
    source_name: str
    campaign_name: Optional[str] = None
    cluster_type: str
    publication_date: Optional[datetime] = None
    queryable_pivot_count: int = 0
    indicator_count: int = 0

    @field_validator("publication_date", mode="before")
    @classmethod
    def validate_pub_date(cls, v):
        return parse_utc_datetime(v)

class ClusterPivot(UTCBaseModel):
    pivot_id: str
    orb_cluster_id: str
    pivot_type: PivotType
    pivot_value: str
    pivot_strength: str
    query_template_id: str
    queryable_in_censys: bool = True
    source_indicator_ids: List[str] = Field(default_factory=list)

class CensysCandidateObservation(UTCBaseModel):
    candidate_id: str
    orb_cluster_id: str
    pivot_id: str
    pivot_type: PivotType
    pivot_value: str

    ip: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    service_name: Optional[str] = None

    dns_names: List[str] = Field(default_factory=list)
    cert_sha256: Optional[str] = None
    jarm: Optional[str] = None
    favicon_hash: Optional[str] = None
    http_title: Optional[str] = None
    http_banner: Optional[str] = None

    asn: Optional[int] = None
    asn_name: Optional[str] = None
    country: Optional[str] = None
    observed_at: datetime

    @field_validator("observed_at", mode="before")
    @classmethod
    def validate_observed_at(cls, v):
        return parse_utc_datetime(v)

class FeatureVector(UTCBaseModel):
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

class CandidateScore(UTCBaseModel):
    candidate_id: str
    orb_cluster_id: str
    cluster_link_score: float
    orb_likeness_score: float
    persistence_score: float
    negative_score: float
    final_score: float
    priority_label: str
    matched_features: List[str]
