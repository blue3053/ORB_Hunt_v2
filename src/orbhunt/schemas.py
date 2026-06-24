from datetime import datetime, timezone
from typing import Optional, Union, Dict, Any
from pydantic import BaseModel, Field, field_validator, model_serializer, ConfigDict
from dateutil import parser as date_parser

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

    # Custom model-level serializer to force UTC ISO 8601 formatting for all datetimes
    @model_serializer(mode="wrap")
    def serialize_utc_datetimes(self, handler) -> Dict[str, Any]:
        data = handler(self)
        for k, v in data.items():
            if isinstance(v, datetime):
                data[k] = v.strftime("%Y-%m-%dT%H:%M:%SZ")
            elif isinstance(self.__dict__.get(k), datetime):
                # in case the handler converted it to string already, ensure Z suffix
                dt_val = self.__dict__.get(k)
                if dt_val:
                    data[k] = dt_val.strftime("%Y-%m-%dT%H:%M:%SZ")
        return data

class RawIndicator(UTCBaseModel):
    source_id: str
    source_name: str
    campaign: Optional[str] = None
    original_reference: Optional[str] = None
    indicator_type: str  # e.g., ip, ip:port, domain
    indicator_value: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    publication_date: Optional[datetime] = None
    collection_date: Optional[datetime] = None
    confidence: Optional[Union[float, str]] = None
    raw_context: Optional[Union[str, Dict[str, Any]]] = None
    license_or_terms: Optional[str] = None
    raw_ip_publishable: bool = False
    notes: Optional[str] = None
    
    # Provenance fields
    provenance_pipeline_execution_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance_input_file_hashes: Optional[str] = ""

    @field_validator("first_seen", "last_seen", "publication_date", "collection_date", "provenance_pipeline_execution_time", mode="before")
    @classmethod
    def validate_utc_datetime(cls, v):
        return parse_utc_datetime(v)

class PositiveLabel(UTCBaseModel):
    dataset_id: Optional[str] = None
    dataset_role: Optional[str] = None
    lookback_window_years: Optional[str] = None
    evaluation_as_of: Optional[str] = None
    dataset_notes: Optional[str] = None
    indicator_id: str
    entity_key: str  # ip:port:protocol
    entity_type: str  # ip or ip_port
    ip: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    label_tier: str  # orb_confirmed, edge_relay_or_proxy_abuse, botnet_c2_or_iot_c2, candidate_seed_only, exclude
    label_reason: str
    confidence_score: float
    orb_specificity: Union[float, str]
    evidence_level: str
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    sources: str  # comma-separated list of source names
    source_count: int
    publish_raw_allowed: bool
    training_weight: float
    
    # Provenance fields
    provenance_pipeline_execution_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance_input_file_hashes: Optional[str] = ""

    @field_validator("first_seen", "last_seen", "provenance_pipeline_execution_time", mode="before")
    @classmethod
    def validate_utc_datetime(cls, v):
        return parse_utc_datetime(v)

class CensysObservation(UTCBaseModel):
    dataset_id: Optional[str] = None
    dataset_role: Optional[str] = None
    lookback_window_years: Optional[str] = None
    evaluation_as_of: Optional[str] = None
    dataset_notes: Optional[str] = None
    entity_key: str
    ip: str
    port: int
    protocol: str
    lookup_time: datetime
    observation_time: datetime
    matched_time_window: bool
    censys_snapshot_id: Optional[str] = None
    raw_response_path: Optional[str] = None
    match_type: Optional[str] = None
    service_name: Optional[str] = None
    transport: Optional[str] = None
    banner: Optional[str] = None
    http_title: Optional[str] = None
    tls_jarm: Optional[str] = None
    tls_cert_fingerprint_sha256: Optional[str] = None
    tls_cert_not_before: Optional[datetime] = None
    tls_cert_not_after: Optional[datetime] = None
    tls_cert_validity_days: Optional[float] = None
    tls_cert_validity_le_30d: Optional[bool] = None
    tls_cert_validity_le_90d: Optional[bool] = None
    tls_cert_expired_at_observation_time: Optional[bool] = None
    tls_cert_not_yet_valid_at_observation_time: Optional[bool] = None
    tls_cert_self_signed: Optional[bool] = None
    tls_cert_subject: Optional[str] = None
    tls_cert_issuer: Optional[str] = None
    asn: Optional[int] = None
    as_name: Optional[str] = None
    country: Optional[str] = None
    location: Optional[str] = None
    labels: Optional[str] = None  # comma-separated
    parsed_ok: bool = True
    parse_errors: Optional[str] = None

    # Provenance fields
    provenance_pipeline_execution_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance_input_file_hashes: Optional[str] = ""

    @field_validator("lookup_time", "observation_time", "tls_cert_not_before", "tls_cert_not_after", "provenance_pipeline_execution_time", mode="before")
    @classmethod
    def validate_utc_datetime(cls, v):
        return parse_utc_datetime(v)

class FeatureVector(UTCBaseModel):
    dataset_id: Optional[str] = None
    dataset_role: Optional[str] = None
    lookback_window_years: Optional[str] = None
    evaluation_as_of: Optional[str] = None
    dataset_notes: Optional[str] = None
    entity_key: str
    ip: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    feature_time: datetime
    label: Optional[str] = None
    label_tier: Optional[str] = None
    training_weight: Optional[float] = 1.0
    source_count: Optional[int] = 0
    asn: Optional[int] = None
    as_name: Optional[str] = None
    country: Optional[str] = None
    is_residential_or_broadband_asn: bool = False
    is_cloud_or_cdn_asn: bool = False
    is_tor_exit: bool = False
    is_known_vpn: bool = False
    has_router_banner: bool = False
    has_vpn_banner: bool = False
    has_iot_banner: bool = False
    has_proxy_banner: bool = False
    has_eol_device_hint: bool = False
    has_high_port_tls: bool = False
    tls_jarm: Optional[str] = None
    jarm_seen_in_positive: bool = False
    cert_validity_days: Optional[float] = None
    cert_validity_le_30d: bool = False
    cert_validity_le_90d: bool = False
    cert_expired_at_observation_time: bool = False
    cert_not_yet_valid_at_observation_time: bool = False
    cert_self_signed: bool = False
    cert_reused_across_asns: bool = False
    cert_seen_in_positive: bool = False
    banner_similarity_to_positive: Optional[float] = 0.0
    same_asn_as_positive: bool = False
    same_jarm_as_positive: bool = False
    same_cert_as_positive: bool = False
    reobserved_within_15d: bool = False
    stage1_removed: bool = False
    stage1_reason: Optional[str] = None
    stage2_score: float = 0.0
    stage2_score_breakdown: str = "{}"  # JSON string
    raw_publishable: bool = False

    # Provenance fields
    provenance_pipeline_execution_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provenance_input_file_hashes: Optional[str] = ""

    @field_validator("feature_time", "provenance_pipeline_execution_time", mode="before")
    @classmethod
    def validate_utc_datetime(cls, v):
        return parse_utc_datetime(v)
