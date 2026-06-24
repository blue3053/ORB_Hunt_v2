from datetime import datetime, timezone
import hashlib
from typing import Dict, Any, Optional
import pandas as pd
from orbhunt.schemas import parse_utc_datetime
from orbhunt.cti.ioc_extractors import extract_indicator_details

def format_utc_iso(dt: Optional[datetime]) -> str:
    if not dt:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

def normalize_indicator(raw_indicator: Dict[str, Any]) -> Dict[str, Any]:
    """
    Standardizes a raw CTI indicator record.
    Parses and enforces UTC formatting, lowercase protocols, integer ports,
    and constructs entity keys according to the project deduplication rules.
    """
    # 1. Extract values
    raw_val = str(raw_indicator.get("indicator") or raw_indicator.get("indicator_value") or raw_indicator.get("value") or raw_indicator.get("ip") or "").strip()
    
    # Run extractor details
    ind_type, clean_val, parsed_port, parsed_proto = extract_indicator_details(raw_val)

    # Allow column overrides
    col_port = raw_indicator.get("port")
    if col_port is not None:
        try:
            parsed_port = int(col_port)
            if ind_type == "ip":
                ind_type = "ip:port"
        except ValueError:
            pass

    col_proto = raw_indicator.get("protocol") or raw_indicator.get("proto")
    if col_proto:
        parsed_proto = str(col_proto).strip().lower()

    # Determine canonical fields
    ip = ""
    port = parsed_port
    protocol = parsed_proto or ""
    domain = ""
    url = str(raw_indicator.get("url") or "").strip()
    cert_fp = ""
    jarm = ""

    if ind_type == "ip":
        ip = clean_val
    elif ind_type == "ip:port":
        ip = clean_val
    elif ind_type == "domain":
        domain = clean_val
    elif ind_type == "jarm":
        jarm = clean_val
    elif ind_type == "cert_fingerprint_sha256":
        cert_fp = clean_val

    # Construct canonical entity key according to deduplication rules
    # IP-only: ip
    # IP:port: ip:port/protocol
    # Cert: cert_sha256:<fingerprint>
    # JARM: jarm:<hash>
    # Domain: domain:<domain>
    if ind_type == "ip":
        entity_key = ip
        entity_type = "ip"
    elif ind_type == "ip:port":
        entity_key = f"{ip}:{port}/{protocol}"
        entity_type = "ip_port"
    elif ind_type == "cert_fingerprint_sha256":
        entity_key = f"cert_sha256:{cert_fp}"
        entity_type = "cert"
    elif ind_type == "jarm":
        entity_key = f"jarm:{jarm}"
        entity_type = "jarm"
    elif ind_type == "domain":
        entity_key = f"domain:{domain}"
        entity_type = "domain"
    else:
        entity_key = clean_val
        entity_type = "unknown"

    # Enforce UTC timezone for dates
    first_seen_dt = parse_utc_datetime(raw_indicator.get("first_seen") or raw_indicator.get("timestamp") or raw_indicator.get("detected_at"))
    last_seen_dt = parse_utc_datetime(raw_indicator.get("last_seen") or raw_indicator.get("updated_at"))
    pub_date_dt = parse_utc_datetime(raw_indicator.get("publication_date") or raw_indicator.get("published_at") or raw_indicator.get("date"))
    coll_date_dt = parse_utc_datetime(raw_indicator.get("collection_date")) or datetime.now(timezone.utc)

    # Date defaults
    if not first_seen_dt and pub_date_dt:
        first_seen_dt = pub_date_dt
    if not last_seen_dt and first_seen_dt:
        last_seen_dt = first_seen_dt

    first_seen = format_utc_iso(first_seen_dt)
    last_seen = format_utc_iso(last_seen_dt)
    pub_date = format_utc_iso(pub_date_dt)
    coll_date = format_utc_iso(coll_date_dt)

    # Audit warnings
    warning = ""
    if first_seen_dt and last_seen_dt and first_seen_dt > last_seen_dt:
        warning = "Conflicting dates: first_seen is after last_seen"
    if ind_type == "ip:port" and (not port or not (1 <= port <= 65535)):
        warning = "Invalid port range"

    source_id = str(raw_indicator.get("source_id") or "").strip()
    source_name = str(raw_indicator.get("source_name") or "").strip()
    campaign = str(raw_indicator.get("campaign") or "").strip()
    ref = str(raw_indicator.get("original_reference") or raw_indicator.get("reference") or "").strip()
    notes = str(raw_indicator.get("notes") or raw_indicator.get("description") or "").strip()

    # Default victim IP publishable is false (defensive research design)
    raw_publishable = False
    pub_val = raw_indicator.get("raw_publishable") or raw_indicator.get("raw_ip_publishable")
    if pub_val is not None:
        if str(pub_val).lower() in ("true", "1", "yes"):
            raw_publishable = True

    # Compute a unique indicator ID
    md5_hash = hashlib.md5(f"{entity_key}_{source_id}".encode("utf-8")).hexdigest()[:12]
    ind_id = f"ind_{md5_hash}"

    return {
        "indicator_id": ind_id,
        "indicator_type": ind_type,
        "indicator_value": clean_val,
        "entity_key": entity_key,
        "entity_type": entity_type,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "domain": domain,
        "url": url,
        "cert_fingerprint_sha256": cert_fp,
        "jarm": jarm,
        "source_id": source_id,
        "source_name": source_name,
        "campaign": campaign,
        "original_reference": ref,
        "publication_date": pub_date,
        "collection_date": coll_date,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "label_tier": "exclude",  # Default initialized
        "evidence_level": "excluded_noise",
        "label_reason": "Initialized",
        "confidence_score": 0.0,
        "confidence": raw_indicator.get("confidence") or raw_indicator.get("confidence_default"),
        "source_count": 1,
        "sources": source_name,
        "orb_specificity": 0.0,
        "training_weight": 0.0,
        "raw_publishable": raw_publishable,
        "raw_ip_publishable": raw_publishable,
        "license_or_terms": raw_indicator.get("license_or_terms"),
        "redaction_required": not raw_publishable,
        "warning": warning,
        "notes": notes
    }

def normalize_row_to_indicator(
    row: Dict[str, Any],
    source_id: str,
    source_name: str,
    default_license: Optional[str] = None,
    default_publishable: bool = False,
    input_file_hash: str = ""
):
    """
    Backward-compatibility wrapper. Converts raw indicator rows to RawIndicator objects.
    """
    raw = dict(row)
    raw["source_id"] = source_id
    raw["source_name"] = source_name
    raw["license_or_terms"] = default_license
    raw["raw_publishable"] = default_publishable
    raw["collection_date"] = datetime.now(timezone.utc)
    
    norm = normalize_indicator(raw)
    norm["provenance_input_file_hashes"] = input_file_hash
    
    from orbhunt.schemas import RawIndicator
    return RawIndicator(**norm)

