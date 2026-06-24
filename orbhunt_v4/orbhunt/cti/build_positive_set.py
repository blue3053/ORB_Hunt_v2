import os
import json
import yaml
from pathlib import Path
import pandas as pd
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Optional

from orbhunt.schemas.enums import EntityType
from orbhunt.schemas.models import RawIndicator, PositiveIndicator
from orbhunt.cti.source_registry import load_source_registry
from orbhunt.cti.ioc_extractors import extract_from_source, extract_embedded_domains_from_notes
from orbhunt.cti.normalizers import classify_entity, normalize_domain, parse_ip_port
from orbhunt.cti.validators import is_public_routable_ip, exclusion_reason
from orbhunt.cti.deduplicate import deduplicate_positive_set

PRIMARY_KEYWORDS = [
    "orb", "covert relay network", "operational relay", "operational relay network",
    "compromised edge-device relay", "proxy botnet", "backconnect"
]

ROUTER_IOT_KEYWORDS = [
    "router", "dvr", "nvr", "camera", "webcam", "netgear", "linksys", "mikrotik", 
    "d-link", "tp-link", "asus", "synology", "qnap", "embedded", "realtek", "busybox",
    "gpon", "huawei", "cisco", "fortinet", "sophos", "sonicwall", "vpn", "openwrt"
]

CLOUD_CDN_KEYWORDS = [
    "aws", "amazon", "google", "microsoft", "azure", "cloudflare", "fastly", 
    "digitalocean", "linode", "vultr", "hetzner", "ovh", "hosting", "server", "cdn",
    "datacenter", "leaseweb", "choopa", "m247", "servers"
]

RESIDENTIAL_KEYWORDS = [
    "telecom", "broadband", "residential", "charter", "comcast", "verizon", "at&t", 
    "orange", "comunicaciones", "isp", "home", "fiber", "adsl", "dial", "pool", "dynamic"
]

def assign_label_tier(
    raw: RawIndicator,
    source_meta: Dict[str, Any],
    policy: Dict[str, Any],
    corroboration_sources: List[str]
) -> Tuple[str, str, float, Optional[str]]:
    """
    Returns label_tier, evidence_level, confidence_score, and exclude_reason.
    """
    notes = (raw.raw_context or "").lower()
    source_count = len(corroboration_sources)
    conf_default = float(source_meta.get("confidence_default", 1.0))
    source_type = source_meta.get("source_type", "")
    
    # 1. Determine entity type
    entity_type = classify_entity(raw.raw_value)
    
    # Check IP exclusion if IP
    ip_val = None
    fqdn_val = None
    if entity_type in (EntityType.IP, EntityType.IP_PORT):
        ip_val, _, _ = parse_ip_port(raw.raw_value)
    elif entity_type in (EntityType.FQDN, EntityType.REGISTERED_DOMAIN):
        fqdn_val = raw.raw_value
        
    reason = exclusion_reason(ip_val, fqdn_val)
    if reason:
        return "exclude", "excluded_noise", 0.0, f"Exclusion: {reason}"

    # General labeling rules
    if entity_type == EntityType.FQDN and "http" not in notes:
        # Domain only indicator check
        pass
        
    # Check keyword rules
    has_primary_keyword = any(kw in notes for kw in PRIMARY_KEYWORDS)
    is_primary_source = source_type == "report" or "report" in str(source_meta.get("notes", "")).lower()

    label_tier = "candidate_seed_only"
    evidence_level = "weak_or_context_only"
    
    if is_primary_source and has_primary_keyword:
        label_tier = "orb_confirmed"
        evidence_level = "primary_report_explicit_orb"
    elif is_primary_source and any(kw in notes for kw in ROUTER_IOT_KEYWORDS):
        label_tier = "orb_confirmed"
        evidence_level = "primary_report_edge_relay"
    elif entity_type in (EntityType.CERT_SHA256, EntityType.JARM) and is_primary_source:
        label_tier = "orb_confirmed"
        evidence_level = "reported_cert_or_jarm_pivot"
    elif source_count >= 2 and any(kw in notes for kw in ROUTER_IOT_KEYWORDS):
        label_tier = "edge_relay_or_proxy_abuse"
        evidence_level = "multi_source_c2_plus_orb_features"
    elif source_meta.get("source_id") in ("shadowserver", "cert", "sinkhole") and any(kw in notes for kw in ROUTER_IOT_KEYWORDS):
        label_tier = "botnet_c2_or_iot_c2"
        evidence_level = "cert_sinkhole_or_partner_confirmed"
    elif source_count == 1:
        label_tier = "candidate_seed_only"
        evidence_level = "single_source_c2"
        
    confidence_score = conf_default * 100.0
    if source_count >= 2:
        confidence_score = min(100.0, confidence_score + 15.0)
        
    return label_tier, evidence_level, confidence_score, None

def run_build_positive_set(
    sources_path: Path,
    raw_dir: Path,
    out_parquet: Path,
    excluded_out_csv: Path,
    policy_path: Path,
    source_id_filter: Optional[str] = None
) -> Dict[str, Any]:
    """Compile and process raw CTI into a clean positive set."""
    # 1. Load source metadata
    sources_df = load_source_registry(str(sources_path))
    sources = sources_df.to_dict(orient="records")

    if source_id_filter:
        sources = [s for s in sources if s["source_id"] == source_id_filter]
        if not sources:
            raise ValueError(f"Specified source_id={source_id_filter} not found in registry.")

    with open(policy_path, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)

    all_raw_indicators: List[RawIndicator] = []
    for src in sources:
        try:
            raw_iocs = extract_from_source(src, raw_dir)
            all_raw_indicators.extend(raw_iocs)
        except Exception as e:
            print(f"[-] Warning: Failed to extract indicators for {src['source_id']}: {e}")

    # Corroboration mapping: value -> list of source_names
    corroboration_map: Dict[str, List[str]] = {}
    for raw in all_raw_indicators:
        corroboration_map.setdefault(raw.raw_value.lower(), []).append(raw.source_name)

    positive_indicators: List[PositiveIndicator] = []
    excluded_indicators: List[Dict[str, Any]] = []

    for idx, raw in enumerate(all_raw_indicators):
        entity_type = classify_entity(raw.raw_value)
        if entity_type == EntityType.UNKNOWN:
            # Skip / exclude
            excluded_indicators.append({
                "indicator_id": f"ind_{idx:05d}",
                "raw_value": raw.raw_value,
                "exclude_reason": "Exclusion: Unknown entity type",
                "source_id": raw.source_id,
                "source_name": raw.source_name
            })
            continue

        src_meta = next((s for s in sources if s["source_id"] == raw.source_id), {})
        
        sources_for_value = list(set(corroboration_map.get(raw.raw_value.lower(), [])))
        
        tier, level, conf, exc_reason = assign_label_tier(raw, src_meta, policy, sources_for_value)
        
        # Build normalized positive indicator fields
        ip = None
        port = None
        protocol = None
        fqdn = None
        registered_domain = None
        domain_pattern = None
        cert_sha256 = None
        jarm = None
        
        if entity_type == EntityType.IP:
            ip, port, protocol = parse_ip_port(raw.raw_value)
        elif entity_type == EntityType.IP_PORT:
            ip, port, protocol = parse_ip_port(raw.raw_value)
        elif entity_type == EntityType.FQDN:
            fqdn, registered_domain, domain_pattern = normalize_domain(raw.raw_value)
        elif entity_type == EntityType.CERT_SHA256:
            cert_sha256 = raw.raw_value.replace("cert_sha256:", "")
        elif entity_type == EntityType.JARM:
            jarm = raw.raw_value.replace("jarm:", "")

        entity_key = raw.raw_value.lower()
        if entity_type == EntityType.IP_PORT and ip and port:
            entity_key = f"{ip}:{port}:{protocol or 'tcp'}"

        indicator_id = f"ind_{idx:05d}"
        
        pos = PositiveIndicator(
            indicator_id=indicator_id,
            entity_type=entity_type,
            entity_key=entity_key,
            ip=ip,
            port=port,
            protocol=protocol,
            fqdn=fqdn,
            registered_domain=registered_domain,
            domain_pattern=domain_pattern,
            cert_sha256=cert_sha256,
            jarm=jarm,
            source_id=raw.source_id,
            source_name=raw.source_name,
            campaign_name=src_meta.get("campaign_name"),
            publication_date=raw.publication_date,
            first_seen=raw.publication_date,  # default fallback if first_seen is absent
            last_seen=raw.publication_date,
            label_tier=tier,
            evidence_level=level,
            confidence_score=conf,
            queryable_in_censys=entity_type in (EntityType.CERT_SHA256, EntityType.JARM, EntityType.FQDN, EntityType.REGISTERED_DOMAIN),
            exclude_reason=exc_reason,
            raw_publishable=src_meta.get("confidence", "medium") == "high",
            notes=raw.raw_context
        )

        if tier == "exclude" or exc_reason:
            excluded_indicators.append(pos.model_dump())
        else:
            positive_indicators.append(pos)

    # 4. Deduplicate overlap across feeds
    deduplicated = deduplicate_positive_set(positive_indicators)

    # Export positive set
    df_pos = pd.DataFrame([d.model_dump() for d in deduplicated])
    out_parquet.parent.mkdir(parents=True, exist_ok=True)
    if not df_pos.empty:
        df_pos.to_parquet(out_parquet, index=False, engine="pyarrow")
    else:
        # Create empty dataframe with structure
        empty_df = pd.DataFrame(columns=[
            "indicator_id", "entity_type", "entity_key", "ip", "port", "protocol",
            "fqdn", "registered_domain", "domain_pattern", "cert_sha256", "jarm",
            "source_id", "source_name", "campaign_name", "publication_date",
            "first_seen", "last_seen", "label_tier", "evidence_level",
            "confidence_score", "queryable_in_censys", "exclude_reason",
            "raw_publishable", "notes"
        ])
        empty_df.to_parquet(out_parquet, index=False, engine="pyarrow")

    # Export excluded indicators for audit log
    df_ex = pd.DataFrame(excluded_indicators)
    excluded_out_csv.parent.mkdir(parents=True, exist_ok=True)
    df_ex.to_csv(excluded_out_csv, index=False)

    stats = {
        "sources": len(sources),
        "raw": len(all_raw_indicators),
        "positive": len(deduplicated),
        "excluded": len(excluded_indicators)
    }
    
    return stats
