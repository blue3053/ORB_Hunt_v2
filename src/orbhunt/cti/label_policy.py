import re
from datetime import datetime
from typing import Dict, Any, List, Optional
from orbhunt.schemas import parse_utc_datetime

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

def compute_training_weight(label_tier: str, confidence: float, source_count: int, recency_days: float) -> float:
    """
    Calculates training weight based on tier, confidence, source overlap, and recency (days).
    """
    if label_tier == "exclude":
        return 0.0

    # 1. Tier coefficient
    tier_coefs = {
        "orb_confirmed": 1.0,
        "edge_relay_or_proxy_abuse": 0.8,
        "botnet_c2_or_iot_c2": 0.6,
        "candidate_seed_only": 0.3
    }
    tier_coef = tier_coefs.get(label_tier, 0.1)

    # 2. Confidence coefficient (ensure 0 to 1 range)
    conf_coef = confidence
    if conf_coef > 1.0:
        conf_coef = conf_coef / 100.0
    conf_coef = max(0.0, min(1.0, conf_coef))

    # 3. Source overlap coefficient
    source_coef = min(1.5, 1.0 + 0.25 * (source_count - 1))

    # 4. Recency decay coefficient (linear decay over 365 days)
    recency_coef = max(0.2, 1.0 - (max(0.0, recency_days) / 365.0))

    return round(tier_coef * conf_coef * source_coef * recency_coef, 4)

def assign_label_tier(
    indicator: Dict[str, Any],
    source_metadata: Dict[str, Any],
    corroboration_context: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Evaluates evidence guidelines to assign label_tier and evidence_level.
    Modifies and returns the indicator dictionary.
    """
    # Initialize classification fields
    label_tier = "exclude"
    evidence_level = "excluded_noise"
    reason = ""
    orb_specificity = 0.0

    notes = str(indicator.get("notes") or "").lower()
    entity_type = indicator.get("entity_type")
    
    # Extract corroboration details
    all_sources = corroboration_context.get("sources", [indicator.get("source_name")])
    source_count = len(all_sources)
    sources_str = ", ".join(all_sources)
    
    # 1. Check Exclusion Rules
    is_excluded = False
    
    if entity_type == "domain" and not indicator.get("url"):
        is_excluded = True
        reason = "Exclusion: Domain-only indicator without passive DNS or time-bounded resolution"
    
    if not indicator.get("first_seen") and not indicator.get("last_seen"):
        is_excluded = True
        reason = "Exclusion: Stale IP without first_seen or last_seen timestamps"

    conf_default = source_metadata.get("confidence_default", 1.0)
    if source_count == 1 and conf_default < 0.6:
        is_excluded = True
        reason = f"Exclusion: Low confidence single-source entry (conf = {conf_default})"

    # Check for residential or cloud names if present in notes or context
    notes_lower = notes.lower()
    is_residential_only = any(kw in notes_lower for kw in RESIDENTIAL_KEYWORDS) and not any(kw in notes_lower for kw in PRIMARY_KEYWORDS + ROUTER_IOT_KEYWORDS)
    if is_residential_only:
        is_excluded = True
        reason = "Exclusion: Plain residential ASN context without malicious evidence"

    is_cloud_only = any(kw in notes_lower for kw in CLOUD_CDN_KEYWORDS) and not any(kw in notes_lower for kw in PRIMARY_KEYWORDS)
    if is_cloud_only:
        is_excluded = True
        reason = "Exclusion: Plain Tor/CDN/VPN/cloud nodes without malicious evidence"

    if is_excluded:
        indicator["label_tier"] = "exclude"
        indicator["evidence_level"] = "excluded_noise"
        indicator["label_reason"] = reason
        indicator["orb_specificity"] = 0.0
        indicator["training_weight"] = 0.0
        return indicator

    # 2. Check Positive Adoption Rules
    has_primary_keyword = any(kw in notes for kw in PRIMARY_KEYWORDS)
    is_primary_source = source_metadata.get("source_type") == "report" or "report" in str(source_metadata.get("notes", "")).lower()

    # Rule A: Primary source explicitly describes ORB
    if is_primary_source and has_primary_keyword:
        label_tier = "orb_confirmed"
        evidence_level = "primary_report_explicit_orb"
        reason = "Rule A: Primary report explicitly describes infrastructure as ORB covert network"
        orb_specificity = 1.0

    # Rule B: Primary source describes edge relay
    elif is_primary_source and any(kw in notes for kw in ROUTER_IOT_KEYWORDS):
        label_tier = "orb_confirmed"
        evidence_level = "primary_report_edge_relay"
        reason = "Rule B: Primary report identifies compromised edge-device relay infrastructure"
        orb_specificity = 0.9

    # Rule C: Derived from exact cert/JARM pivot
    elif entity_type in ("cert", "jarm") and is_primary_source:
        label_tier = "orb_confirmed"
        evidence_level = "reported_cert_or_jarm_pivot"
        reason = "Rule C: Derived from exact certificate or JARM signature reported by primary source"
        orb_specificity = 0.95

    # Rule D: Multi-source overlap with ORB features
    elif source_count >= 2 and any(kw in notes for kw in ROUTER_IOT_KEYWORDS):
        label_tier = "edge_relay_or_proxy_abuse"
        evidence_level = "multi_source_c2_plus_orb_features"
        reason = f"Rule D: Indicator observed across {source_count} feeds with SOHO/router features"
        orb_specificity = 0.8

    # Rule E: Trusted partner confirmed SOHO/router
    elif source_metadata.get("source_id") in ("shadowserver", "cert", "sinkhole") and any(kw in notes for kw in ROUTER_IOT_KEYWORDS):
        label_tier = "botnet_c2_or_iot_c2"
        evidence_level = "cert_sinkhole_or_partner_confirmed"
        reason = "Rule E: Trusted partner feed identifies infected SOHO/IoT infrastructure"
        orb_specificity = 0.7

    # Rule F: Single source C2
    elif source_count == 1:
        label_tier = "candidate_seed_only"
        evidence_level = "single_source_c2"
        reason = "Rule F: Single source C2 entry without explicit ORB confirmation"
        orb_specificity = 0.4

    # Default fallback
    else:
        label_tier = "candidate_seed_only"
        evidence_level = "weak_or_context_only"
        reason = "Rule G: Context-only indicator, not meeting positive adoption requirements"
        orb_specificity = 0.2

    # Calculate confidence score
    confidence_score = conf_default * 100.0
    if source_count >= 2:
        confidence_score = min(100.0, confidence_score + 15.0)

    # Calculate Recency Days
    last_seen_str = indicator.get("last_seen")
    recency_days = 0.0
    if last_seen_str:
        try:
            last_seen_dt = parse_utc_datetime(last_seen_str)
            coll_dt = parse_utc_datetime(indicator.get("collection_date")) or datetime.now(timezone.utc)
            recency_days = max(0.0, (coll_dt - last_seen_dt).days)
        except Exception:
            pass

    # Calculate training weight
    weight = compute_training_weight(label_tier, confidence_score, source_count, recency_days)

    indicator["label_tier"] = label_tier
    indicator["evidence_level"] = evidence_level
    indicator["label_reason"] = reason
    indicator["confidence_score"] = confidence_score
    indicator["source_count"] = source_count
    indicator["sources"] = sources_str
    indicator["orb_specificity"] = orb_specificity
    indicator["training_weight"] = weight

    return indicator

class LabelPolicy:
    def __init__(self, config=None):
        self.config = config

    def evaluate_indicator(self, ind, observations=None, other_sources=None):
        """
        Backward-compatibility wrapper class method.
        """
        # Convert RawIndicator Pydantic object to dict
        ind_dict = ind.model_dump()
        
        # Build corroboration context
        sources = [ind.source_name]
        if other_sources:
            for s in other_sources:
                if s not in sources:
                    sources.append(s)
                    
        # In case observations are present and show SOHO/router banner
        notes = ind_dict.get("notes") or ""
        if observations:
            for obs in observations:
                if obs.banner:
                    notes = f"{notes} {obs.banner}"
                if obs.as_name:
                    notes = f"{notes} {obs.as_name}"
        ind_dict["notes"] = notes

        from orbhunt.cti.normalizers import normalize_indicator
        ind_dict = normalize_indicator(ind_dict)

        src_meta = {
            "source_id": ind.source_id,
            "source_name": ind.source_name,
            "source_type": "report" if ind.source_id == "lumen_2023" else "feed",
            "confidence_default": 0.9 if ind.source_id == "lumen_2023" else 0.8
        }
        
        labeled = assign_label_tier(ind_dict, src_meta, {"sources": sources})
        
        # Convert back to PositiveLabel object
        from orbhunt.schemas import PositiveLabel
        # We need to construct PositiveLabel fields correctly
        # In the old code, entity_key was ip:port:protocol or ip::protocol
        port_part = str(labeled["port"]) if labeled["port"] else ""
        entity_key = f"{labeled['ip']}:{port_part}:{labeled['protocol'] or 'tcp'}"
        
        return PositiveLabel(
            indicator_id=labeled["indicator_id"],
            entity_key=entity_key,
            entity_type=labeled["entity_type"],
            ip=labeled["ip"],
            port=labeled["port"],
            protocol=labeled["protocol"] or "tcp",
            label_tier=labeled["label_tier"],
            label_reason=labeled["label_reason"],
            confidence_score=labeled["confidence_score"],
            orb_specificity=labeled["orb_specificity"],
            evidence_level=labeled["evidence_level"],
            first_seen=parse_utc_datetime(labeled["first_seen"]) if labeled["first_seen"] else None,
            last_seen=parse_utc_datetime(labeled["last_seen"]) if labeled["last_seen"] else None,
            sources=labeled["sources"],
            source_count=labeled["source_count"],
            publish_raw_allowed=labeled["raw_publishable"],
            training_weight=labeled["training_weight"]
        )

