import pandas as pd
from datetime import datetime, timezone
from typing import List, Dict, Any, Set, Optional

from orbhunt.schemas.models import FeatureVector
from orbhunt.features.similarity import max_banner_similarity

class FeatureContext:
    def __init__(
        self,
        positive_banners: List[str] = None,
        cloud_asns: Set[int] = None,
        vpn_asns: Set[int] = None,
        tor_exits: Set[str] = None,
        reserved_ips: Set[str] = None,
        residential_asns: Set[int] = None
    ):
        self.positive_banners = positive_banners or []
        self.cloud_asns = cloud_asns or set()
        self.vpn_asns = vpn_asns or set()
        self.tor_exits = tor_exits or set()
        self.reserved_ips = reserved_ips or set()
        self.residential_asns = residential_asns or set()

def is_soho_or_iot(row: pd.Series) -> bool:
    text = " ".join([
        str(row.get("http_title") or ""),
        str(row.get("http_banner") or ""),
        str(row.get("service_name") or ""),
    ]).lower()

    keywords = [
        "router", "nas", "dvr", "nvr", "camera", "ip camera",
        "vpn", "gateway", "mikrotik", "asus", "qnap",
        "synology", "zyxel", "tplink", "tp-link"
    ]
    return any(k in text for k in keywords)

def domain_matches(dns_names: List[str], pivot_val: str) -> bool:
    if not dns_names or not pivot_val:
        return False
    # If registered domain matches any domain or subdomain in dns_names
    p_val = pivot_val.lower().strip(".")
    for d in dns_names:
        d_val = str(d).lower().strip(".")
        if d_val == p_val or d_val.endswith("." + p_val):
            return True
    return False

def domain_pattern_matches(dns_names: List[str], pattern: str) -> bool:
    if not dns_names or not pattern:
        return False
    # e.g., pattern is *.w8510.com -> check suffix w8510.com
    raw_pat = pattern.replace("*.", "").lower().strip(".")
    for d in dns_names:
        d_val = str(d).lower().strip(".")
        if d_val == raw_pat or d_val.endswith("." + raw_pat):
            return True
    return False

def extract_direct_pivot_features(row: pd.Series, pivots: pd.DataFrame) -> Dict[str, bool]:
    cluster_id = row.get("orb_cluster_id")
    pivs = pivots[pivots["orb_cluster_id"] == cluster_id]
    
    cert_sha256 = row.get("cert_sha256")
    dns_names = row.get("dns_names") or []
    jarm = row.get("jarm")
    port = row.get("port")
    protocol = row.get("protocol")

    cert_match = False
    fqdn_match = False
    reg_match = False
    pat_match = False
    jarm_match = False
    rare_port_match = False
    banner_match = False

    for _, piv in pivs.iterrows():
        p_type = piv["pivot_type"]
        p_val = piv["pivot_value"]
        
        if p_type == "cert_sha256" and cert_sha256 and cert_sha256.lower() == p_val.lower():
            cert_match = True
        elif p_type == "fqdn" and p_val.lower() in [d.lower() for d in dns_names]:
            fqdn_match = True
        elif p_type == "registered_domain" and domain_matches(dns_names, p_val):
            reg_match = True
        elif p_type == "domain_pattern" and domain_pattern_matches(dns_names, p_val):
            pat_match = True
        elif p_type == "jarm" and jarm and jarm.lower() == p_val.lower():
            jarm_match = True
        elif p_type == "port_protocol" and port and protocol:
            if f"{port}/{protocol}".lower() == p_val.lower():
                rare_port_match = True
        elif p_type == "http_banner" and row.get("http_banner") and p_val.lower() in str(row["http_banner"]).lower():
            banner_match = True

    return {
        "cti_cert_exact_match": cert_match,
        "cti_fqdn_exact_match": fqdn_match,
        "cti_registered_domain_match": reg_match,
        "cti_domain_pattern_match": pat_match,
        "cti_jarm_match": jarm_match,
        "cti_favicon_match": False,  # Simple placeholder or favicon logic if hashes are present
        "cti_http_banner_match": banner_match,
        "cti_rare_port_protocol_match": rare_port_match
    }

def extract_topology_features(row: pd.Series, context: FeatureContext) -> Dict[str, bool]:
    # ASN and header patterns
    asn = row.get("asn")
    is_residential = int(asn) in context.residential_asns if asn is not None else False
    
    banner = str(row.get("http_banner") or "").lower()
    proxy_hints = ["proxy", "relay", "covert", "squid", "socks"]
    has_proxy = any(ph in banner for ph in proxy_hints)
    
    router_hints = ["router", "gateway", "mikrotik", "linksys", "nas"]
    has_router = any(rh in banner for rh in router_hints) or is_soho_or_iot(row)
    
    port = row.get("port")
    has_tls_non_standard = False
    if port and port not in (443, 8443, 4443) and row.get("cert_sha256"):
        has_tls_non_standard = True

    return {
        "is_soho_or_iot": is_soho_or_iot(row),
        "is_residential_or_broadband_asn": is_residential,
        "has_proxy_like_banner": has_proxy,
        "has_router_or_vpn_or_nas_hint": has_router,
        "has_tls_on_non_standard_port": has_tls_non_standard
    }

def extract_temporal_features(row: pd.Series, clusters: pd.DataFrame) -> Dict[str, bool]:
    cluster_id = row.get("orb_cluster_id")
    cluster_row = clusters[clusters["orb_cluster_id"] == cluster_id]
    
    still_obs = False
    re_30d = False
    re_60d = False
    
    if not cluster_row.empty:
        pub_date = cluster_row.iloc[0]["publication_date"]
        obs_at = row.get("observed_at")
        
        if pd.notna(pub_date) and pd.notna(obs_at):
            pub_dt = pd.to_datetime(pub_date).tz_localize(None)
            obs_dt = pd.to_datetime(obs_at).tz_localize(None)
            
            diff_days = (obs_dt - pub_dt).days
            if diff_days >= 0:
                still_obs = True
            
            # Reobservation window checks (simulated based on diff or actual observations tracking)
            # In our data, if candidate observation is close to query run date, we check
            if diff_days >= 0 and diff_days <= 30:
                re_30d = True
            if diff_days >= 0 and diff_days <= 60:
                re_60d = True
                
    return {
        "still_observable_after_publication": still_obs,
        "reobserved_within_30d": re_30d,
        "reobserved_within_60d": re_60d
    }

def extract_negative_features(row: pd.Series, context: FeatureContext) -> Dict[str, bool]:
    asn = row.get("asn")
    ip = row.get("ip")
    
    is_cloud = int(asn) in context.cloud_asns if asn is not None else False
    is_vpn = int(asn) in context.vpn_asns if asn is not None else False
    is_tor = str(ip) in context.tor_exits if ip else False
    
    # Reserved IP check (loopback/private etc)
    is_reserved = False
    if ip:
        import ipaddress
        try:
            ip_obj = ipaddress.ip_address(ip)
            is_reserved = ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_loopback
        except ValueError:
            is_reserved = True
            
    return {
        "is_cloud_or_cdn_asn": is_cloud,
        "is_known_vpn": is_vpn,
        "is_tor_exit": is_tor,
        "is_reserved_or_test_ip": is_reserved
    }

def build_feature_vectors(
    candidates: pd.DataFrame,
    pivots: pd.DataFrame,
    clusters: pd.DataFrame,
    context: FeatureContext
) -> pd.DataFrame:
    vectors = []
    
    for _, row in candidates.iterrows():
        direct = extract_direct_pivot_features(row, pivots)
        topo = extract_topology_features(row, context)
        temporal = extract_temporal_features(row, clusters)
        negative = extract_negative_features(row, context)
        
        sim = max_banner_similarity(row.get("http_banner") or "", context.positive_banners)
        
        fv = FeatureVector(
            candidate_id=row["candidate_id"],
            orb_cluster_id=row["orb_cluster_id"],
            cti_cert_exact_match=direct["cti_cert_exact_match"],
            cti_fqdn_exact_match=direct["cti_fqdn_exact_match"],
            cti_registered_domain_match=direct["cti_registered_domain_match"],
            cti_domain_pattern_match=direct["cti_domain_pattern_match"],
            cti_jarm_match=direct["cti_jarm_match"],
            cti_favicon_match=direct["cti_favicon_match"],
            cti_http_banner_match=direct["cti_http_banner_match"],
            cti_rare_port_protocol_match=direct["cti_rare_port_protocol_match"],
            is_soho_or_iot=topo["is_soho_or_iot"],
            is_residential_or_broadband_asn=topo["is_residential_or_broadband_asn"],
            has_proxy_like_banner=topo["has_proxy_like_banner"],
            has_router_or_vpn_or_nas_hint=topo["has_router_or_vpn_or_nas_hint"],
            has_tls_on_non_standard_port=topo["has_tls_on_non_standard_port"],
            still_observable_after_publication=temporal["still_observable_after_publication"],
            reobserved_within_30d=temporal["reobserved_within_30d"],
            reobserved_within_60d=temporal["reobserved_within_60d"],
            is_cloud_or_cdn_asn=negative["is_cloud_or_cdn_asn"],
            is_known_vpn=negative["is_known_vpn"],
            is_tor_exit=negative["is_tor_exit"],
            is_reserved_or_test_ip=negative["is_reserved_or_test_ip"],
            banner_similarity=sim
        )
        vectors.append(fv.model_dump())
        
    return pd.DataFrame(vectors)
