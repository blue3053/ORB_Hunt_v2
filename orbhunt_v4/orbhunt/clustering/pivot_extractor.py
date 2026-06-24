import re
import pandas as pd
from typing import List, Dict, Any

from orbhunt.schemas.enums import PivotType
from orbhunt.schemas.models import ClusterPivot

PIVOT_STRENGTH = {
    PivotType.CERT_SHA256: "very_strong",
    PivotType.FQDN: "strong",
    PivotType.REGISTERED_DOMAIN: "strong_but_broad",
    PivotType.DOMAIN_PATTERN: "medium",
    PivotType.FAVICON_HASH: "medium",
    PivotType.JARM: "medium",
    PivotType.HTTP_BANNER: "weak_to_medium",
    PivotType.PORT_PROTOCOL: "weak",
    PivotType.CONTEXT_KEYWORD: "context_only",
}

NULL_JARMS = {
    "00000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000"
}

GENERIC_BANNERS = {
    "nginx", "apache", "iis", "openssh", "http", "tengine", "cisco", "ghs"
}

PUBLIC_SUFFIXES = {
    "com", "net", "org", "co.kr", "co.uk", "gov", "edu", "ac.kr", "xyz", "cn", "co", "io", "info"
}

def is_public_suffix_only(domain: str) -> bool:
    return domain.lower().strip(".") in PUBLIC_SUFFIXES

def is_generic_banner(banner: str) -> bool:
    cleaned = banner.strip().lower()
    if cleaned in GENERIC_BANNERS:
        return True
    # If the banner is extremely short
    if len(cleaned) < 4:
        return True
    return False

def should_drop_pivot(pivot: ClusterPivot) -> bool:
    if pivot.pivot_type == PivotType.JARM and pivot.pivot_value in NULL_JARMS:
        return True
    if pivot.pivot_type == PivotType.REGISTERED_DOMAIN and is_public_suffix_only(pivot.pivot_value):
        return True
    if pivot.pivot_type == PivotType.HTTP_BANNER and is_generic_banner(pivot.pivot_value):
        return True
    return False

def get_pivot_strength(pivot_type: PivotType, value: str, support_count: int) -> str:
    return PIVOT_STRENGTH.get(pivot_type, "weak")

def extract_cluster_pivots(positive: pd.DataFrame) -> pd.DataFrame:
    pivots_list = []

    for cluster_id, group in positive.groupby("orb_cluster_id"):
        # We extract pivots based on indicators in the cluster
        for _, row in group.iterrows():
            etype = str(row["entity_type"])
            val = str(row["entity_key"])
            ind_id = str(row["indicator_id"])
            
            p_type = None
            p_val = None
            q_template = ""
            
            if etype == "cert_sha256" or row.get("cert_sha256"):
                p_type = PivotType.CERT_SHA256
                p_val = row.get("cert_sha256") or val
                q_template = "cert_sha256"
            elif etype == "jarm" or row.get("jarm"):
                p_type = PivotType.JARM
                p_val = row.get("jarm") or val
                q_template = "jarm"
            elif etype == "fqdn" or row.get("fqdn"):
                p_type = PivotType.FQDN
                p_val = row.get("fqdn") or val
                q_template = "fqdn"
                
                # Also extract registered domain & pattern
                reg = row.get("registered_domain")
                pat = row.get("domain_pattern")
                if reg:
                    reg_pivot = ClusterPivot(
                        pivot_id=f"piv_{cluster_id}_reg_{hash(reg)&0xffffff:06x}",
                        orb_cluster_id=cluster_id,
                        pivot_type=PivotType.REGISTERED_DOMAIN,
                        pivot_value=reg,
                        pivot_strength=get_pivot_strength(PivotType.REGISTERED_DOMAIN, reg, 1),
                        query_template_id="registered_domain",
                        queryable_in_censys=True,
                        source_indicator_ids=[ind_id]
                    )
                    if not should_drop_pivot(reg_pivot):
                        pivots_list.append(reg_pivot)
                if pat:
                    pat_pivot = ClusterPivot(
                        pivot_id=f"piv_{cluster_id}_pat_{hash(pat)&0xffffff:06x}",
                        orb_cluster_id=cluster_id,
                        pivot_type=PivotType.DOMAIN_PATTERN,
                        pivot_value=pat,
                        pivot_strength=get_pivot_strength(PivotType.DOMAIN_PATTERN, pat, 1),
                        query_template_id="domain_pattern",
                        queryable_in_censys=True,
                        source_indicator_ids=[ind_id]
                    )
                    if not should_drop_pivot(pat_pivot):
                        pivots_list.append(pat_pivot)

            elif etype == "ip_port" and row.get("port") and row.get("protocol"):
                p_type = PivotType.PORT_PROTOCOL
                p_val = f"{row['port']}/{row['protocol']}"
                q_template = "port_protocol"

            if p_type and p_val:
                pivot_id = f"piv_{cluster_id}_{p_type.value}_{hash(p_val)&0xffffff:06x}"
                pivot = ClusterPivot(
                    pivot_id=pivot_id,
                    orb_cluster_id=cluster_id,
                    pivot_type=p_type,
                    pivot_value=p_val,
                    pivot_strength=get_pivot_strength(p_type, p_val, 1),
                    query_template_id=q_template,
                    queryable_in_censys=True,
                    source_indicator_ids=[ind_id]
                )
                if not should_drop_pivot(pivot):
                    pivots_list.append(pivot)

            # Also check notes for banners
            notes = str(row.get("notes") or "").lower()
            if "banner:" in notes:
                banner_match = re.search(r"banner:\s*([^\s;]+)", notes)
                if banner_match:
                    banner_val = banner_match.group(1)
                    b_pivot = ClusterPivot(
                        pivot_id=f"piv_{cluster_id}_banner_{hash(banner_val)&0xffffff:06x}",
                        orb_cluster_id=cluster_id,
                        pivot_type=PivotType.HTTP_BANNER,
                        pivot_value=banner_val,
                        pivot_strength=get_pivot_strength(PivotType.HTTP_BANNER, banner_val, 1),
                        query_template_id="http_banner",
                        queryable_in_censys=False, # not directly queryable in same way
                        source_indicator_ids=[ind_id]
                    )
                    if not should_drop_pivot(b_pivot):
                        pivots_list.append(b_pivot)

    # Deduplicate extracted pivots by (orb_cluster_id, pivot_type, pivot_value)
    unique_pivots: Dict[str, ClusterPivot] = {}
    for p in pivots_list:
        key = f"{p.orb_cluster_id}_{p.pivot_type.value}_{p.pivot_value}"
        if key in unique_pivots:
            # Combine source indicators
            unique_pivots[key].source_indicator_ids = list(set(unique_pivots[key].source_indicator_ids + p.source_indicator_ids))
        else:
            unique_pivots[key] = p

    df_pivots = pd.DataFrame([p.model_dump() for p in unique_pivots.values()])
    
    return df_pivots
