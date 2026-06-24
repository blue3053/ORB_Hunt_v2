import re
import pandas as pd
import hashlib
from typing import Tuple, Dict, Any

from orbhunt.schemas.models import OrbCluster

def normalize_key(val: str) -> str:
    # Remove special chars, lowercase, spaces to underscore
    if not val:
        return "unknown"
    cleaned = re.sub(r"[^\w\s-]", "", val).strip().lower()
    return re.sub(r"[-\s]+", "_", cleaned)

def derive_cluster_key(row: pd.Series, policy: Dict[str, Any]) -> str:
    # Priority order from cluster policy
    priority = policy.get("cluster_key_priority", ["campaign_name", "source_id_source_name"])
    
    for key in priority:
        if key == "campaign_name" and pd.notna(row.get("campaign_name")) and str(row["campaign_name"]).strip() != "":
            return normalize_key(str(row["campaign_name"]))
        elif key == "source_id_source_name":
            sid = str(row.get("source_id", "unknown"))
            sname = str(row.get("source_name", "unknown"))
            return normalize_key(f"{sid}_{sname}")
            
    # Default fallback
    return normalize_key(f"{row.get('source_id', 'unknown')}_{row.get('source_name', 'unknown')}")

def classify_cluster_type(group: pd.DataFrame) -> str:
    """
    Classify cluster into one of the following:
      - campaign_confirmed_orb
      - campaign_proxy_relay
      - campaign_iot_botnet
      - domain_family_cluster
      - cert_family_cluster
      - ip_only_context_cluster
    """
    # 1. Any confirmed ORB?
    if (group["label_tier"] == "orb_confirmed").any():
        return "campaign_confirmed_orb"
        
    # 2. Check notes for proxy/relay keywords
    notes_combined = " ".join(group["notes"].dropna().astype(str)).lower()
    proxy_relay_keywords = ["proxy", "relay", "covert", "router", "c2"]
    if any(k in notes_combined for k in proxy_relay_keywords):
        return "campaign_proxy_relay"

    # 3. Check entity type counts
    entity_counts = group["entity_type"].value_counts()
    
    if entity_counts.get("cert_sha256", 0) > 0:
        return "cert_family_cluster"
        
    domain_count = entity_counts.get("fqdn", 0) + entity_counts.get("registered_domain", 0)
    if domain_count >= 3:
        return "domain_family_cluster"
        
    if entity_counts.get("ip", 0) + entity_counts.get("ip_port", 0) > 0:
        return "ip_only_context_cluster"

    return "campaign_iot_botnet"

def build_orb_clusters(positive: pd.DataFrame, policy: Dict[str, Any]) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Build ORB clusters from positive set.
    Returns:
      orb_clusters: DataFrame of OrbCluster objects
      positive_set_with_cluster: positive set with a new 'orb_cluster_id' column
    """
    if positive.empty:
        # Return empty dataframes
        cluster_df = pd.DataFrame(columns=[
            "orb_cluster_id", "orb_cluster_name", "source_id", "source_name",
            "campaign_name", "cluster_type", "publication_date",
            "queryable_pivot_count", "indicator_count"
        ])
        pos_clustered = positive.copy()
        pos_clustered["orb_cluster_id"] = None
        return cluster_df, pos_clustered

    pos_df = positive.copy()
    
    # Derive cluster key for each row
    pos_df["derived_key"] = pos_df.apply(lambda r: derive_cluster_key(r, policy), axis=1)
    
    # Map derived_key to unique cluster_id (e.g. cluster_001)
    unique_keys = pos_df["derived_key"].unique()
    key_to_id = {key: f"cluster_{idx+1:03d}" for idx, key in enumerate(unique_keys)}
    pos_df["orb_cluster_id"] = pos_df["derived_key"].map(key_to_id)

    clusters_list = []
    
    for cluster_id, group in pos_df.groupby("orb_cluster_id"):
        # Take representative details from group
        first_row = group.iloc[0]
        
        # Count queryable pivots (non-IP pivots like domains, certs, jarms)
        queryable_types = ["fqdn", "registered_domain", "cert_sha256", "jarm"]
        queryable_count = group[group["entity_type"].astype(str).isin(queryable_types)]["entity_key"].nunique()
        
        cluster_type = classify_cluster_type(group)
        
        # Find min publication date
        pub_dates = group["publication_date"].dropna()
        min_pub = pub_dates.min() if not pub_dates.empty else None

        cluster_obj = OrbCluster(
            orb_cluster_id=cluster_id,
            orb_cluster_name=str(first_row.get("campaign_name") or first_row.get("derived_key")),
            source_id=str(first_row.get("source_id")),
            source_name=str(first_row.get("source_name")),
            campaign_name=str(first_row.get("campaign_name")) if pd.notna(first_row.get("campaign_name")) else None,
            cluster_type=cluster_type,
            publication_date=min_pub,
            queryable_pivot_count=queryable_count,
            indicator_count=len(group)
        )
        clusters_list.append(cluster_obj.model_dump())

    clusters_df = pd.DataFrame(clusters_list)
    pos_df = pos_df.drop(columns=["derived_key"])
    
    return clusters_df, pos_df
