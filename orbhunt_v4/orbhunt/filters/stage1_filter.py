import pandas as pd
from typing import Tuple

def apply_stage1_filter(features: pd.DataFrame) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Filter out cloud ASNs, TOR exits, and known VPNs.
    Returns: (stage1_survivors, stage1_excluded)
    """
    if features.empty:
        return features.copy(), features.copy()

    excluded_mask = (
        features["is_reserved_or_test_ip"]
        | features["is_cloud_or_cdn_asn"]
        | features["is_tor_exit"]
        | features["is_known_vpn"]
    )
    
    survivors = features[~excluded_mask].copy()
    excluded = features[excluded_mask].copy()
    
    return survivors, excluded
