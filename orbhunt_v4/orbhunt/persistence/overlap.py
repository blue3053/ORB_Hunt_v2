import pandas as pd

def compute_cross_cluster_overlap(candidates: pd.DataFrame) -> pd.DataFrame:
    """
    Find candidate hosts that appear in multiple ORB clusters.
    """
    if candidates.empty:
        return pd.DataFrame(columns=["ip", "port", "protocol", "cross_cluster_count", "clusters", "pivot_types"])

    key_cols = ["ip", "port", "protocol"]
    # Group by IP, port, protocol
    grouped = (
        candidates.groupby(key_cols)
        .agg(
            cross_cluster_count=("orb_cluster_id", "nunique"),
            clusters=("orb_cluster_id", lambda x: sorted(list(set(x)))),
            pivot_types=("pivot_type", lambda x: sorted(list(set(x)))),
        )
        .reset_index()
    )
    # Filter to those in at least 2 clusters
    return grouped[grouped["cross_cluster_count"] >= 2].copy()
