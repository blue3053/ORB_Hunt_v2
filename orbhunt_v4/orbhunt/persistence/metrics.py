import math
import pandas as pd
from datetime import datetime, timezone
from typing import Optional

def days_since(pub_date: Optional[datetime], now: datetime) -> int:
    if pub_date is None:
        return 0
    # Make both offset-aware or naive to prevent errors
    p_dt = pd.to_datetime(pub_date)
    n_dt = pd.to_datetime(now)
    if p_dt.tz is not None and n_dt.tz is None:
        n_dt = n_dt.tz_localize(timezone.utc)
    elif p_dt.tz is None and n_dt.tz is not None:
        p_dt = p_dt.tz_localize(timezone.utc)
        
    diff = n_dt - p_dt
    return max(0, int(diff.days))

def active_pivot_ratio(group: pd.DataFrame, total_pivots: int) -> float:
    if total_pivots <= 0:
        return 0.0
    # Count unique pivot_ids that matched actual observations in this group
    # (Since candidates has pivot_id mapping)
    # We will compute it dynamically if candidates list has pivot_id
    # Otherwise fallback
    return 0.0

def safe_div(num: float, den: float) -> float:
    if den == 0:
        return 0.0
    return float(num) / float(den)

def decay_adjusted_score(mean_score: float, days_since_publication: int) -> float:
    return mean_score * math.log1p(max(days_since_publication, 0))

def compute_persistence_metrics(
    scores: pd.DataFrame,
    clusters: pd.DataFrame,
    pivots: pd.DataFrame,
    now: datetime
) -> pd.DataFrame:
    rows = []

    for cluster_id, g in scores.groupby("orb_cluster_id"):
        # Find matching cluster
        c_row = clusters[clusters["orb_cluster_id"] == cluster_id]
        if c_row.empty:
            continue
        cluster = c_row.iloc[0]
        
        # Unique pivots count for this cluster
        p_count = pivots[pivots["orb_cluster_id"] == cluster_id]["pivot_id"].nunique()
        
        # High priority final_score >= 60
        high = g[g["final_score"] >= 60]
        # Watchlist final_score >= 25
        watch = g[g["final_score"] >= 25]

        # Calculate active pivot ratio
        # Group candidates by pivot_id to see which pivots actually succeeded
        # If candidates are present in the score DataFrame, they should match pivot_id
        # Note: final score has candidate_id. We need pivot_id which can be mapped from candidates.
        # But we can simplify: active pivot ratio = unique pivot_ids observed / total queryable pivots
        # We will map candidate_id back to pivot_id if candidate_id to pivot_id mapping is available.
        # For simplicity, we can assume candidate_id is mapped or we count how many pivots returned hits.
        
        # Fallback implementation of active_pivot_ratio
        # Calculate how many pivots in this cluster actually matched
        active_pivots = 0
        if "pivot_id" in g.columns:
            active_pivots = g["pivot_id"].nunique()
        else:
            # Fallback to unique final_scores as rough estimate or 0
            active_pivots = 1 if len(g) > 0 else 0
            
        ratio = safe_div(active_pivots, p_count)

        pub_date = cluster.get("publication_date")
        days = days_since(pub_date, now)
        mean_score = g["final_score"].mean()

        rows.append({
            "orb_cluster_id": cluster_id,
            "orb_cluster_name": cluster.get("orb_cluster_name", "unknown"),
            "publication_date": pub_date,
            "days_since_publication": days,
            "queryable_pivot_count": p_count,
            "current_candidate_count": len(g),
            "watchlist_candidate_count": len(watch),
            "high_priority_candidate_count": len(high),
            "active_pivot_ratio": ratio,
            "high_priority_ratio": safe_div(len(high), len(g)),
            "mean_final_score": mean_score,
            "max_final_score": g["final_score"].max(),
            "decay_adjusted_score": decay_adjusted_score(mean_score, days)
        })

    return pd.DataFrame(rows)
