import pandas as pd
from typing import Dict, Any, List

from orbhunt.scoring.common_matrix import score_all

ABLATION_CONFIGS = {
    "full_v4": [],
    "no_non_ip_pivots": ["direct_pivots"],
    "no_topology": ["topology"],
    "no_temporal": ["temporal"],
    "no_negative": ["negative"],
    "no_banner_similarity": ["similarity"],
}

def remove_weight_groups(base_weights: Dict[str, Any], groups_to_remove: List[str]) -> Dict[str, Any]:
    modified = {}
    for k, v in base_weights.items():
        if k in groups_to_remove:
            # Set values to 0 or neutral (exclude case in negative)
            if k == "negative":
                # Do not apply exclusions nor penalties
                modified[k] = {}
            elif k == "similarity":
                modified[k] = {"banner_similarity_multiplier": 0.0}
            else:
                modified[k] = {feature: 0.0 for feature in v.keys()}
        else:
            modified[k] = v.copy() if isinstance(v, dict) else v
    return modified

def summarize_scores(ablation_name: str, scores: pd.DataFrame) -> Dict[str, Any]:
    if scores.empty:
        return {
            "ablation_group": ablation_name,
            "mean_score": 0.0,
            "max_score": 0.0,
            "high_priority_count": 0,
            "watchlist_count": 0
        }
        
    mean_val = scores["final_score"].mean()
    max_val = scores["final_score"].max()
    high_count = len(scores[scores["final_score"] >= 60])
    watch_count = len(scores[scores["final_score"] >= 25])
    
    return {
        "ablation_group": ablation_name,
        "mean_score": mean_val,
        "max_score": max_val,
        "high_priority_count": high_count,
        "watchlist_count": watch_count
    }

def run_ablation(features: pd.DataFrame, base_weights: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    for name, removed in ABLATION_CONFIGS.items():
        weights = remove_weight_groups(base_weights, removed)
        scores = score_all(features, weights)
        rows.append(summarize_scores(name, scores))
    return pd.DataFrame(rows)
