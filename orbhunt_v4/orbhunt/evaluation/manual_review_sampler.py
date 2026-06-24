import pandas as pd
from typing import Optional

def sample_for_manual_review(scores: pd.DataFrame, n_per_bucket: int = 20) -> pd.DataFrame:
    """
    Sample candidate pools across priority buckets to generate validation templates.
    """
    if scores.empty:
        return pd.DataFrame(columns=[
            "candidate_id", "orb_cluster_id", "final_score", "priority_label", 
            "reviewer", "label", "investigation_value", "reason", "notes"
        ])
        
    high = scores[scores["priority_label"] == "A_high_priority"]
    mid = scores[scores["priority_label"].isin(["B_strong_candidate", "C_multi_signal"])]
    low = scores[scores["priority_label"].isin(["D_watchlist", "E_background"])]

    sampled_high = high.sort_values("final_score", ascending=False).head(n_per_bucket)
    
    sampled_mid = mid.sample(n=min(len(mid), n_per_bucket), random_state=42) if len(mid) > 0 else pd.DataFrame()
    sampled_low = low.sample(n=min(len(low), n_per_bucket), random_state=42) if len(low) > 0 else pd.DataFrame()

    combined = pd.concat([sampled_high, sampled_mid, sampled_low], ignore_index=True)
    
    # Add audit manual review template columns
    combined["reviewer"] = "analyst"
    combined["label"] = "unreviewed"
    combined["investigation_value"] = 0
    combined["reason"] = ""
    combined["notes"] = ""
    
    return combined
