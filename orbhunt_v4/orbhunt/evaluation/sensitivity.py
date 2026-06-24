import pandas as pd
from typing import Dict, Any, List

from orbhunt.scoring.common_matrix import score_all

def perturb_weights(weights: Dict[str, Any], factor: float, groups: List[str]) -> Dict[str, Any]:
    modified = {}
    for k, v in weights.items():
        if k in groups:
            if k == "similarity" and isinstance(v, dict):
                modified[k] = {"banner_similarity_multiplier": float(v.get("banner_similarity_multiplier", 20.0)) * factor}
            elif isinstance(v, dict):
                new_sub = {}
                for f, w in v.items():
                    if w == "exclude":
                        new_sub[f] = "exclude"
                    else:
                        new_sub[f] = float(w) * factor
                modified[k] = new_sub
            else:
                modified[k] = v
        else:
            modified[k] = v.copy() if isinstance(v, dict) else v
    return modified

def compute_spearman_rank_correlation(base_scores: pd.DataFrame, perturbed_scores: pd.DataFrame) -> float:
    if base_scores.empty or perturbed_scores.empty:
        return 1.0
    # Align by candidate_id and orb_cluster_id
    merged = pd.merge(
        base_scores[["candidate_id", "orb_cluster_id", "final_score"]],
        perturbed_scores[["candidate_id", "orb_cluster_id", "final_score"]],
        on=["candidate_id", "orb_cluster_id"],
        suffixes=("_base", "_pert")
    )
    if len(merged) < 2:
        return 1.0
    corr = merged["final_score_base"].corr(merged["final_score_pert"], method="spearman")
    return corr if pd.notna(corr) else 1.0

def run_sensitivity(features: pd.DataFrame, weights: Dict[str, Any]) -> pd.DataFrame:
    experiments = []
    
    # Compute base scores
    base_scores = score_all(features, weights)
    
    test_groups = ["direct_pivots", "topology", "temporal", "similarity"]
    factors = [0.7, 0.8, 1.2, 1.3]
    
    for group in test_groups:
        for factor in factors:
            perturbed_w = perturb_weights(weights, factor, [group])
            perturbed_scores = score_all(features, perturbed_w)
            
            spearman_corr = compute_spearman_rank_correlation(base_scores, perturbed_scores)
            
            # Count bucket migrations
            # Priority: A_high_priority >= 60, etc.
            # We check how many candidate_ids changed their priority label
            bucket_migrations = 0
            if not base_scores.empty and not perturbed_scores.empty:
                merged = pd.merge(
                    base_scores[["candidate_id", "priority_label"]],
                    perturbed_scores[["candidate_id", "priority_label"]],
                    on="candidate_id",
                    suffixes=("_base", "_pert")
                )
                bucket_migrations = int((merged["priority_label_base"] != merged["priority_label_pert"]).sum())

            experiments.append({
                "perturbed_group": group,
                "perturbation_factor": factor,
                "spearman_rank_correlation": spearman_corr,
                "bucket_migrations": bucket_migrations,
                "perturbed_mean_score": perturbed_scores["final_score"].mean() if not perturbed_scores.empty else 0.0
            })
            
    return pd.DataFrame(experiments)
