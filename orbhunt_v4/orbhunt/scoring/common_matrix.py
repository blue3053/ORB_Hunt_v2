import pandas as pd
from typing import Dict, Any, List

from orbhunt.schemas.models import CandidateScore

def assign_priority(score: float) -> str:
    if score >= 80:
        return "A_high_priority"
    elif score >= 60:
        return "B_strong_candidate"
    elif score >= 40:
        return "C_multi_signal"
    elif score >= 25:
        return "D_watchlist"
    return "E_background"

def excluded_score(row: pd.Series, exclude_reason_feature: str) -> CandidateScore:
    return CandidateScore(
        candidate_id=row["candidate_id"],
        orb_cluster_id=row["orb_cluster_id"],
        cluster_link_score=0.0,
        orb_likeness_score=0.0,
        persistence_score=0.0,
        negative_score=0.0,
        final_score=0.0,
        priority_label="E_background",
        matched_features=[exclude_reason_feature]
    )

def score_feature_vector(row: pd.Series, weights: Dict[str, Any]) -> CandidateScore:
    matched = []

    # 1. Cluster link score (direct pivots)
    cluster_link_score = 0.0
    for feature, weight in weights.get("direct_pivots", {}).items():
        if bool(row.get(feature, False)):
            cluster_link_score += float(weight)
            matched.append(feature)

    # 2. ORB likeness score (topology)
    orb_likeness_score = 0.0
    for feature, weight in weights.get("topology", {}).items():
        if bool(row.get(feature, False)):
            orb_likeness_score += float(weight)
            matched.append(feature)

    # 3. Persistence score (temporal)
    persistence_score = 0.0
    for feature, weight in weights.get("temporal", {}).items():
        if bool(row.get(feature, False)):
            persistence_score += float(weight)
            matched.append(feature)

    # 4. Negative score
    negative_score = 0.0
    for feature, weight in weights.get("negative", {}).items():
        if weight == "exclude" and bool(row.get(feature, False)):
            return excluded_score(row, feature)
        if bool(row.get(feature, False)):
            negative_score += float(weight)
            matched.append(feature)

    # 5. Similarity score
    similarity_score = (
        float(row.get("banner_similarity", 0.0))
        * float(weights.get("similarity", {}).get("banner_similarity_multiplier", 20.0))
    )
    if similarity_score > 0:
        matched.append("banner_similarity")

    final = cluster_link_score + orb_likeness_score + persistence_score + negative_score + similarity_score

    return CandidateScore(
        candidate_id=row["candidate_id"],
        orb_cluster_id=row["orb_cluster_id"],
        cluster_link_score=cluster_link_score,
        orb_likeness_score=orb_likeness_score + similarity_score,
        persistence_score=persistence_score,
        negative_score=negative_score,
        final_score=final,
        priority_label=assign_priority(final),
        matched_features=matched
    )

def score_all(features: pd.DataFrame, weights: Dict[str, Any]) -> pd.DataFrame:
    scores = []
    for _, row in features.iterrows():
        score_obj = score_feature_vector(row, weights)
        scores.append(score_obj.model_dump())
    return pd.DataFrame(scores)
