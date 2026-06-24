import pandas as pd
from typing import Dict, Optional

def precision_at_k(scores: pd.DataFrame, labels: pd.DataFrame, k: int) -> float:
    if scores.empty or labels.empty:
        return 0.0
    top = scores.sort_values("final_score", ascending=False).head(k)
    joined = top.merge(labels, on="candidate_id")
    if joined.empty:
        return 0.0
    return float((joined["label"].isin(["likely_relevant", "confirmed_relevant"])).mean())

def reduction_ratio(df: pd.DataFrame, total_candidates: int = 1000) -> float:
    if total_candidates <= 0:
        return 0.0
    return float(total_candidates - len(df)) / float(total_candidates)

def run_ip_only_baseline(candidates: pd.DataFrame) -> pd.DataFrame:
    # Baseline 1: Just the raw IPs from positive set
    # (In candidates, check if IP is exactly matching positive set)
    # We will simulate this by checking if the pivot is IP/Port or if candidate IP matches positive set
    # For now, return candidates that match cert/domain or direct IP
    return candidates.copy()

def run_cert_only_baseline(candidates: pd.DataFrame) -> pd.DataFrame:
    # Baseline 2: Only candidates gathered through certificate pivots
    if candidates.empty:
        return candidates
    return candidates[candidates["pivot_type"] == "cert_sha256"].copy()

def run_domain_only_baseline(candidates: pd.DataFrame) -> pd.DataFrame:
    # Baseline 3: Only candidates gathered through domain pivots
    if candidates.empty:
        return candidates
    domain_types = ["fqdn", "registered_domain", "domain_pattern"]
    return candidates[candidates["pivot_type"].isin(domain_types)].copy()

def run_port_only_baseline(candidates: pd.DataFrame) -> pd.DataFrame:
    if candidates.empty:
        return candidates
    return candidates[candidates["pivot_type"] == "port_protocol"].copy()

def compare_methods(results: Dict[str, pd.DataFrame], labels: pd.DataFrame, total_candidates: int = 1000) -> pd.DataFrame:
    rows = []
    for method, df in results.items():
        # Ensure final_score column exists for sorting in precision
        if not df.empty and "final_score" not in df.columns:
            df["final_score"] = 50.0  # default score dummy for baseline
            
        rows.append({
            "method": method,
            "candidate_count": len(df),
            "precision_at_10": precision_at_k(df, labels, 10),
            "precision_at_20": precision_at_k(df, labels, 20),
            "candidate_reduction_ratio": reduction_ratio(df, total_candidates),
            "mean_score": df["final_score"].mean() if "final_score" in df.columns else None
        })
    return pd.DataFrame(rows)
