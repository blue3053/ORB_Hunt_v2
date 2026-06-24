import typer
import yaml
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

from orbhunt.cti.build_positive_set import run_build_positive_set
from orbhunt.clustering.cluster_builder import build_orb_clusters
from orbhunt.clustering.pivot_extractor import extract_cluster_pivots
from orbhunt.censys.client import CensysClient
from orbhunt.censys.query_builder import build_query_for_pivot
from orbhunt.censys.query_cache import QueryCache
from orbhunt.censys.candidate_collector import collect_candidates
from orbhunt.features.extractors import build_feature_vectors, FeatureContext
from orbhunt.filters.stage1_filter import apply_stage1_filter
from orbhunt.scoring.common_matrix import score_all
from orbhunt.persistence.metrics import compute_persistence_metrics
from orbhunt.persistence.overlap import compute_cross_cluster_overlap
from orbhunt.evaluation.baselines import (
    run_ip_only_baseline, run_cert_only_baseline, run_domain_only_baseline, run_port_only_baseline, compare_methods
)
from orbhunt.evaluation.ablation import run_ablation
from orbhunt.evaluation.sensitivity import run_sensitivity
from orbhunt.evaluation.manual_review_sampler import sample_for_manual_review
from orbhunt.privacy.redaction import redact_candidate_table

app = typer.Typer(help="ORBHunt v4 Pipeline CLI")

@app.command()
def build_positive_set(
    sources: str = "data_registry/positive_sources.csv",
    raw_dir: str = "data/raw/cti",
    out: str = "data/processed/positive_set.parquet",
    excluded_out: str = "data/processed/positive_set_excluded.csv",
    policy: str = "configs/labeling_policy_v4.yaml",
):
    typer.echo("[+] Running build-positive-set...")
    stats = run_build_positive_set(
        sources_path=Path(sources),
        raw_dir=Path(raw_dir),
        out_parquet=Path(out),
        excluded_out_csv=Path(excluded_out),
        policy_path=Path(policy)
    )
    typer.echo(f"[+] Complete. Stats: {stats}")

@app.command()
def build_clusters(
    positive_set: str = "data/processed/positive_set.parquet",
    out_clusters: str = "data/processed/orb_clusters.parquet",
    out_positive: str = "data/processed/positive_set_with_cluster.parquet",
    policy: str = "configs/cluster_policy_v4.yaml",
):
    typer.echo("[+] Running build-clusters...")
    pos = pd.read_parquet(positive_set)
    with open(policy, "r", encoding="utf-8") as f:
        pol = yaml.safe_load(f)
        
    clusters_df, pos_clustered_df = build_orb_clusters(pos, pol)
    
    Path(out_clusters).parent.mkdir(parents=True, exist_ok=True)
    clusters_df.to_parquet(out_clusters, index=False)
    pos_clustered_df.to_parquet(out_positive, index=False)
    typer.echo(f"[+] Created {len(clusters_df)} clusters, mapping {len(pos_clustered_df)} indicators.")

@app.command()
def extract_pivots(
    positive_set: str = "data/processed/positive_set_with_cluster.parquet",
    out: str = "data/processed/cluster_pivots.parquet",
):
    typer.echo("[+] Running extract-pivots...")
    pos = pd.read_parquet(positive_set)
    pivots_df = extract_cluster_pivots(pos)
    
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    pivots_df.to_parquet(out, index=False)
    
    # Save summary CSV next to it as requested
    summary_path = Path(out).parent / "cluster_pivot_summary.csv"
    pivots_df.to_csv(summary_path, index=False)
    typer.echo(f"[+] Extracted {len(pivots_df)} pivots. Saved summary to {summary_path}")

@app.command()
def build_censys_queries(
    pivots: str = "data/processed/cluster_pivots.parquet",
    out: str = "data_registry/censys_queries_v4.csv",
    templates: str = "configs/query_templates_v4.yaml",
):
    typer.echo("[+] Running build-censys-queries...")
    pivots_df = pd.read_parquet(pivots)
    with open(templates, "r", encoding="utf-8") as f:
        tmps = yaml.safe_load(f)
        
    queries = []
    from orbhunt.schemas.models import ClusterPivot
    from orbhunt.schemas.enums import PivotType
    
    for _, row in pivots_df.iterrows():
        p = ClusterPivot(
            pivot_id=row["pivot_id"],
            orb_cluster_id=row["orb_cluster_id"],
            pivot_type=PivotType(row["pivot_type"]),
            pivot_value=row["pivot_value"],
            pivot_strength=row["pivot_strength"],
            query_template_id=row["query_template_id"],
            queryable_in_censys=row["queryable_in_censys"],
            source_indicator_ids=list(row["source_indicator_ids"])
        )
        if p.queryable_in_censys:
            q_str = build_query_for_pivot(p, tmps)
            queries.append({
                "orb_cluster_id": p.orb_cluster_id,
                "pivot_id": p.pivot_id,
                "pivot_type": p.pivot_type.value,
                "pivot_value": p.pivot_value,
                "query": q_str
            })
            
    df_queries = pd.DataFrame(queries)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    df_queries.to_csv(out, index=False)
    typer.echo(f"[+] Built {len(df_queries)} Censys queries and saved to {out}")

@app.command()
def collect_candidates(
    queries: str = "data_registry/censys_queries_v4.csv",
    out: str = "data/processed/candidate_observations.parquet",
    config: str = "configs/censys.yaml",
):
    typer.echo("[+] Running collect-candidates...")
    queries_df = pd.read_csv(queries)
    with open(config, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
        
    # Read API credentials or use Mocking if not present
    client = CensysClient()
    cache = QueryCache()
    
    # Read templates to parse formats
    # Note: templates yaml can be loaded as well
    templates = {
        "cert_sha256": 'services.tls.certificates.leaf_data.fingerprint: "{value}"',
        "fqdn": 'names: "{value}"',
        "registered_domain": 'names: "*.{value}"',
        "domain_pattern": 'names: "{value}"',
        "jarm": 'services.jarm.fingerprint: "{value}"',
        "port_protocol": 'services.port: {port} and services.transport_protocol: "{proto}"'
    }
    
    candidates_df = collect_candidates(queries_df, client, cache, templates)
    
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    candidates_df.to_parquet(out, index=False)
    typer.echo(f"[+] Collected {len(candidates_df)} candidates observations.")

@app.command()
def extract_features(
    candidates: str = "data/processed/candidate_observations.parquet",
    pivots: str = "data/processed/cluster_pivots.parquet",
    clusters: str = "data/processed/orb_clusters.parquet",
    out: str = "data/processed/feature_vectors.parquet",
):
    typer.echo("[+] Running extract-features...")
    cand = pd.read_parquet(candidates)
    pivs = pd.read_parquet(pivots)
    clus = pd.read_parquet(clusters)
    
    # Extract positive banners from positive set to compute similarity
    positive_banners = []
    # Set default contexts
    context = FeatureContext(positive_banners=positive_banners)
    
    features_df = build_feature_vectors(cand, pivs, clus, context)
    
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    features_df.to_parquet(out, index=False)
    typer.echo(f"[+] Extracted feature vectors for {len(features_df)} candidates.")

@app.command()
def score_candidates(
    features: str = "data/processed/feature_vectors.parquet",
    out: str = "data/processed/candidate_scores.parquet",
    weights: str = "configs/scoring_weights_common_v4.yaml",
):
    typer.echo("[+] Running score-candidates...")
    feat = pd.read_parquet(features)
    with open(weights, "r", encoding="utf-8") as f:
        w = yaml.safe_load(f)
        
    # Stage 1 filter first
    stage1_survivors, stage1_excluded = apply_stage1_filter(feat)
    
    # Stage 2 Scoring
    scores_df = score_all(stage1_survivors, w)
    
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    scores_df.to_parquet(out, index=False)
    
    # Also save CSV for readability
    csv_path = Path(out).with_suffix(".csv")
    scores_df.to_csv(csv_path, index=False)
    
    # Save excluded candidates
    excluded_path = Path(out).parent / "stage1_excluded.parquet"
    stage1_excluded.to_parquet(excluded_path, index=False)
    typer.echo(f"[+] Scored {len(scores_df)} candidates. Saved scores to {out} and {csv_path}")

@app.command()
def compute_persistence(
    scores: str = "data/processed/candidate_scores.parquet",
    clusters: str = "data/processed/orb_clusters.parquet",
    pivots: str = "data/processed/cluster_pivots.parquet",
    out: str = "data/processed/persistence_metrics.csv",
):
    typer.echo("[+] Running compute-persistence...")
    scr = pd.read_parquet(scores)
    clus = pd.read_parquet(clusters)
    pivs = pd.read_parquet(pivots)
    
    now = datetime.now(timezone.utc)
    metrics_df = compute_persistence_metrics(scr, clus, pivs, now)
    
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    metrics_df.to_csv(out, index=False)
    typer.echo(f"[+] Computed persistence metrics for {len(metrics_df)} clusters.")

@app.command()
def run_evaluation(
    scores: str = "data/processed/candidate_scores.parquet",
    features: str = "data/processed/feature_vectors.parquet",
    validation_labels: str = "data/validation/manual_labels.csv",
    out_dir: str = "data/reports",
):
    typer.echo("[+] Running evaluation...")
    scr = pd.read_parquet(scores)
    feat = pd.read_parquet(features)
    
    # Create empty validation labels if missing
    labels_path = Path(validation_labels)
    if not labels_path.exists():
        labels_path.parent.mkdir(parents=True, exist_ok=True)
        # Create empty template
        pd.DataFrame(columns=["candidate_id", "label", "reason"]).to_csv(labels_path, index=False)
        
    labels = pd.read_csv(labels_path)
    
    # 1. Baselines comparison
    # We will simulate the baselines from the candidate observations (or scores)
    # Using candidate scores as proxy
    results = {
        "full_v4": scr,
        "cert_only": run_cert_only_baseline(scr),
        "domain_only": run_domain_only_baseline(scr),
        "port_only": run_port_only_baseline(scr)
    }
    
    baseline_df = compare_methods(results, labels, total_candidates=max(1, len(scr)))
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    baseline_df.to_csv(Path(out_dir) / "baseline_comparison.csv", index=False)
    
    # 2. Ablation study
    # We need weights
    with open("configs/scoring_weights_common_v4.yaml", "r", encoding="utf-8") as f:
        w = yaml.safe_load(f)
    ablation_df = run_ablation(feat, w)
    ablation_df.to_csv(Path(out_dir) / "ablation_results.csv", index=False)
    
    # 3. Sensitivity analysis
    sensitivity_df = run_sensitivity(feat, w)
    sensitivity_df.to_csv(Path(out_dir) / "sensitivity_results.csv", index=False)
    
    # 4. Manual review sample template
    sample_df = sample_for_manual_review(scr, n_per_bucket=20)
    sample_df.to_csv("data/validation/manual_review_sample.csv", index=False)
    
    typer.echo(f"[+] Evaluation reports generated in {out_dir}.")

@app.command()
def export_redacted(
    scores: str = "data/processed/candidate_scores.parquet",
    candidates: str = "data/processed/candidate_observations.parquet",
    persistence: str = "data/processed/persistence_metrics.csv",
    out_dir: str = "data/redacted",
):
    typer.echo("[+] Running export-redacted...")
    scr = pd.read_parquet(scores)
    cand = pd.read_parquet(candidates)
    pers = pd.read_csv(persistence)
    
    # Redact candidates IPs
    redacted_cand = redact_candidate_table(cand)
    # Combine scores with redacted IPs
    # IP is present in candidate observations, map it
    redacted_scores = scr.copy()
    if not redacted_cand.empty and "ip_redacted" in redacted_cand.columns:
        ip_map = redacted_cand.set_index("candidate_id")["ip_redacted"].to_dict()
        redacted_scores["ip_redacted"] = redacted_scores["candidate_id"].map(ip_map)
        
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    redacted_scores.to_csv(Path(out_dir) / "redacted_candidate_scores.csv", index=False)
    
    # Persistence is already redacted as it aggregates statistics by cluster
    pers.to_csv(Path(out_dir) / "redacted_persistence_metrics.csv", index=False)
    typer.echo(f"[+] Redacted tables exported to {out_dir}.")

if __name__ == "__main__":
    app()
