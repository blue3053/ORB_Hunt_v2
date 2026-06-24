import os
from pathlib import Path
from datetime import datetime, timezone
import pandas as pd
from typing import List, Dict, Any, Optional
from orbhunt.config import AppConfig
from orbhunt.logging_utils import get_logger
from orbhunt.io_utils import save_normalized_table, write_jsonl, read_jsonl_stream
from orbhunt.censys.client import CensysClient
from orbhunt.censys.schema_probe import SchemaProbe
from orbhunt.censys.adaptive_pivots import AdaptivePivots
from orbhunt.censys.response_parsers import parse_censys_host_response
from orbhunt.schemas import PositiveLabel, CensysObservation

logger = get_logger("collect_candidates")

DATASET_COLUMNS = [
    "dataset_id",
    "dataset_role",
    "lookback_window_years",
    "evaluation_as_of",
    "dataset_notes",
]


def _first_nonempty(df: pd.DataFrame, column: str) -> str:
    if column not in df.columns:
        return ""
    values = df[column].dropna()
    for value in values:
        text = str(value).strip()
        if text and text.lower() not in ("none", "nan"):
            return text
    return ""


def _dataset_context_from_labels(df: pd.DataFrame, dataset_id: str) -> Dict[str, str]:
    context = {column: _first_nonempty(df, column) for column in DATASET_COLUMNS}
    context["dataset_id"] = context.get("dataset_id") or dataset_id
    if not context.get("evaluation_as_of"):
        context["evaluation_as_of"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return context


def _apply_dataset_context(obj, context: Dict[str, str]) -> None:
    for column in DATASET_COLUMNS:
        if hasattr(obj, column) and not getattr(obj, column, None):
            setattr(obj, column, context.get(column) or None)


def run_collect_candidates(
    config_dir: Path,
    output_dir: Path,
    local_snapshot_path: Optional[Path] = None,
    dry_run: bool = False,
    dataset_id: str = "cti",
):
    """
    Collects candidate host observations using adaptive pivots based on positive seed features.
    """
    config = AppConfig(config_dir)
    client = CensysClient(config, dry_run=dry_run)
    prober = SchemaProbe(client)
    schema_map = prober.probe_api_fields()
    pivoter = AdaptivePivots(config, client)

    logger.info("Starting collect-candidates pipeline", dry_run=dry_run, dataset_id=dataset_id)

    # 1. Load positive labels & observations
    dataset_processed_dir = output_dir / "processed" / dataset_id
    positives_parquet = dataset_processed_dir / "positive_set.parquet"
    censys_obs_parquet = dataset_processed_dir / "positive_censys_observations.parquet"
    
    df_labels = None
    if positives_parquet.exists():
        try:
            df_labels = pd.read_parquet(positives_parquet)
        except Exception as e:
            logger.warning("Failed to read positive_set.parquet, trying CSV", error=str(e))
            
    if df_labels is None:
        positives_csv = positives_parquet.with_suffix(".csv")
        if positives_csv.exists():
            df_labels = pd.read_csv(positives_csv)
            
    df_obs = None
    if censys_obs_parquet.exists():
        try:
            df_obs = pd.read_parquet(censys_obs_parquet)
        except Exception as e:
            logger.warning("Failed to read positive_censys_observations.parquet, trying CSV", error=str(e))
            
    if df_obs is None:
        censys_obs_csv = censys_obs_parquet.with_suffix(".csv")
        if censys_obs_csv.exists():
            df_obs = pd.read_csv(censys_obs_csv)

    # Legacy fallback for backwards compatibility
    if df_labels is None:
        legacy_labels = output_dir / "processed" / "positive_labels.csv"
        if legacy_labels.exists():
            df_labels = pd.read_csv(legacy_labels)
            
    if df_obs is None:
        legacy_obs = output_dir / "processed" / "censys_observations.csv"
        if legacy_obs.exists():
            df_obs = pd.read_csv(legacy_obs)

    if df_labels is None or df_obs is None:
        logger.error("Required positive set or observations files not found. Run previous stages first.")
        return

    dataset_context = _dataset_context_from_labels(df_labels, dataset_id)
    positive_labels = []
    for _, row in df_labels.iterrows():
        try:
            row_dict = {k: (None if pd.isna(v) else v) for k, v in row.items()}
            if "publish_raw_allowed" not in row_dict and "raw_publishable" in row_dict:
                row_dict["publish_raw_allowed"] = bool(row_dict["raw_publishable"])
            if "indicator_id" not in row_dict or row_dict["indicator_id"] is None:
                row_dict["indicator_id"] = "dummy"
            label = PositiveLabel(**row_dict)
            _apply_dataset_context(label, dataset_context)
            positive_labels.append(label)
        except Exception as e:
            logger.error("Failed to parse PositiveLabel row", error=str(e))
            
    positive_observations = []
    for _, row in df_obs.iterrows():
        try:
            row_dict = {k: (None if pd.isna(v) else v) for k, v in row.items()}
            obs = CensysObservation(**row_dict)
            _apply_dataset_context(obs, dataset_context)
            positive_observations.append(obs)
        except Exception as e:
            logger.error("Failed to parse CensysObservation row", error=str(e))

    # 2. Generate pivot queries
    queries = pivoter.generate_queries_from_seeds(positive_labels, positive_observations)
    logger.info("Generated adaptive pivot queries", count=len(queries))

    candidates: List[CensysObservation] = []
    response_date = dataset_context.get("evaluation_as_of") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    raw_candidates_path = output_dir / "raw" / "candidates" / dataset_id / f"{response_date}-candidate_responses.jsonl"
    raw_candidates_path.parent.mkdir(parents=True, exist_ok=True)

    # 3. Scan Local Snapshot or Run API queries
    if local_snapshot_path and local_snapshot_path.exists():
        logger.info("Scanning local snapshot for candidates out-of-core", path=str(local_snapshot_path))
        # Build query matchers for local scanning
        # Since local scanning is simulated for dry-run/mock, we can look up lines matching certs/JARMs
        jarm_set = {q["query_text"].split(":")[-1].strip() for q in queries if q["query_family"] == "tls_jarm"}
        cert_set = {q["query_text"].split(":")[-1].strip() for q in queries if q["query_family"] == "cert_fingerprint"}
        
        # Read file out-of-core
        match_count = 0
        for raw_row in read_jsonl_stream(local_snapshot_path):
            services = raw_row.get("services", [])
            matches_query = False
            for s in services:
                tls_data = s.get("tls", {})
                if tls_data.get("jarm") in jarm_set:
                    matches_query = True
                    break
                cert_fp = tls_data.get("certificate", {}).get("parsed", {}).get("fingerprint_sha256")
                if cert_fp in cert_set:
                    matches_query = True
                    break

            if matches_query:
                ip = raw_row.get("ip", "unknown")
                obs_list = parse_censys_host_response(
                    raw_response=raw_row,
                    ip=ip,
                    lookup_time=datetime.now(timezone.utc),
                    schema_map=schema_map,
                    start_window=datetime.now(timezone.utc) - timedelta_days(30),
                    end_window=datetime.now(timezone.utc) + timedelta_days(30)
                )
                candidates.extend(obs_list)
                for obs in obs_list:
                    _apply_dataset_context(obs, dataset_context)
                write_jsonl([raw_row], raw_candidates_path)
                match_count += 1
                
        logger.info("Local snapshot scanning for candidates complete", matches_found=match_count)
        
    else:
        # Execute queries via API (with dry-run/mock simulation)
        candidates = pivoter.execute_and_log_pivots(queries, schema_map)

    # If in dry-run mode and candidates is empty, write a few simulated candidates for testing downstream
    if dry_run and not candidates:
        logger.info("Dry-run: generating simulated candidates for verification.")
        simulated_obs = CensysObservation(
            dataset_id=dataset_context.get("dataset_id"),
            dataset_role=dataset_context.get("dataset_role"),
            lookback_window_years=dataset_context.get("lookback_window_years"),
            evaluation_as_of=dataset_context.get("evaluation_as_of"),
            dataset_notes=dataset_context.get("dataset_notes"),
            entity_key="203.0.113.88:443:tcp",
            ip="203.0.113.88",
            port=443,
            protocol="tcp",
            lookup_time=datetime.now(timezone.utc),
            observation_time=datetime.now(timezone.utc),
            matched_time_window=True,
            service_name="http",
            transport="TCP",
            banner="embedded router gateway",
            tls_jarm="27d3d21b21d21b200021d21b21d21b4431e21b",
            tls_cert_fingerprint_sha256="8a5f329910d64a2f8f7c9e011234abcd5678ef01",
            tls_cert_validity_days=15.0,
            tls_cert_subject="CN=CovertEdgeRouter",
            tls_cert_issuer="CN=CovertEdgeRouter",
            asn=12345,
            as_name="Residential Telecom ISP",
            country="US",
            location="New York, US",
            parsed_ok=True
        )
        candidates.append(simulated_obs)

    if not candidates:
        logger.warning("No candidates collected.")
        return

    for candidate in candidates:
        _apply_dataset_context(candidate, dataset_context)

    # Convert to dataframe and save
    records = [c.model_dump() for c in candidates]
    df_cand = pd.DataFrame(records)
    
    interim_path = output_dir / "interim" / dataset_id / "candidate_observations"
    processed_path = output_dir / "processed" / dataset_id / "candidate_observations"
    
    save_normalized_table(df_cand, interim_path)
    save_normalized_table(df_cand, processed_path)

    logger.info("Successfully collected candidates", total_candidates=len(candidates), output_path=str(processed_path))

def timedelta_days(days: int):
    from datetime import timedelta
    return timedelta(days=days)
