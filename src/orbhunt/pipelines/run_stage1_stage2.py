import os
from pathlib import Path
import pandas as pd
from typing import List, Dict, Any
from orbhunt.config import AppConfig
from orbhunt.logging_utils import get_logger
from orbhunt.io_utils import save_normalized_table
from orbhunt.schemas import PositiveLabel, CensysObservation, FeatureVector
from orbhunt.features.extractors import FeatureExtractor
from orbhunt.filters.allowlist import Allowlist
from orbhunt.filters.stage1_filter import Stage1Filter
from orbhunt.filters.stage2_scoring import Stage2Scoring

logger = get_logger("run_stage1_stage2")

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
    return context


def _apply_dataset_context(obj, context: Dict[str, str]) -> None:
    for column in DATASET_COLUMNS:
        if hasattr(obj, column) and not getattr(obj, column, None):
            setattr(obj, column, context.get(column) or None)


def run_pipeline_stage1_stage2(config_dir: Path, output_dir: Path, dataset_id: str = "cti"):
    """
    Executes Stage 1 filtering and Stage 2 scoring on candidate observations,
    producing final scored feature vectors.
    """
    config = AppConfig(config_dir)
    logger.info("Starting run-stage1-stage2 pipeline", dataset_id=dataset_id)

    # 1. Load positive sets for feature proximity calculations
    dataset_processed_dir = output_dir / "processed" / dataset_id
    positives_parquet = dataset_processed_dir / "positive_set.parquet"
    censys_obs_parquet = dataset_processed_dir / "positive_censys_observations.parquet"
    cand_obs_csv = dataset_processed_dir / "candidate_observations.csv"

    if not cand_obs_csv.exists():
        logger.error("Candidate observations file not found. Run collect-candidates first.", path=str(cand_obs_csv))
        return

    # Load labels (positive_set)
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

    # Legacy fallback
    if df_labels is None:
        legacy_labels = output_dir / "processed" / "positive_labels.csv"
        if legacy_labels.exists():
            df_labels = pd.read_csv(legacy_labels)

    positive_labels: List[PositiveLabel] = []
    dataset_context: Dict[str, str] = {"dataset_id": dataset_id}
    if df_labels is not None:
        dataset_context = _dataset_context_from_labels(df_labels, dataset_id)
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

    # Load positive observations
    df_pos_obs = None
    if censys_obs_parquet.exists():
        try:
            df_pos_obs = pd.read_parquet(censys_obs_parquet)
        except Exception as e:
            logger.warning("Failed to read positive_censys_observations.parquet, trying CSV", error=str(e))
            
    if df_pos_obs is None:
        censys_obs_csv = censys_obs_parquet.with_suffix(".csv")
        if censys_obs_csv.exists():
            df_pos_obs = pd.read_csv(censys_obs_csv)

    # Legacy fallback
    if df_pos_obs is None:
        legacy_obs = output_dir / "processed" / "censys_observations.csv"
        if legacy_obs.exists():
            df_pos_obs = pd.read_csv(legacy_obs)

    positive_observations: List[CensysObservation] = []
    if df_pos_obs is not None:
        for _, row in df_pos_obs.iterrows():
            try:
                row_dict = {k: (None if pd.isna(v) else v) for k, v in row.items()}
                obs = CensysObservation(**row_dict)
                _apply_dataset_context(obs, dataset_context)
                positive_observations.append(obs)
            except Exception as e:
                logger.error("Failed to parse CensysObservation row", error=str(e))

    # Load candidate observations
    df_cand_obs = pd.read_csv(cand_obs_csv)
    candidate_observations: List[CensysObservation] = []
    for _, row in df_cand_obs.iterrows():
        try:
            row_dict = {k: (None if pd.isna(v) else v) for k, v in row.items()}
            obs = CensysObservation(**row_dict)
            _apply_dataset_context(obs, dataset_context)
            candidate_observations.append(obs)
        except Exception as e:
            logger.error("Failed to parse candidate observation row", error=str(e))

    if not candidate_observations:
        logger.warning("No candidate observations to process.")
        return

    # 2. Extract Features
    extractor = FeatureExtractor(positive_labels, positive_observations)
    
    # Collect all observation times per IP for temporal checks
    ip_obs_times: Dict[str, List] = {}
    for obs in candidate_observations:
        if obs.ip and obs.observation_time:
            ip_obs_times.setdefault(obs.ip, []).append(obs.observation_time)

    feature_vectors: List[FeatureVector] = []
    for obs in candidate_observations:
        times = ip_obs_times.get(obs.ip, [])
        fv = extractor.extract_features(obs, all_obs_times_for_ip=times)
        feature_vectors.append(fv)

    # 3. Stage 1 Filtering
    allowlist = Allowlist(config)
    stage1 = Stage1Filter(allowlist)
    stage1.filter_candidates(feature_vectors)
    
    removed_count = sum(1 for f in feature_vectors if f.stage1_removed)
    logger.info("Stage 1 filtering complete", total_candidates=len(feature_vectors), removed=removed_count)

    # 4. Stage 2 Scoring
    stage2 = Stage2Scoring(config)
    stage2.score_candidates(feature_vectors)
    logger.info("Stage 2 scoring complete")

    # 5. Convert to dataframe and save
    records = [f.model_dump() for f in feature_vectors]
    df_fv = pd.DataFrame(records)
    
    processed_path = output_dir / "processed" / dataset_id / "feature_vectors"
    save_normalized_table(df_fv, processed_path)

    logger.info("Successfully finished Stage 1 and Stage 2 execution", output_path=str(processed_path))
