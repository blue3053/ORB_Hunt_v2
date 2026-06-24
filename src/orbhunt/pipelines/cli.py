import argparse
import sys
from pathlib import Path
from orbhunt.logging_utils import setup_logging


def processed_dataset_path(dataset_id: str, filename: str) -> Path:
    return Path("data") / "processed" / dataset_id / filename


def redacted_dataset_path(dataset_id: str, filename: str) -> Path:
    return Path("data") / "redacted" / dataset_id / filename


def add_dataset_metadata_args(parser, dataset_id: str, role: str, lookback: str, notes: str):
    parser.add_argument("--dataset-id", default=dataset_id, help="Dataset/cohort identifier, such as cti or cti2")
    parser.add_argument("--dataset-role", default=role, help="Dataset role for paper comparisons")
    parser.add_argument("--lookback-window-years", default=lookback, help="Nominal CTI lookback window in years")
    parser.add_argument("--evaluation-as-of", default=None, help="Evaluation date in YYYY-MM-DD format")
    parser.add_argument("--dataset-notes", default=notes, help="Short dataset note stored in outputs")


def main():
    parser = argparse.ArgumentParser(
        description="ORBHunt Pipeline CLI: defensive research data pipeline for ORBHunt infrastructure analysis."
    )
    parser.add_argument("--log-level", default="INFO", help="Logging level (DEBUG, INFO, WARNING, ERROR)")
    
    subparsers = parser.add_subparsers(dest="command", required=True, help="Sub-command to run")

    # Command 1: build-positive-set
    p_build = subparsers.add_parser("build-positive-set", help="Aggregates and normalizes raw CTI feeds")
    p_build.add_argument("--sources", type=Path, default=Path("data_registry/positive_sources.csv"), help="Sources registry CSV")
    p_build.add_argument("--raw-dir", type=Path, default=Path("data/raw/cti"), help="Raw indicators CTI directory")
    p_build.add_argument("--out", type=Path, default=processed_dataset_path("cti", "positive_set.parquet"), help="Output positive set Parquet target")
    p_build.add_argument("--redacted-out", type=Path, default=redacted_dataset_path("cti", "positive_set_redacted.csv"), help="Output redacted positive set CSV")
    p_build.add_argument("--policy", type=Path, default=Path("configs/labeling_policy.yaml"), help="Policy YAML path")
    p_build.add_argument("--dry-run", action="store_true", help="Execute in dry-run mode")
    p_build.add_argument("--source-id", type=str, default=None, help="Filter to only compile indicators from a specific source ID")
    add_dataset_metadata_args(
        p_build,
        "cti",
        "historical_baseline",
        "2-3",
        "Older CTI baseline used to test whether historical ORB indicators are still observable.",
    )

    # Command 1b: build-cti2-positive-set
    p_build_cti2 = subparsers.add_parser(
        "build-cti2-positive-set",
        help="Aggregates and normalizes CTI2 ORB report indicators into separate CTI2 outputs",
    )
    p_build_cti2.add_argument(
        "--manifest",
        type=Path,
        default=Path("data/raw/cti2/ORB 보고서.xlsx"),
        help="CTI2 manifest workbook",
    )
    p_build_cti2.add_argument(
        "--raw-dir",
        type=Path,
        default=Path("data/raw/cti2"),
        help="CTI2 raw report directory",
    )
    p_build_cti2.add_argument(
        "--out",
        type=Path,
        default=Path("data/processed/cti2/positive_set.parquet"),
        help="Output CTI2 positive set Parquet target; CSV fallback is written next to it when pyarrow is unavailable",
    )
    p_build_cti2.add_argument(
        "--redacted-out",
        type=Path,
        default=Path("data/redacted/cti2/positive_set_redacted.csv"),
        help="Output CTI2 redacted positive set CSV",
    )
    p_build_cti2.add_argument(
        "--source-id",
        type=str,
        default=None,
        help="Filter to only compile indicators from a specific CTI2 source ID",
    )
    add_dataset_metadata_args(
        p_build_cti2,
        "cti2",
        "recent_detection_seed",
        "1-2",
        "Recent ORB-focused CTI seed set used to test current ORB node observability.",
    )

    # Command 2: enrich-positive-censys
    p_enrich = subparsers.add_parser("enrich-positive-censys", help="Matches positive indicators to Censys historical observations")
    p_enrich.add_argument("--dataset-id", default="cti", help="Dataset/cohort identifier to enrich")
    p_enrich.add_argument("--positive-set", type=Path, default=None, help="Input positive set Parquet; defaults to data/processed/<dataset-id>/positive_set.parquet")
    p_enrich.add_argument("--mode", choices=["api", "snapshot", "dry-run"], default="api", help="Execution mode")
    p_enrich.add_argument("--snapshot-dir", type=Path, default=Path("data/raw/censys/snapshots"), help="Local snapshots directory")
    p_enrich.add_argument("--config", type=Path, default=Path("configs/censys.yaml"), help="Censys configuration file")
    p_enrich.add_argument("--out", type=Path, default=None, help="Output feature vectors Parquet; defaults to data/processed/<dataset-id>/positive_feature_vectors.parquet")
    p_enrich.add_argument("--redacted-out", type=Path, default=None, help="Output redacted feature vectors CSV; defaults to data/redacted/<dataset-id>/positive_feature_vectors_redacted.csv")
    p_enrich.add_argument("--window-days-before", type=int, default=7, help="Window days before")
    p_enrich.add_argument("--window-days-after", type=int, default=7, help="Window days after")
    p_enrich.add_argument("--historical-ip", action="store_true", help="Force individual historical lookup (using at_time) for IP indicators in API mode instead of bulk current lookup")

    # Command 3: collect-candidates
    p_collect = subparsers.add_parser("collect-candidates", help="Performs adaptive pivoting to collect candidate hosts")
    p_collect.add_argument("--dataset-id", default="cti", help="Dataset/cohort identifier to use as seed")
    p_collect.add_argument("--config-dir", type=Path, default=Path("configs"), help="Configuration directory")
    p_collect.add_argument("--output-dir", type=Path, default=Path("data"), help="Data output directory")
    p_collect.add_argument("--local-snapshot", type=Path, help="Path to local Censys snapshot JSONL file")
    p_collect.add_argument("--dry-run", action="store_true", help="Execute API calls in dry-run/simulated mode")

    # Command 4: run-stage1-stage2
    p_run = subparsers.add_parser("run-stage1-stage2", help="Runs Stage 1 allowlist filtering and Stage 2 scoring")
    p_run.add_argument("--dataset-id", default="cti", help="Dataset/cohort identifier to score")
    p_run.add_argument("--config-dir", type=Path, default=Path("configs"), help="Configuration directory")
    p_run.add_argument("--output-dir", type=Path, default=Path("data"), help="Data output directory")



    args = parser.parse_args()
    setup_logging(args.log_level)

    if args.command == "build-positive-set":
        from orbhunt.pipelines.build_positive_set import run_build_positive_set_refined

        run_build_positive_set_refined(
            args.sources,
            args.raw_dir,
            args.out,
            args.redacted_out,
            args.policy,
            args.dry_run,
            args.source_id,
            args.dataset_id,
            args.dataset_role,
            args.lookback_window_years,
            args.evaluation_as_of,
            args.dataset_notes,
        )
    elif args.command == "build-cti2-positive-set":
        from orbhunt.pipelines.build_cti2_positive_set import run_build_cti2_positive_set

        run_build_cti2_positive_set(
            args.manifest,
            args.raw_dir,
            args.out,
            args.redacted_out,
            args.source_id,
            args.dataset_id,
            args.dataset_role,
            args.lookback_window_years,
            args.evaluation_as_of,
            args.dataset_notes,
        )
    elif args.command == "enrich-positive-censys":
        from orbhunt.pipelines.enrich_positive_with_censys import run_enrich_positive_with_censys

        positive_set = args.positive_set or processed_dataset_path(args.dataset_id, "positive_set.parquet")
        out = args.out or processed_dataset_path(args.dataset_id, "positive_feature_vectors.parquet")
        redacted_out = args.redacted_out or redacted_dataset_path(args.dataset_id, "positive_feature_vectors_redacted.csv")
        run_enrich_positive_with_censys(
            positive_set,
            args.mode,
            args.snapshot_dir,
            args.config,
            out,
            redacted_out,
            args.window_days_before,
            args.window_days_after,
            args.dataset_id,
            historical_ip=args.historical_ip,
        )
    elif args.command == "collect-candidates":
        from orbhunt.pipelines.collect_candidates import run_collect_candidates

        run_collect_candidates(args.config_dir, args.output_dir, args.local_snapshot, args.dry_run, args.dataset_id)
    elif args.command == "run-stage1-stage2":
        from orbhunt.pipelines.run_stage1_stage2 import run_pipeline_stage1_stage2

        run_pipeline_stage1_stage2(args.config_dir, args.output_dir, args.dataset_id)


if __name__ == "__main__":
    main()
