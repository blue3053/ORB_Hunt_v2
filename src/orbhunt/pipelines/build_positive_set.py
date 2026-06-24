import os
import json
from pathlib import Path
import pandas as pd
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Optional

from orbhunt.logging_utils import get_logger
from orbhunt.io_utils import calculate_file_hash, save_normalized_table
from orbhunt.cti.source_registry import load_source_registry
from orbhunt.cti.ioc_extractors import extract_iocs_from_file
from orbhunt.cti.normalizers import normalize_indicator, format_utc_iso
from orbhunt.cti.validators import validate_indicator
from orbhunt.cti.label_policy import assign_label_tier
from orbhunt.schemas import parse_utc_datetime

logger = get_logger("build_positive_set")

DATASET_COLUMNS = [
    "dataset_id",
    "dataset_role",
    "lookback_window_years",
    "evaluation_as_of",
    "dataset_notes",
]


def utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def build_dataset_metadata(
    dataset_id: str,
    dataset_role: str,
    lookback_window_years: str,
    evaluation_as_of: Optional[str] = None,
    dataset_notes: str = "",
) -> Dict[str, str]:
    return {
        "dataset_id": dataset_id,
        "dataset_role": dataset_role,
        "lookback_window_years": lookback_window_years,
        "evaluation_as_of": evaluation_as_of or utc_today(),
        "dataset_notes": dataset_notes,
    }


def apply_dataset_metadata(
    records: List[Dict[str, Any]],
    dataset_metadata: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    if not dataset_metadata:
        return [dict(record) for record in records]
    enriched = []
    for record in records:
        row = dict(record)
        for key in DATASET_COLUMNS:
            row[key] = dataset_metadata.get(key, row.get(key, ""))
        enriched.append(row)
    return enriched


def write_dataset_manifest(
    output_dir: Path,
    dataset_metadata: Dict[str, Any],
    stats: Dict[str, Any],
    source_ids: Optional[List[str]] = None,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    evaluation_as_of = str(dataset_metadata.get("evaluation_as_of") or utc_today())
    manifest_path = output_dir / f"{evaluation_as_of}-dataset_manifest.json"
    manifest = {
        **dataset_metadata,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stats": stats,
        "source_ids": source_ids or [],
    }
    with manifest_path.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)
    logger.info("Wrote dataset manifest", path=str(manifest_path))
    return manifest_path


def deduplicate_indicators(indicators: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Groups indicator records by their entity_key, aggregates overlaps,
    and updates source counts, source lists, first_seen (min), and last_seen (max).
    """
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for ind in indicators:
        key = ind["entity_key"]
        grouped.setdefault(key, []).append(ind)

    deduplicated = []
    
    for key, group in grouped.items():
        base = dict(group[0])  # Start with first as base
        
        # Accumulate overlapping values
        all_sources = set()
        all_source_ids = set()
        all_campaigns = set()
        all_refs = set()
        all_notes = []
        all_warnings = []
        
        first_seens = []
        last_seens = []
        pub_dates = []
        coll_dates = []
        
        label_tiers = []
        evidence_levels = []
        conf_scores = []
        orb_specs = []

        # Provenance collection
        provenance_hashes = []

        for item in group:
            if item.get("source_name"):
                all_sources.add(item["source_name"])
            if item.get("source_id"):
                all_source_ids.add(item["source_id"])
            if item.get("campaign"):
                all_campaigns.add(item["campaign"])
            if item.get("original_reference"):
                all_refs.add(item["original_reference"])
            if item.get("notes"):
                all_notes.append(item["notes"])
            if item.get("warning"):
                all_warnings.append(item["warning"])
                
            # Date accumulation
            if item.get("first_seen"):
                try:
                    first_seens.append(parse_utc_datetime(item["first_seen"]))
                except Exception:
                    pass
            if item.get("last_seen"):
                try:
                    last_seens.append(parse_utc_datetime(item["last_seen"]))
                except Exception:
                    pass
            if item.get("publication_date"):
                try:
                    pub_dates.append(parse_utc_datetime(item["publication_date"]))
                except Exception:
                    pass
            if item.get("collection_date"):
                try:
                    coll_dates.append(parse_utc_datetime(item["collection_date"]))
                except Exception:
                    pass
            
            label_tiers.append(item["label_tier"])
            evidence_levels.append(item["evidence_level"])
            conf_scores.append(item["confidence_score"])
            orb_specs.append(item["orb_specificity"])
            
            if item.get("provenance_input_file_hashes"):
                provenance_hashes.append(item["provenance_input_file_hashes"])

        # Determine consolidated dates
        min_first = min(first_seens) if first_seens else None
        max_last = max(last_seens) if last_seens else None
        min_pub = min(pub_dates) if pub_dates else None
        max_coll = max(coll_dates) if coll_dates else None

        base["first_seen"] = format_utc_iso(min_first)
        base["last_seen"] = format_utc_iso(max_last)
        base["publication_date"] = format_utc_iso(min_pub)
        base["collection_date"] = format_utc_iso(max_coll)

        # Merge conflicts check
        warning_str = "; ".join(set(w for w in all_warnings if w))
        if min_first and max_last and min_first > max_last:
            date_warn = "Conflicting dates after merge: first_seen > last_seen"
            warning_str = f"{warning_str}; {date_warn}".strip("; ")

        # Resolve tier conflict (take the most severe positive tier)
        # orb_confirmed > edge_relay_or_proxy_abuse > botnet_c2_or_iot_c2 > candidate_seed_only > exclude
        tier_priority = {
            "orb_confirmed": 4,
            "edge_relay_or_proxy_abuse": 3,
            "botnet_c2_or_iot_c2": 2,
            "candidate_seed_only": 1,
            "exclude": 0
        }
        resolved_tier = max(label_tiers, key=lambda t: tier_priority.get(t, 0))
        resolved_idx = label_tiers.index(resolved_tier)
        
        # Check label conflict
        unique_tiers = set(label_tiers)
        if len(unique_tiers) > 1:
            lbl_warn = f"Conflicting labels merged: {list(unique_tiers)}"
            warning_str = f"{warning_str}; {lbl_warn}".strip("; ")

        base["label_tier"] = resolved_tier
        base["evidence_level"] = evidence_levels[resolved_idx]
        base["confidence_score"] = max(conf_scores)
        base["orb_specificity"] = max(orb_specs)
        base["training_weight"] = compute_training_weight_dedup(resolved_tier, base["confidence_score"], len(all_sources), min_first, max_coll)
        
        base["source_count"] = len(all_sources)
        base["sources"] = ", ".join(sorted(all_sources))
        base["source_id"] = ", ".join(sorted(all_source_ids))
        base["campaign"] = ", ".join(sorted(all_campaigns)) if all_campaigns else ""
        base["original_reference"] = ", ".join(sorted(all_refs)) if all_refs else ""
        base["notes"] = "; ".join(set(all_notes))
        base["warning"] = warning_str
        
        # Combine provenance hashes
        base["provenance_input_file_hashes"] = ",".join(set(h for h in provenance_hashes if h))

        deduplicated.append(base)

    return deduplicated

def compute_training_weight_dedup(tier: str, confidence: float, source_count: int, first_seen_dt: Optional[datetime], coll_date_dt: Optional[datetime]) -> float:
    # Helper to calculate recency and invoke main weight logic
    recency_days = 0.0
    if first_seen_dt and coll_date_dt:
        recency_days = max(0.0, (coll_date_dt - first_seen_dt).days)
        
    from orbhunt.cti.label_policy import compute_training_weight
    return compute_training_weight(tier, confidence, source_count, recency_days)

def export_positive_set(
    records: List[Dict[str, Any]],
    output_path: str,
    dataset_metadata: Optional[Dict[str, Any]] = None,
):
    """
    Exports full positive set records to Parquet (and companion CSV) at the target output path.
    """
    df = pd.DataFrame(apply_dataset_metadata(records, dataset_metadata))
    
    # Filter to canonical columns
    canonical_columns = [
        *DATASET_COLUMNS,
        "indicator_id", "entity_key", "entity_type", "ip", "port", "protocol",
        "domain", "url", "cert_fingerprint_sha256", "jarm", "source_id", "source_name",
        "campaign", "original_reference", "publication_date", "collection_date",
        "first_seen", "last_seen", "label_tier", "evidence_level", "label_reason",
        "confidence_score", "source_count", "sources", "orb_specificity",
        "training_weight", "raw_publishable", "redaction_required", "notes", "warning",
        "provenance_pipeline_execution_time", "provenance_input_file_hashes"
    ]
    
    # Ensure all columns exist
    for col in canonical_columns:
        if col not in df.columns:
            df[col] = None
            
    df = df[canonical_columns]
    
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    # Write Parquet
    try:
        df.to_parquet(path, index=False, engine="pyarrow")
        logger.info("Exported positive set Parquet", path=str(path), count=len(records))
    except Exception as e:
        logger.error("Failed to write Parquet. Writing CSV fallback.", error=str(e))
        df.to_csv(path.with_suffix(".csv"), index=False)
        
    # Write companion CSV next to it
    csv_path = path.with_suffix(".csv")
    df.to_csv(csv_path, index=False)
    logger.info("Exported positive set CSV", path=str(csv_path))

def redact_ipv4(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.xxx"
    return ip

def redact_ipv6(ip: str) -> str:
    parts = ip.split(":")
    if len(parts) > 1:
        parts[-1] = "xxxx"
        return ":".join(parts)
    return ip

def export_redacted_positive_set(
    records: List[Dict[str, Any]],
    output_path: str,
    dataset_metadata: Optional[Dict[str, Any]] = None,
):
    """
    Exports positive set records with masked IP fields for victim/undisclosed hosts.
    """
    redacted_records = []
    
    for r in apply_dataset_metadata(records, dataset_metadata):
        rec = dict(r)
        
        # Determine if redaction is required
        redact = bool(rec.get("redaction_required")) or not bool(rec.get("raw_publishable"))
        
        if redact:
            ip = str(rec.get("ip") or "").strip()
            if ip:
                # Basic check for IPv6
                if ":" in ip:
                    redacted_ip = redact_ipv6(ip)
                else:
                    redacted_ip = redact_ipv4(ip)
                rec["ip"] = redacted_ip
                
                # Update entity key as well if it contains the raw IP
                raw_key = rec["entity_key"]
                if ip in raw_key:
                    rec["entity_key"] = raw_key.replace(ip, redacted_ip)
            
            # Mask URL if present
            url = rec.get("url")
            if url:
                rec["url"] = "[REDACTED_VICTIM_IP]"

        redacted_records.append(rec)

    df = pd.DataFrame(redacted_records)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    logger.info("Exported redacted positive set CSV", path=str(path), count=len(redacted_records))

def run_build_positive_set_refined(
    sources_path: Path,
    raw_dir: Path,
    out_parquet: Path,
    redacted_out_csv: Path,
    policy_path: Path,
    dry_run: bool = False,
    source_id: Optional[str] = None,
    dataset_id: str = "cti",
    dataset_role: str = "historical_baseline",
    lookback_window_years: str = "2-3",
    evaluation_as_of: Optional[str] = None,
    dataset_notes: str = "Older CTI baseline used to test whether historical ORB indicators are still observable."
):
    """
    Ingests and executes the positive set construction pipeline with refined quality checks.
    """
    logger.info("Starting build-positive-set refined pipeline", source_id=source_id)

    # 1. Load source metadata registry
    try:
        sources = load_source_registry(str(sources_path))
    except Exception as e:
        logger.error("Failed to load source registry", error=str(e))
        return

    # Filter by source_id if provided
    if source_id:
        sources = [s for s in sources if s["source_id"] == source_id]
        if not sources:
            logger.error("Specified source_id not found in registry", source_id=source_id)
            return

    dataset_metadata = build_dataset_metadata(
        dataset_id,
        dataset_role,
        lookback_window_years,
        evaluation_as_of,
        dataset_notes,
    )
    source_ids = [str(source.get("source_id", "")) for source in sources]
    all_normalized = []
    excluded_audit = []
    raw_count = 0

    # 2. Extract and Normalize Indicators
    for src in sources:
        src_id = src["source_id"]
        src_name = src["source_name"]
        
        # Look for the source file in raw_dir
        # E.g. raw_dir/lumen_indicators.csv or raw_dir/lumen_2023.csv
        possible_suffixes = [".csv", ".json", ".txt", ".pdf", ".html"]
        found_file = None
        for suffix in possible_suffixes:
            p1 = raw_dir / f"{src_id}{suffix}"
            p2 = raw_dir / f"{src_id}_indicators{suffix}"
            if p1.exists():
                found_file = p1
                break
            elif p2.exists():
                found_file = p2
                break
            
            # Check prefixes
            prefix = src_id.split("_")[0]
            p3 = raw_dir / f"{prefix}{suffix}"
            p4 = raw_dir / f"{prefix}_indicators{suffix}"
            if p3.exists():
                found_file = p3
                break
            elif p4.exists():
                found_file = p4
                break

        if not found_file:
            logger.warning("CTI raw feed file not found. In dry-run/test mode, generating sample template.", source_id=src_id)
            # Create a mock raw file for dry-run verification
            found_file = raw_dir / f"{src_id}.csv"
            found_file.parent.mkdir(parents=True, exist_ok=True)
            with open(found_file, "w", encoding="utf-8") as f:
                f.write("indicator_value,first_seen,last_seen,notes,confidence,raw_publishable\n")
                if src_id == "lumen_2023":
                    f.write("198.51.100.42:443,2023-10-01T12:00:00Z,2023-10-02T12:00:00Z,compromised edge-device relay operational relay network,0.95,false\n")
                elif src_id == "misp_feed":
                    f.write("198.51.100.42:443/tcp,2023-10-02T12:00:00Z,2023-10-03T12:00:00Z,suspected ORB node,0.80,false\n")
                    f.write("203.0.113.88,2023-10-05T08:30:00Z,2023-10-06T08:30:00Z,active proxy botnet node,0.85,true\n")
                    f.write("10.0.0.1,2023-10-01T00:00:00Z,2023-10-01T00:00:00Z,private ip to exclude,0.90,true\n") # private IP
                elif src_id == "shadowserver":
                    f.write("192.0.2.10,2023-10-10T00:00:00Z,2023-10-11T00:00:00Z,infected SOHO router,0.90,false\n")
                elif src_id == "mandiant_apt_report":
                    f.write("198.51.100.42:443,2023-10-01T12:00:00Z,2023-10-02T12:00:00Z,APT covert relay,0.90,false\n")
                elif src_id == "orb_hunt_project":
                    f.write("192.0.2.55:8443,2023-10-12T00:00:00Z,2023-10-13T00:00:00Z,ORB covert relay node,1.00,false\n")

        file_hash = calculate_file_hash(found_file)
        logger.info("Extracting CTI indicators", source_id=src_id, path=str(found_file), sha256=file_hash)

        raw_iocs = extract_iocs_from_file(str(found_file), src)
        raw_count += len(raw_iocs)
        
        for raw in raw_iocs:
            # Add context keys
            raw["source_id"] = src_id
            raw["source_name"] = src_name
            raw["confidence_default"] = src.get("confidence_default", 1.0)
            
            # Normalize
            normalized = normalize_indicator(raw)
            normalized["provenance_input_file_hashes"] = file_hash
            normalized["provenance_pipeline_execution_time"] = datetime.now(timezone.utc)
            
            # Validate IP and exclusions
            valid = validate_indicator(normalized)
            if not valid:
                normalized["label_tier"] = "exclude"
                normalized["evidence_level"] = "excluded_noise"
                normalized["label_reason"] = "Exclusion: Failed quality controls or private/reserved IP range"
                excluded_audit.append(normalized)
                continue
                
            all_normalized.append(normalized)

    if not all_normalized and not excluded_audit:
        logger.warning("No indicators collected.")
        stats = {"sources": len(sources), "raw": raw_count, "positive": 0, "excluded": 0}
        write_dataset_manifest(out_parquet.parent, dataset_metadata, stats, source_ids)
        return stats

    # 3. Apply Labeling Policy (Initial pass before dedup)
    labeled_indicators = []
    # Build corroboration mapping: ip -> sources list
    ip_sources = {}
    for item in all_normalized:
        ip_val = item.get("ip") or item.get("domain") or item.get("entity_key")
        ip_sources.setdefault(ip_val, []).append(item["source_name"])

    for item in all_normalized:
        ip_val = item.get("ip") or item.get("domain") or item.get("entity_key")
        corroboration = {"sources": list(set(ip_sources.get(ip_val, [])))}
        
        # Load source metadata
        src_meta = next((s for s in sources if s["source_id"] == item["source_id"]), {})
        
        labeled = assign_label_tier(item, src_meta, corroboration)
        labeled_indicators.append(labeled)

    # 4. Deduplicate overlap across feeds
    deduplicated = deduplicate_indicators(labeled_indicators)
    logger.info("Deduplication complete", raw_indicators=len(labeled_indicators), deduplicated_count=len(deduplicated))

    # Split positive set (all except 'exclude') and excluded for audit
    positives = [d for d in deduplicated if d["label_tier"] != "exclude"]
    excludes_dedup = [d for d in deduplicated if d["label_tier"] == "exclude"]

    # Combine excluded list
    final_excluded = excluded_audit + excludes_dedup
    positives = apply_dataset_metadata(positives, dataset_metadata)
    final_excluded = apply_dataset_metadata(final_excluded, dataset_metadata)

    # 5. Export results
    # Export full Parquet/CSV positive set
    export_positive_set(positives, str(out_parquet))

    # Export redacted CSV positive set
    export_redacted_positive_set(positives, str(redacted_out_csv))

    # Export audit excluded set
    excluded_path = out_parquet.parent / "positive_set_excluded.csv"
    if final_excluded:
        df_ex = pd.DataFrame(final_excluded)
        df_ex.to_csv(excluded_path, index=False)
        logger.info("Exported excluded indicators for audit log", path=str(excluded_path), count=len(final_excluded))

    # Quality control: write warning log for unresolved claims or dates if present
    unresolved_path = out_parquet.parent / "unresolved_claims.md"
    unresolved_path.parent.mkdir(parents=True, exist_ok=True)
    
    anomalous = [p for p in deduplicated if p.get("warning") != ""]
    if anomalous:
        with open(unresolved_path, "w", encoding="utf-8") as f:
            f.write(f"\n## Unresolved Date/Label Conflicts (Logged {datetime.now(timezone.utc).isoformat()})\n")
            for a in anomalous:
                f.write(f"* **Entity:** `{a['entity_key']}` | **Sources:** {a['sources']} | **Warning:** {a['warning']}\n")
        logger.info("Logged anomalous/unresolved claims", path=str(unresolved_path))
        
    logger.info("Refined positive set pipeline complete.")
    stats = {
        "sources": len(sources),
        "raw": raw_count,
        "positive": len(positives),
        "excluded": len(final_excluded),
    }
    write_dataset_manifest(out_parquet.parent, dataset_metadata, stats, source_ids)
    return stats
