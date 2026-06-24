import os
import json
from pathlib import Path
from datetime import datetime, timezone
import pandas as pd
from typing import List, Dict, Any, Optional
from orbhunt.config import AppConfig
from orbhunt.logging_utils import get_logger
from orbhunt.io_utils import (
    save_normalized_table, write_jsonl, read_jsonl_stream, calculate_file_hash
)
from orbhunt.censys.client import CensysClient
from orbhunt.censys.schema_probe import SchemaProbe, probe_censys_schema
from orbhunt.censys.historical_lookup import HistoricalLookup
from orbhunt.censys.response_parsers import parse_censys_host_response, get_nested_val
from orbhunt.features.extractors import FeatureExtractor
from orbhunt.schemas import PositiveLabel, CensysObservation, RawIndicator, FeatureVector, parse_utc_datetime

logger = get_logger("enrich_positive_censys")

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


def _dataset_context_from_positive_set(df: pd.DataFrame, dataset_id: str) -> Dict[str, str]:
    context = {column: _first_nonempty(df, column) for column in DATASET_COLUMNS}
    context["dataset_id"] = context.get("dataset_id") or dataset_id
    if not context.get("evaluation_as_of"):
        context["evaluation_as_of"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return context


def _apply_dataset_context(obj: Any, context: Dict[str, str]) -> None:
    for column in DATASET_COLUMNS:
        if hasattr(obj, column) and not getattr(obj, column, None):
            setattr(obj, column, context.get(column) or None)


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

def run_enrich_positive_with_censys(
    positive_set_path: Path,
    mode: str,
    snapshot_dir: Optional[Path] = None,
    config_path: Optional[Path] = None,
    out_path: Optional[Path] = None,
    redacted_out_path: Optional[Path] = None,
    window_days_before: int = 7,
    window_days_after: int = 7,
    dataset_id: str = "cti",
    historical_ip: bool = False,
):
    """
    Enriches positive indicators with historical Censys observations.
    Supports API mode, snapshot mode, and dry-run mode.
    """
    # Load config
    config_dir = config_path.parent if config_path else Path("configs")
    config = AppConfig(config_dir)
    
    # Update historical window configs dynamically
    if "historical_matching" not in config.censys:
        config.censys["historical_matching"] = {}
    config.censys["historical_matching"]["default_window_days_before"] = window_days_before
    config.censys["historical_matching"]["default_window_days_after"] = window_days_after
    
    dry_run = (mode == "dry-run")
    client = CensysClient(config, dry_run=dry_run)
    
    # 1. Schema Probing
    schema_map = probe_censys_schema()
    lookup = HistoricalLookup(config, client)

    logger.info(
        "Starting enrich-positive-censys pipeline",
        mode=mode,
        dataset_id=dataset_id,
        positive_set=str(positive_set_path),
    )

    # Load positive set from Parquet or its CSV companion.
    df_pos = None
    csv_path = positive_set_path.with_suffix(".csv")
    if positive_set_path.exists():
        try:
            df_pos = pd.read_parquet(positive_set_path)
        except Exception as e:
            logger.error("Failed to read positive set Parquet. Trying CSV companion.", error=str(e))
    if df_pos is None and csv_path.exists():
        df_pos = pd.read_csv(csv_path)
    if df_pos is None:
        logger.error(
            "Positive set not found. Run build-positive-set or build-cti2-positive-set first.",
            parquet=str(positive_set_path),
            csv=str(csv_path),
        )
        return

    dataset_context = _dataset_context_from_positive_set(df_pos, dataset_id)

    indicators_for_lookup: List[RawIndicator] = []
    positive_labels: List[PositiveLabel] = []
    unresolved_claims = []

    for _, row in df_pos.iterrows():
        # Clean NaN values
        row_dict = {k: (None if pd.isna(v) else v) for k, v in row.items()}
        
        # Determine indicator_value and indicator_type from row
        ip = row_dict.get("ip")
        jarm = row_dict.get("jarm")
        cert = row_dict.get("cert_fingerprint_sha256")
        domain = row_dict.get("domain")
        
        ind_type = "ip"
        ind_val = ip
        if not ip:
            if cert:
                ind_type = "cert"
                ind_val = cert
            elif jarm:
                ind_type = "jarm"
                ind_val = jarm
            elif domain:
                ind_type = "domain"
                ind_val = domain
        elif row_dict.get("port"):
            ind_type = "ip_port"

        # Reconstruct approximate RawIndicator for lookup
        first_seen_dt = parse_utc_datetime(row_dict.get("first_seen"))
        last_seen_dt = parse_utc_datetime(row_dict.get("last_seen"))
        pub_date_dt = parse_utc_datetime(row_dict.get("publication_date"))

        # Time-window logic anchor check
        if not first_seen_dt and not last_seen_dt and not pub_date_dt:
            logger.warning("Skipping indicator: no valid date found.", indicator=ind_val)
            unresolved_claims.append({
                "entity": ind_val,
                "reason": "Missing all date anchors (first_seen, last_seen, publication_date)"
            })
            continue

        try:
            ind = RawIndicator(
                source_id=row_dict.get("source_id") or "dummy",
                source_name=row_dict.get("source_name") or str(row_dict.get("sources", "")).split(",")[0].strip() or "dummy",
                indicator_type=ind_type,
                indicator_value=ind_val,
                port=int(row_dict["port"]) if (row_dict.get("port") is not None and not pd.isna(row_dict["port"])) else None,
                protocol=row_dict.get("protocol"),
                first_seen=first_seen_dt,
                last_seen=last_seen_dt,
                publication_date=pub_date_dt,
                collection_date=parse_utc_datetime(row_dict.get("collection_date")),
                notes=row_dict.get("notes"),
                provenance_input_file_hashes=row_dict.get("provenance_input_file_hashes") or ""
            )
            indicators_for_lookup.append(ind)
            
            # Also keep positive labels list for FeatureExtractor
            pl = PositiveLabel(
                dataset_id=dataset_context.get("dataset_id"),
                dataset_role=dataset_context.get("dataset_role"),
                lookback_window_years=dataset_context.get("lookback_window_years"),
                evaluation_as_of=dataset_context.get("evaluation_as_of"),
                dataset_notes=dataset_context.get("dataset_notes"),
                indicator_id=row_dict.get("indicator_id") or "dummy",
                entity_key=row_dict.get("entity_key") or f"{ind_val}::tcp",
                entity_type=row_dict.get("entity_type") or ind_type,
                ip=ip or "",
                port=ind.port,
                protocol=ind.protocol,
                label_tier=row_dict.get("label_tier") or "exclude",
                label_reason=row_dict.get("label_reason") or "",
                confidence_score=float(row_dict.get("confidence_score") or 0.0),
                orb_specificity=row_dict.get("orb_specificity") or 0.0,
                evidence_level=row_dict.get("evidence_level") or "excluded_noise",
                first_seen=first_seen_dt,
                last_seen=last_seen_dt,
                sources=row_dict.get("sources") or "",
                source_count=int(row_dict.get("source_count") or 1),
                publish_raw_allowed=bool(row_dict.get("raw_publishable")),
                training_weight=float(row_dict.get("training_weight") or 0.0),
                provenance_input_file_hashes=ind.provenance_input_file_hashes
            )
            positive_labels.append(pl)
        except Exception as e:
            logger.error("Failed to map positive set row to RawIndicator/PositiveLabel", indicator=ind_val, error=str(e))

    observations: List[CensysObservation] = []
    response_date = dataset_context.get("evaluation_as_of") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    raw_responses_dir = Path("data/raw/censys") / dataset_context["dataset_id"] / "responses"
    raw_responses_dir.mkdir(parents=True, exist_ok=True)
    raw_responses_path = raw_responses_dir / f"{response_date}-responses.jsonl"

    if mode == "snapshot":
        # 2. Local Snapshot Mode
        if not snapshot_dir or not snapshot_dir.exists():
            logger.error("Snapshot directory not found.", path=str(snapshot_dir))
            return
            
        snapshot_files = []
        for ext in ("*.jsonl", "*.json", "*.parquet", "*.csv"):
            snapshot_files.extend(snapshot_dir.glob(ext))
            
        logger.info("Scanning local snapshot files", count=len(snapshot_files), path=str(snapshot_dir))
        
        # Build lookup maps for fast matching
        ip_map = {}
        cert_map = {}
        jarm_map = {}
        for ind in indicators_for_lookup:
            if ind.indicator_type in ("ip", "ip:port", "ip_port"):
                ip_map.setdefault(ind.indicator_value, []).append(ind)
            elif ind.indicator_type in ("cert", "cert_fingerprint_sha256", "cert_fingerprint"):
                cert_map.setdefault(ind.indicator_value, []).append(ind)
            elif ind.indicator_type == "jarm":
                jarm_map.setdefault(ind.indicator_value, []).append(ind)

        for snap_file in snapshot_files:
            snapshot_hash = calculate_file_hash(snap_file)
            logger.info("Streaming snapshot file", file=snap_file.name)
            
            for raw_row in read_jsonl_stream(snap_file):
                row_ip = raw_row.get("ip")
                matched_inds = []
                
                # IP Match
                if row_ip in ip_map:
                    matched_inds.extend(ip_map[row_ip])
                    
                # Cert & JARM Match
                row_certs = []
                row_jarms = []
                for s in raw_row.get("services", []):
                    cert_fp = get_nested_val(s, schema_map.get("tls_cert_fingerprint", "tls.certificate.parsed.fingerprint_sha256"))
                    if cert_fp:
                        row_certs.append(cert_fp)
                    jarm_val = get_nested_val(s, schema_map.get("tls_jarm", "tls.jarm"))
                    if jarm_val:
                        row_jarms.append(jarm_val)
                        
                for rc in row_certs:
                    if rc in cert_map:
                        matched_inds.extend(cert_map[rc])
                for rj in row_jarms:
                    if rj in jarm_map:
                        matched_inds.extend(jarm_map[rj])

                # Deduplicate matches without requiring Pydantic models to be hashable.
                deduped_inds = []
                seen_match_keys = set()
                for matched_ind in matched_inds:
                    match_key = (
                        matched_ind.indicator_type,
                        matched_ind.indicator_value,
                        matched_ind.port,
                        matched_ind.protocol,
                    )
                    if match_key not in seen_match_keys:
                        seen_match_keys.add(match_key)
                        deduped_inds.append(matched_ind)
                matched_inds = deduped_inds
                
                for ind in matched_inds:
                    start_w, end_w, _ = lookup.get_lookup_window(ind)
                    obs_list = parse_censys_host_response(
                        raw_response=raw_row,
                        ip=row_ip or "",
                        lookup_time=datetime.now(timezone.utc),
                        schema_map=schema_map,
                        start_window=start_w,
                        end_window=end_w,
                        input_file_hash=ind.provenance_input_file_hashes,
                        target_port=ind.port,
                        target_protocol=ind.protocol,
                        indicator_type=ind.indicator_type
                    )
                    for o in obs_list:
                        _apply_dataset_context(o, dataset_context)
                        o.censys_snapshot_id = snapshot_hash[:12]
                        o.raw_response_path = str(snap_file)
                        observations.append(o)
                        
                    # Save raw response
                    write_jsonl([raw_row], raw_responses_path)

    elif mode == "api":
        # 3. API Mode
        logger.info("Executing API-based Censys lookup", historical_ip=historical_ip)
        
        # Split into IP indicators and other observables
        ip_indicators = []
        other_indicators = []
        for ind in indicators_for_lookup:
            if ind.indicator_type in ("ip", "ip:port", "ip_port"):
                ip_indicators.append(ind)
            else:
                other_indicators.append(ind)
                
        ip_observations = []
        if historical_ip:
            if ip_indicators:
                logger.info("Triggering individual queries for IP indicators using historical view (at_time)", count=len(ip_indicators))
                for ind in ip_indicators:
                    obs_list = lookup.lookup_indicator(ind, schema_map)
                    ip_observations.extend(obs_list)
        else:
            # Bulk query IP indicators (current state search)
            if ip_indicators:
                logger.info("Triggering bulk query for IP indicators (current state search)", count=len(ip_indicators))
                ip_observations = lookup.lookup_indicators_bulk(ip_indicators, schema_map)
        
        # Individually query other observables
        other_observations = []
        if other_indicators:
            logger.info("Triggering individual queries for non-IP indicators", count=len(other_indicators))
            for ind in other_indicators:
                obs_list = lookup.lookup_indicator(ind, schema_map)
                other_observations.extend(obs_list)
                
        # Combine all observations
        api_observations = ip_observations + other_observations
        
        for o in api_observations:
            _apply_dataset_context(o, dataset_context)
            raw_repr = {
                "ip": o.ip,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "services": [
                    {
                        "port": o.port,
                        "transport_protocol": o.transport,
                        "service_name": o.service_name,
                        "observed_at": o.observation_time.isoformat() if o.observation_time else None,
                        "banner": o.banner,
                        "tls": {
                            "jarm": o.tls_jarm,
                            "certificate": {
                                "parsed": {
                                    "fingerprint_sha256": o.tls_cert_fingerprint_sha256,
                                    "validity": {
                                        "start": o.tls_cert_not_before.isoformat() if o.tls_cert_not_before else None,
                                        "end": o.tls_cert_not_after.isoformat() if o.tls_cert_not_after else None
                                    },
                                    "subject": {"dn": o.tls_cert_subject},
                                    "issuer": {"dn": o.tls_cert_issuer}
                                }
                            }
                        } if o.tls_cert_fingerprint_sha256 or o.tls_jarm else None
                    }
                ],
                "autonomous_system": {
                    "asn": o.asn,
                    "name": o.as_name
                },
                "location": {
                    "country": o.country,
                    "formatted_location": o.location
                }
            }
            write_jsonl([raw_repr], raw_responses_path)
            
            o.raw_response_path = str(raw_responses_path)
            observations.append(o)
            
            # Check for errors
            if not o.parsed_ok:
                unresolved_claims.append({
                    "entity": o.ip or o.entity_key,
                    "reason": f"Failed Censys query: {o.parse_errors}"
                })

    else:
        # 4. Dry-run Mode
        logger.info("Executing dry-run mode, printing planned lookups and simulating mock data")
        for ind in indicators_for_lookup:
            logger.info("Planned Lookup", indicator=ind.indicator_value, type=ind.indicator_type, port=ind.port)
            
            # Simulate mock observations
            mock_raw = {
                "ip": ind.indicator_value if ind.indicator_type in ("ip", "ip:port", "ip_port") else "198.51.100.42",
                "autonomous_system": {"asn": 15169, "name": "Google LLC"},
                "location": {"country": "United States", "country_code": "US", "city": "Mountain View"},
                "last_updated_at": (ind.first_seen or datetime.now(timezone.utc)).isoformat(),
                "services": [
                    {
                        "port": ind.port or 443,
                        "transport_protocol": ind.protocol or "TCP",
                        "service_name": "HTTP",
                        "observed_at": (ind.first_seen or datetime.now(timezone.utc)).isoformat(),
                        "banner": "dry-run mock server",
                        "tls": {
                            "jarm": "jarm_hash_12345",
                            "certificate": {
                                "parsed": {
                                    "fingerprint_sha256": "cert_hash_12345",
                                    "validity": {
                                        "start": "2023-09-01T00:00:00Z",
                                        "end": "2023-11-01T00:00:00Z"
                                    },
                                    "subject": {"dn": "CN=mockdevice.net"},
                                    "issuer": {"dn": "CN=MockCA"}
                                }
                            }
                        }
                    }
                ]
            }
            start_w, end_w, _ = lookup.get_lookup_window(ind)
            obs_list = parse_censys_host_response(
                raw_response=mock_raw,
                ip=mock_raw["ip"],
                lookup_time=datetime.now(timezone.utc),
                schema_map=schema_map,
                start_window=start_w,
                end_window=end_w,
                input_file_hash=ind.provenance_input_file_hashes,
                target_port=ind.port,
                target_protocol=ind.protocol,
                indicator_type=ind.indicator_type
            )
            for o in obs_list:
                _apply_dataset_context(o, dataset_context)
                o.raw_response_path = "dry_run_simulation"
                observations.append(o)

    # 5. Extract Feature Vectors
    logger.info("Extracting feature vectors from observations", count=len(observations))
    extractor = FeatureExtractor(
        positive_labels=positive_labels,
        positive_observations=observations,
        config=config
    )
    
    feature_vectors: List[FeatureVector] = []
    ip_times = {}
    for o in observations:
        ip_times.setdefault(o.ip, []).append(o.observation_time)
        
    for o in observations:
        fv = extractor.extract_features(o, all_obs_times_for_ip=ip_times.get(o.ip))
        feature_vectors.append(fv)

    # Export outputs
    if not observations:
        logger.warning("No Censys observations parsed.")
        return

    # A. Save Observations Parquet
    df_obs = pd.DataFrame([o.model_dump() for o in observations])
    obs_parquet = positive_set_path.parent / "positive_censys_observations.parquet"
    try:
        df_obs.to_parquet(obs_parquet, index=False)
    except Exception as e:
        logger.warning("Failed to write observations Parquet. CSV output remains available.", error=str(e))
    df_obs.to_csv(obs_parquet.with_suffix(".csv"), index=False)
    logger.info("Exported positive Censys observations", count=len(observations), path=str(obs_parquet))

    # B. Save Feature Vectors Parquet
    df_fv = pd.DataFrame([fv.model_dump() for fv in feature_vectors])
    fv_parquet = Path(out_path or (positive_set_path.parent / "positive_feature_vectors.parquet"))
    fv_parquet.parent.mkdir(parents=True, exist_ok=True)
    try:
        df_fv.to_parquet(fv_parquet, index=False)
    except Exception as e:
        logger.warning("Failed to write feature vector Parquet. CSV output remains available.", error=str(e))
    df_fv.to_csv(fv_parquet.with_suffix(".csv"), index=False)
    logger.info("Exported positive feature vectors", count=len(feature_vectors), path=str(fv_parquet))

    # C. Save Redacted CSV
    redacted_records = []
    for fv in feature_vectors:
        rec = fv.model_dump()
        # Redact if raw_publishable is False (non-publishable)
        if not rec.get("raw_publishable"):
            ip_val = str(rec.get("ip") or "").strip()
            if ip_val:
                redacted_ip = redact_ipv6(ip_val) if ":" in ip_val else redact_ipv4(ip_val)
                rec["ip"] = redacted_ip
                if ip_val in rec["entity_key"]:
                    rec["entity_key"] = rec["entity_key"].replace(ip_val, redacted_ip)
        redacted_records.append(rec)
        
    df_red = pd.DataFrame(redacted_records)
    red_csv = Path(
        redacted_out_path
        or (Path("data/redacted") / dataset_context["dataset_id"] / "positive_feature_vectors_redacted.csv")
    )
    red_csv.parent.mkdir(parents=True, exist_ok=True)
    df_red.to_csv(red_csv, index=False)
    logger.info("Exported redacted positive feature vectors", count=len(redacted_records), path=str(red_csv))

    # D. Log unresolved claims
    unresolved_path = positive_set_path.parent / "unresolved_claims.md"
    if unresolved_claims:
        unresolved_path.parent.mkdir(parents=True, exist_ok=True)
        with open(unresolved_path, "a", encoding="utf-8") as f:
            f.write(f"\n## Censys Lookup Unresolved Claims (Logged {datetime.now(timezone.utc).isoformat()})\n")
            for item in unresolved_claims:
                f.write(f"* **Entity:** `{item.get('entity')}` | **Reason:** {item.get('reason')}\n")
        logger.info("Logged unresolved claims", path=str(unresolved_path))

    logger.info("enrich-positive-censys pipeline complete.")
