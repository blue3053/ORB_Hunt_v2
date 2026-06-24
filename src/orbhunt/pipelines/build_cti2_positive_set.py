from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
import re

import pandas as pd

from orbhunt.cti.cti2_manifest import iter_cti2_source_files, load_cti2_manifest
from orbhunt.cti.ioc_extractors import (
    DOMAIN_RE,
    IP_RE,
    extract_indicator_details,
    extract_iocs_from_file,
    refang,
)
from orbhunt.cti.label_policy import assign_label_tier, compute_training_weight
from orbhunt.cti.normalizers import normalize_indicator
from orbhunt.cti.validators import validate_indicator
from orbhunt.io_utils import calculate_file_hash
from orbhunt.logging_utils import get_logger
from orbhunt.pipelines.build_positive_set import (
    apply_dataset_metadata,
    build_dataset_metadata,
    deduplicate_indicators,
    export_positive_set,
    export_redacted_positive_set,
    write_dataset_manifest,
)
from orbhunt.schemas import parse_utc_datetime


logger = get_logger("build_cti2_positive_set")

HEX64_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
LINE_IP_RE = re.compile(
    r"^\s*(?P<value>(?:\d{1,3}(?:\[?\.\]?|\.)\d{1,3}(?:\[?\.\]?|\.)\d{1,3}(?:\[?\.\]?|\.)\d{1,3})(?::\d{1,5})?)"
)
DATE_FIELD_RE = re.compile(r"^(First Seen|Last Seen):\s*(\d{4}-\d{2}-\d{2})", re.IGNORECASE)
KADNAP_SECTION_DATE_RE = re.compile(
    r"(?:Active as of|Controlled Network Nodes as of)\s+(\d{1,2})/(\d{1,2})",
    re.IGNORECASE,
)

TIER_CAP = {
    "L1": "candidate_seed_only",
    "L2": "edge_relay_or_proxy_abuse",
}

TIER_PRIORITY = {
    "exclude": 0,
    "candidate_seed_only": 1,
    "botnet_c2_or_iot_c2": 2,
    "edge_relay_or_proxy_abuse": 3,
    "orb_confirmed": 4,
}


def _iso_start_of_day(value: str) -> str:
    parsed = parse_utc_datetime(value)
    if parsed is None:
        return ""
    return parsed.strftime("%Y-%m-%dT00:00:00Z")


def _append_note(existing: Any, addition: str) -> str:
    parts = [str(existing or "").strip(), addition.strip()]
    return "; ".join(part for part in parts if part)


def _source_date(source: Dict[str, Any]) -> str:
    pub = str(source.get("publication_date") or "").strip()
    if not pub:
        return ""
    if re.fullmatch(r"\d{4}-\d{2}$", pub):
        return f"{pub}-01T00:00:00Z"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}$", pub):
        return f"{pub}T00:00:00Z"
    try:
        return parse_utc_datetime(pub).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def _strip_candidate(value: str) -> str:
    return refang(value).strip(" \t\r\n,;()[]{}<>\"'`*?|\u00a0")


def _build_record(
    indicator_value: str,
    first_seen: Optional[str] = None,
    last_seen: Optional[str] = None,
    notes: str = "",
) -> Dict[str, Any]:
    record: Dict[str, Any] = {"indicator_value": indicator_value}
    if first_seen:
        record["first_seen"] = first_seen
    if last_seen:
        record["last_seen"] = last_seen
    if notes:
        record["notes"] = notes
    return record


def _parse_lumen_jdy_indicators(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    certs_seen = set()
    current: Optional[Dict[str, Any]] = None

    def flush_current() -> None:
        nonlocal current
        if current:
            records.append(current)
            current = None

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        ip_match = LINE_IP_RE.match(stripped)
        if ip_match:
            flush_current()
            indicator = _strip_candidate(ip_match.group("value"))
            current = _build_record(indicator, notes=f"Extracted from JDY block: {stripped}")
            continue

        date_match = DATE_FIELD_RE.match(stripped)
        if current and date_match:
            key = "first_seen" if date_match.group(1).lower().startswith("first") else "last_seen"
            current[key] = _iso_start_of_day(date_match.group(2))
            continue

        if "X509 SHA256 Fingerprint" in stripped:
            cert_match = HEX64_RE.search(stripped)
            if cert_match:
                cert = cert_match.group(0).lower()
                if current:
                    current["notes"] = _append_note(current.get("notes"), f"x509_sha256={cert}")
                if cert not in certs_seen:
                    certs_seen.add(cert)
                    records.append(
                        _build_record(
                            f"cert_sha256:{cert}",
                            notes="Extracted from JDY X509 SHA256 fingerprint",
                        )
                    )
            continue

        if "X509 SHA256 Fingerprint" not in stripped:
            for cert in HEX64_RE.findall(stripped):
                cert = cert.lower()
                if cert not in certs_seen:
                    certs_seen.add(cert)
                    records.append(
                        _build_record(
                            f"cert_sha256:{cert}",
                            notes="Extracted from JDY SHA256 indicator",
                        )
                    )

        for domain in DOMAIN_RE.findall(stripped):
            cleaned = _strip_candidate(domain).lower()
            ind_type, _, _, _ = extract_indicator_details(cleaned)
            if ind_type == "domain":
                records.append(
                    _build_record(cleaned, notes=f"Extracted from JDY domain line: {stripped}")
                )

    flush_current()
    return records


def _parse_lumen_kadnap_indicators(path: Path, source: Dict[str, Any]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    pub_dt = parse_utc_datetime(_source_date(source)) or datetime.now(timezone.utc)
    current_date: Optional[str] = None

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        section_date = KADNAP_SECTION_DATE_RE.search(stripped)
        if section_date:
            month = int(section_date.group(1))
            day = int(section_date.group(2))
            current_date = datetime(pub_dt.year, month, day, tzinfo=timezone.utc).strftime(
                "%Y-%m-%dT00:00:00Z"
            )
            continue

        ip_match = LINE_IP_RE.match(stripped)
        if ip_match:
            indicator = _strip_candidate(ip_match.group("value"))
            records.append(
                _build_record(
                    indicator,
                    first_seen=current_date,
                    last_seen=current_date,
                    notes=f"Extracted from KadNap section: {stripped}",
                )
            )

    return records


def extract_cti2_iocs_from_file(path: Path, source: Dict[str, Any]) -> List[Dict[str, Any]]:
    source_id = str(source.get("source_id") or "")
    if source_id == "lumen_jdy_2026" and path.suffix.lower() == ".txt":
        return _parse_lumen_jdy_indicators(path)
    if source_id == "lumen_kadnap_2026" and path.suffix.lower() == ".txt":
        return _parse_lumen_kadnap_indicators(path, source)
    return extract_iocs_from_file(str(path), source)


def _manifest_reference(raw_dir: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(raw_dir.resolve()))
    except ValueError:
        return str(path)


def _prepare_raw_record(
    raw: Dict[str, Any],
    source: Dict[str, Any],
    raw_dir: Path,
    path: Path,
) -> Dict[str, Any]:
    prepared = dict(raw)
    fallback_date = _source_date(source)

    prepared["source_id"] = source["source_id"]
    prepared["source_name"] = source["source_name"]
    prepared["confidence_default"] = source.get("confidence_default", 1.0)
    prepared["publication_date"] = source.get("publication_date") or fallback_date
    prepared["collection_date"] = datetime.now(timezone.utc)
    prepared["original_reference"] = _manifest_reference(raw_dir, path)
    prepared["raw_publishable"] = False

    if fallback_date and not prepared.get("first_seen") and not prepared.get("last_seen"):
        prepared["first_seen"] = fallback_date
        prepared["last_seen"] = fallback_date
        prepared["notes"] = _append_note(
            prepared.get("notes"),
            f"cti2 publication_date fallback applied: {fallback_date}",
        )

    source_note = str(source.get("notes") or "")
    prepared["notes"] = _append_note(prepared.get("notes"), source_note)
    return prepared


def _cap_label_for_cti2_tier(labeled: Dict[str, Any], source: Dict[str, Any]) -> Dict[str, Any]:
    classification = str(source.get("cti2_classification") or "").upper()
    cap = TIER_CAP.get(classification)
    if not cap:
        return labeled

    current = str(labeled.get("label_tier") or "exclude")
    if TIER_PRIORITY.get(current, 0) <= TIER_PRIORITY[cap]:
        return labeled

    labeled["label_tier"] = cap
    labeled["evidence_level"] = f"cti2_{classification.lower()}_manifest_prior"
    labeled["label_reason"] = (
        f"CTI2 manifest classification {classification} caps this indicator at {cap}"
    )
    labeled["orb_specificity"] = min(float(labeled.get("orb_specificity") or 0.0), 0.8)

    try:
        last_seen = parse_utc_datetime(labeled.get("last_seen"))
        collection = parse_utc_datetime(labeled.get("collection_date")) or datetime.now(timezone.utc)
        recency_days = max(0.0, (collection - last_seen).days) if last_seen else 0.0
    except Exception:
        recency_days = 0.0

    labeled["training_weight"] = compute_training_weight(
        cap,
        float(labeled.get("confidence_score") or 0.0),
        int(labeled.get("source_count") or 1),
        recency_days,
    )
    return labeled


def _write_excluded(records: Iterable[Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(list(records)).to_csv(path, index=False)


def run_build_cti2_positive_set(
    manifest_path: Path,
    raw_dir: Path,
    out_parquet: Path,
    redacted_out_csv: Path,
    source_id: Optional[str] = None,
    dataset_id: str = "cti2",
    dataset_role: str = "recent_detection_seed",
    lookback_window_years: str = "1-2",
    evaluation_as_of: Optional[str] = None,
    dataset_notes: str = "Recent ORB-focused CTI seed set used to test current ORB node observability.",
) -> Dict[str, int]:
    logger.info(
        "Starting build-cti2-positive-set pipeline",
        manifest=str(manifest_path),
        raw_dir=str(raw_dir),
        source_id=source_id,
    )

    sources = load_cti2_manifest(manifest_path, source_id=source_id)
    if not sources:
        logger.warning("No CTI2 sources found in manifest", manifest=str(manifest_path))
        return {"sources": 0, "raw": 0, "positive": 0, "excluded": 0}

    dataset_metadata = build_dataset_metadata(
        dataset_id,
        dataset_role,
        lookback_window_years,
        evaluation_as_of,
        dataset_notes,
    )
    source_ids = [str(source.get("source_id", "")) for source in sources]
    all_normalized: List[Dict[str, Any]] = []
    excluded_audit: List[Dict[str, Any]] = []
    raw_count = 0

    for source in sources:
        files = iter_cti2_source_files(source, raw_dir)
        if not files:
            logger.warning("No CTI2 source files found", source_id=source["source_id"])
            continue

        for path in files:
            file_hash = calculate_file_hash(path)
            raw_iocs = extract_cti2_iocs_from_file(path, source)
            raw_count += len(raw_iocs)
            logger.info(
                "Extracted CTI2 indicators",
                source_id=source["source_id"],
                path=str(path),
                count=len(raw_iocs),
            )

            for raw in raw_iocs:
                prepared = _prepare_raw_record(raw, source, raw_dir, path)
                normalized = normalize_indicator(prepared)
                normalized["provenance_input_file_hashes"] = file_hash
                normalized["provenance_pipeline_execution_time"] = datetime.now(timezone.utc)

                if not validate_indicator(normalized):
                    normalized["label_tier"] = "exclude"
                    normalized["evidence_level"] = "excluded_noise"
                    normalized["label_reason"] = (
                        "Exclusion: Failed quality controls or private/reserved IP range"
                    )
                    excluded_audit.append(normalized)
                    continue

                all_normalized.append(normalized)

    if not all_normalized and not excluded_audit:
        logger.warning("No CTI2 indicators collected.")
        stats = {"sources": len(sources), "raw": raw_count, "positive": 0, "excluded": 0}
        write_dataset_manifest(out_parquet.parent, dataset_metadata, stats, source_ids)
        return stats

    source_lookup = {source["source_id"]: source for source in sources}
    indicator_sources: Dict[str, List[str]] = {}
    for item in all_normalized:
        key = item.get("ip") or item.get("domain") or item.get("entity_key")
        indicator_sources.setdefault(key, []).append(item["source_name"])

    labeled_indicators: List[Dict[str, Any]] = []
    for item in all_normalized:
        key = item.get("ip") or item.get("domain") or item.get("entity_key")
        source = source_lookup.get(item["source_id"], {})
        corroboration = {"sources": sorted(set(indicator_sources.get(key, [])))}
        labeled = assign_label_tier(item, source, corroboration)
        labeled_indicators.append(_cap_label_for_cti2_tier(labeled, source))

    deduplicated = deduplicate_indicators(labeled_indicators)
    positives = [row for row in deduplicated if row.get("label_tier") != "exclude"]
    final_excluded = excluded_audit + [
        row for row in deduplicated if row.get("label_tier") == "exclude"
    ]
    positives = apply_dataset_metadata(positives, dataset_metadata)
    final_excluded = apply_dataset_metadata(final_excluded, dataset_metadata)

    export_positive_set(positives, str(out_parquet))
    export_redacted_positive_set(positives, str(redacted_out_csv))

    excluded_path = out_parquet.parent / "positive_set_excluded.csv"
    _write_excluded(final_excluded, excluded_path)

    anomalous = [row for row in deduplicated if row.get("warning")]
    if anomalous:
        unresolved_path = out_parquet.parent / "unresolved_claims.md"
        with unresolved_path.open("w", encoding="utf-8") as handle:
            handle.write(
                f"\n## CTI2 Date/Label Conflicts (Logged {datetime.now(timezone.utc).isoformat()})\n"
            )
            for row in anomalous:
                handle.write(
                    f"* **Entity:** `{row['entity_key']}` | **Sources:** {row['sources']} | "
                    f"**Warning:** {row['warning']}\n"
                )

    logger.info(
        "CTI2 positive set pipeline complete",
        sources=len(sources),
        raw=raw_count,
        positive=len(positives),
        excluded=len(final_excluded),
    )
    stats = {
        "sources": len(sources),
        "raw": raw_count,
        "positive": len(positives),
        "excluded": len(final_excluded),
    }
    write_dataset_manifest(out_parquet.parent, dataset_metadata, stats, source_ids)
    return stats
