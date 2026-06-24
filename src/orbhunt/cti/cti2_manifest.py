from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from xml.etree import ElementTree as ET
import os
import re
import zipfile


EXCEL_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)

TIER_CONFIDENCE = {
    "L3": 0.95,
    "L2": 0.85,
    "L1": 0.75,
    "L0": 0.10,
}

TIER_CONTEXT = {
    "L3": "confirmed ORB covert relay network; compromised SOHO or edge-device infrastructure",
    "L2": "probable China-nexus ORB or edge relay infrastructure; suspected SOHO or router abuse",
    "L1": "suspected ORB-like botnet or router proxy infrastructure",
    "L0": "non-ORB benign or generic proxy reference data",
}


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _column_index(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _read_texts(element: ET.Element) -> str:
    chunks = []
    for child in element.iter():
        if _local_name(child.tag) == "t" and child.text:
            chunks.append(child.text)
    return "".join(chunks)


def _read_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    try:
        raw = zf.read("xl/sharedStrings.xml")
    except KeyError:
        return []
    root = ET.fromstring(raw)
    strings = []
    for item in root:
        if _local_name(item.tag) == "si":
            strings.append(_read_texts(item))
    return strings


def _cell_value(cell: ET.Element, shared_strings: List[str]) -> str:
    cell_type = cell.attrib.get("t")
    if cell_type == "inlineStr":
        return _read_texts(cell).strip()

    value = None
    for child in cell:
        if _local_name(child.tag) == "v":
            value = child.text
            break
    if value is None:
        return ""

    if cell_type == "s":
        try:
            return shared_strings[int(value)].strip()
        except (ValueError, IndexError):
            return ""
    return str(value).strip()


def read_xlsx_rows(path: Path) -> List[Dict[str, str]]:
    """
    Reads the first worksheet from a simple .xlsx into dictionaries.

    The project only needs manifest values, so this intentionally avoids an
    openpyxl dependency and supports shared strings, inline strings, and scalar
    values.
    """
    with zipfile.ZipFile(path) as zf:
        shared_strings = _read_shared_strings(zf)
        sheet_xml = zf.read("xl/worksheets/sheet1.xml")

    root = ET.fromstring(sheet_xml)
    raw_rows: List[List[str]] = []
    max_width = 0

    for row in root.iter():
        if _local_name(row.tag) != "row":
            continue
        values_by_col: Dict[int, str] = {}
        for cell in row:
            if _local_name(cell.tag) != "c":
                continue
            ref = cell.attrib.get("r", "")
            if not ref:
                continue
            col_idx = _column_index(ref)
            values_by_col[col_idx] = _cell_value(cell, shared_strings)
        if not values_by_col:
            continue
        width = max(values_by_col) + 1
        max_width = max(max_width, width)
        raw_rows.append([values_by_col.get(i, "") for i in range(width)])

    if not raw_rows:
        return []

    headers = [h.strip() for h in raw_rows[0]]
    rows = []
    for raw in raw_rows[1:]:
        padded = raw + [""] * max(0, len(headers) - len(raw))
        row = {headers[i]: padded[i].strip() for i in range(len(headers)) if headers[i]}
        if any(row.values()):
            rows.append(row)
    return rows


def normalize_manifest_date(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return text
    if re.fullmatch(r"\d{4}-\d{2}", text):
        return text
    if re.fullmatch(r"\d+(?:\.0)?", text):
        serial = int(float(text))
        # Ignore obviously malformed spreadsheet dates.
        if 1 <= serial <= 80000:
            return (EXCEL_EPOCH + timedelta(days=serial)).strftime("%Y-%m-%d")
    return text


def _join_notes(parts: Iterable[str]) -> str:
    return "; ".join(part.strip() for part in parts if part and part.strip())


def load_cti2_manifest(
    manifest_path: Path,
    source_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    rows = read_xlsx_rows(Path(manifest_path))
    sources: List[Dict[str, Any]] = []

    for row in rows:
        sid = str(row.get("source_id") or "").strip()
        if not sid or (source_id and sid != source_id):
            continue

        classification = str(row.get("분류") or "").strip().upper()
        report_name = str(row.get("보고서") or sid).strip()
        agency = str(row.get("기관") or "").strip()
        pub_date = normalize_manifest_date(
            row.get("publication_date_iso") or row.get("일자")
        )
        notes = _join_notes(
            [
                row.get("ORB 관련성 및 선제 탐지 포인트") or "",
                row.get("ingest_note") or "",
                TIER_CONTEXT.get(classification, ""),
                f"agency={agency}" if agency else "",
            ]
        )

        sources.append(
            {
                "source_id": sid,
                "source_name": report_name,
                "source_type": "report",
                "licensing": "public_osint",
                "confidence_default": TIER_CONFIDENCE.get(classification, 0.7),
                "notes": notes,
                "cti2_classification": classification,
                "cti2_agency": agency,
                "publication_date": pub_date,
                "primary_file": str(row.get("primary_file") or "").strip(),
                "indicator_file": str(row.get("indicator_file") or "").strip(),
            }
        )

    return sources


def _is_within(child: Path, parent: Path) -> bool:
    try:
        return os.path.commonpath([str(child), str(parent)]) == str(parent)
    except ValueError:
        return False


def resolve_manifest_path(raw_dir: Path, manifest_value: str) -> Optional[Path]:
    if not manifest_value:
        return None
    root = Path(raw_dir).resolve()
    candidate = (root / manifest_value).resolve()
    if not _is_within(candidate, root):
        raise ValueError(f"Manifest path escapes raw_dir: {manifest_value}")
    return candidate


def iter_cti2_source_files(source: Dict[str, Any], raw_dir: Path) -> List[Path]:
    files: List[Path] = []
    for key in ("indicator_file", "primary_file"):
        path = resolve_manifest_path(raw_dir, str(source.get(key) or ""))
        if path and path.exists() and path.is_file() and path not in files:
            files.append(path)

    if files:
        return files

    sid = str(source.get("source_id") or "").strip()
    if not sid:
        return files
    for pattern in (f"{sid}_indicators.*", f"{sid}.*"):
        for path in Path(raw_dir).rglob(pattern):
            if path.is_file() and "_files" not in str(path):
                files.append(path)
    return files
