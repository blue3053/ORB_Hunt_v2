from pathlib import Path
from zipfile import ZipFile
from xml.sax.saxutils import escape

import pandas as pd

from orbhunt.cti.cti2_manifest import load_cti2_manifest
from orbhunt.pipelines.build_cti2_positive_set import (
    extract_cti2_iocs_from_file,
    run_build_cti2_positive_set,
)


def _col_name(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        name = chr(ord("A") + rem) + name
    return name


def _write_minimal_xlsx(path: Path, rows):
    strings = []
    index = {}

    def intern(value):
        text = "" if value is None else str(value)
        if text not in index:
            index[text] = len(strings)
            strings.append(text)
        return index[text]

    row_xml = []
    for row_idx, row in enumerate(rows, start=1):
        cells = []
        for col_idx, value in enumerate(row):
            ref = f"{_col_name(col_idx)}{row_idx}"
            cells.append(f'<c r="{ref}" t="s"><v>{intern(value)}</v></c>')
        row_xml.append(f'<row r="{row_idx}">{"".join(cells)}</row>')

    shared = "".join(f"<si><t>{escape(value)}</t></si>" for value in strings)
    sheet = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml)}</sheetData>'
        "</worksheet>"
    )
    shared_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'count="{len(strings)}" uniqueCount="{len(strings)}">{shared}</sst>'
    )

    with ZipFile(path, "w") as zf:
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
        zf.writestr("xl/sharedStrings.xml", shared_xml)


def test_load_cti2_manifest_reads_added_columns(tmp_path):
    manifest = tmp_path / "manifest.xlsx"
    _write_minimal_xlsx(
        manifest,
        [
            [
                "분류",
                "보고서",
                "기관",
                "일자",
                "ORB 관련성 및 선제 탐지 포인트",
                "source_id",
                "publication_date_iso",
                "primary_file",
                "indicator_file",
                "ingest_note",
            ],
            [
                "L3",
                "Example ORB Report",
                "Example Org",
                "",
                "covert relay network",
                "example_orb_2026",
                "2026-01-02",
                "L3/example_orb_2026.html",
                "L3/example_orb_2026_indicators.txt",
                "test row",
            ],
        ],
    )

    sources = load_cti2_manifest(manifest)

    assert len(sources) == 1
    assert sources[0]["source_id"] == "example_orb_2026"
    assert sources[0]["publication_date"] == "2026-01-02"
    assert sources[0]["indicator_file"] == "L3/example_orb_2026_indicators.txt"
    assert sources[0]["confidence_default"] == 0.95


def test_build_cti2_positive_set_uses_separate_outputs_and_tier_caps(tmp_path):
    raw_dir = tmp_path / "cti2"
    (raw_dir / "L3").mkdir(parents=True)
    (raw_dir / "L2").mkdir(parents=True)
    (raw_dir / "L3" / "example_l3_2026_indicators.txt").write_text(
        "8.8.8.8\n", encoding="utf-8"
    )
    (raw_dir / "L2" / "example_l2_2026_indicators.txt").write_text(
        "8.8.4.4\n", encoding="utf-8"
    )

    manifest = raw_dir / "manifest.xlsx"
    _write_minimal_xlsx(
        manifest,
        [
            [
                "분류",
                "보고서",
                "기관",
                "일자",
                "ORB 관련성 및 선제 탐지 포인트",
                "source_id",
                "publication_date_iso",
                "primary_file",
                "indicator_file",
                "ingest_note",
            ],
            [
                "L3",
                "Example Confirmed ORB",
                "Example Org",
                "",
                "covert relay network",
                "example_l3_2026",
                "2026-01-02",
                "",
                "L3/example_l3_2026_indicators.txt",
                "",
            ],
            [
                "L2",
                "Example Probable ORB",
                "Example Org",
                "",
                "covert relay network",
                "example_l2_2026",
                "2026-01-03",
                "",
                "L2/example_l2_2026_indicators.txt",
                "",
            ],
        ],
    )

    out = tmp_path / "processed" / "cti2" / "positive_set.parquet"
    redacted = tmp_path / "redacted" / "cti2" / "positive_set_redacted.csv"

    stats = run_build_cti2_positive_set(manifest, raw_dir, out, redacted)

    assert stats["sources"] == 2
    assert stats["positive"] == 2
    assert out.with_suffix(".csv").exists()
    assert redacted.exists()
    assert (out.parent / "positive_set_excluded.csv").exists()

    df = pd.read_csv(out.with_suffix(".csv"))
    labels = dict(zip(df["source_id"], df["label_tier"]))
    first_seen = dict(zip(df["source_id"], df["first_seen"]))

    assert set(df["dataset_id"]) == {"cti2"}
    assert set(df["dataset_role"]) == {"recent_detection_seed"}
    assert set(df["lookback_window_years"]) == {"1-2"}
    assert list(out.parent.glob("*-dataset_manifest.json"))
    assert labels["example_l3_2026"] == "orb_confirmed"
    assert labels["example_l2_2026"] == "edge_relay_or_proxy_abuse"
    assert first_seen["example_l3_2026"] == "2026-01-02T00:00:00Z"


def test_lumen_jdy_parser_links_dates_and_x509_fingerprint(tmp_path):
    jdy = tmp_path / "lumen_jdy_2026_indicators.txt"
    fingerprint = "27df475626aafce2ea1548a9f35efb9ad951298c8b11a6adb3ccdfcd5170c677"
    jdy.write_text(
        "\n".join(
            [
                "130.94.0.79",
                "First Seen: 2026-05-08",
                "Last Seen: 2026-05-10",
                f"X509 SHA256 Fingerprint: {fingerprint}",
            ]
        ),
        encoding="utf-8",
    )

    records = extract_cti2_iocs_from_file(jdy, {"source_id": "lumen_jdy_2026"})
    by_value = {record["indicator_value"]: record for record in records}

    assert by_value["130.94.0.79"]["first_seen"] == "2026-05-08T00:00:00Z"
    assert by_value["130.94.0.79"]["last_seen"] == "2026-05-10T00:00:00Z"
    assert f"cert_sha256:{fingerprint}" in by_value
