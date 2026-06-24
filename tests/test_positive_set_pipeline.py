from datetime import datetime, timezone
import pandas as pd
import pytest
from orbhunt.cti.ioc_extractors import extract_indicator_details
from orbhunt.cti.validators import validate_indicator
from orbhunt.cti.normalizers import normalize_indicator
from orbhunt.cti.label_policy import assign_label_tier, compute_training_weight
from orbhunt.pipelines.build_positive_set import (
    build_dataset_metadata,
    deduplicate_indicators,
    export_positive_set,
    export_redacted_positive_set,
)

def test_ipv4_and_ipv6_validation_and_private_exclusion():
    # Valid public IPv4
    ind_v4_ok = normalize_indicator({"indicator_value": "8.8.8.8"})
    assert validate_indicator(ind_v4_ok) is True

    # Valid public IPv6
    ind_v6_ok = normalize_indicator({"indicator_value": "2001:4860:4860::8888"})
    assert validate_indicator(ind_v6_ok) is True

    # Private IPv4 - should fail
    ind_v4_priv = normalize_indicator({"indicator_value": "192.168.1.1"})
    assert validate_indicator(ind_v4_priv) is False

    # Loopback IPv4 - should fail
    ind_v4_loop = normalize_indicator({"indicator_value": "127.0.0.1"})
    assert validate_indicator(ind_v4_loop) is False

    # Private IPv6 (Unique Local Address) - should fail
    ind_v6_priv = normalize_indicator({"indicator_value": "fc00::1"})
    assert validate_indicator(ind_v6_priv) is False

    # Loopback IPv6 - should fail
    ind_v6_loop = normalize_indicator({"indicator_value": "::1"})
    assert validate_indicator(ind_v6_loop) is False

def test_ip_port_parsing():
    # Standard IP:port
    ind_type, ip, port, proto = extract_indicator_details("198.51.100.42:8443")
    assert ind_type == "ip:port"
    assert ip == "198.51.100.42"
    assert port == 8443
    assert proto == "tcp"

    # IP:port with protocol suffix
    ind_type, ip, port, proto = extract_indicator_details("198.51.100.42:443/udp")
    assert ind_type == "ip:port"
    assert ip == "198.51.100.42"
    assert port == 443
    assert proto == "udp"

def test_domain_only_exclusion_logic():
    # Domain indicator without dates or url should trigger exclusion rules in policy
    ind_domain = normalize_indicator({
        "indicator_value": "malicious.domain.com",
        "source_id": "feed_01",
        "source_name": "Generic Feed"
    })
    
    # Needs first_seen to pass base time check, but domain-only is still excluded
    ind_domain["first_seen"] = "2023-10-01T12:00:00Z"
    
    # Evaluate policy
    labeled = assign_label_tier(ind_domain, {"confidence_default": 0.9}, {"sources": ["Generic Feed"]})
    assert labeled["label_tier"] == "exclude"
    assert "Domain-only indicator" in labeled["label_reason"]

def test_evidence_level_assignment():
    # Test primary report keyword match
    ind_primary = normalize_indicator({
        "indicator_value": "198.51.100.42",
        "first_seen": "2023-10-01T12:00:00Z",
        "notes": "compromised netgear router"
    })
    src_metadata = {"source_type": "report", "confidence_default": 0.9}
    labeled = assign_label_tier(ind_primary, src_metadata, {"sources": ["Primary Intel"]})
    
    assert labeled["label_tier"] == "orb_confirmed"
    assert labeled["evidence_level"] == "primary_report_edge_relay"

    # Test trusted partner iot match
    ind_shadow = normalize_indicator({
        "indicator_value": "203.0.113.88",
        "first_seen": "2023-10-01T12:00:00Z",
        "notes": "infected home router"
    })
    src_shadow = {"source_id": "shadowserver", "confidence_default": 0.85}
    labeled_shadow = assign_label_tier(ind_shadow, src_shadow, {"sources": ["Shadowserver"]})
    
    assert labeled_shadow["label_tier"] == "botnet_c2_or_iot_c2"
    assert labeled_shadow["evidence_level"] == "cert_sinkhole_or_partner_confirmed"

def test_source_overlap_preservation():
    # Setup two indicators matching same IP:port but from different feeds
    ind1 = normalize_indicator({
        "indicator_value": "198.51.100.42:443/tcp",
        "first_seen": "2023-10-01T12:00:00Z",
        "last_seen": "2023-10-02T12:00:00Z",
        "source_name": "Lumen Labs",
        "source_id": "lumen",
        "notes": "ORB router"
    })
    ind2 = normalize_indicator({
        "indicator_value": "198.51.100.42:443/tcp",
        "first_seen": "2023-10-02T12:00:00Z",
        "last_seen": "2023-10-03T12:00:00Z",
        "source_name": "MISP C2 Feed",
        "source_id": "misp",
        "notes": "botnet relay"
    })

    # Run label policy on both
    src_meta = {"source_type": "report", "confidence_default": 0.9}
    labeled_1 = assign_label_tier(ind1, src_meta, {"sources": ["Lumen Labs", "MISP C2 Feed"]})
    labeled_2 = assign_label_tier(ind2, src_meta, {"sources": ["Lumen Labs", "MISP C2 Feed"]})

    # Deduplicate
    deduped = deduplicate_indicators([labeled_1, labeled_2])
    
    assert len(deduped) == 1
    record = deduped[0]
    assert record["source_count"] == 2
    assert "Lumen Labs" in record["sources"]
    assert "MISP C2 Feed" in record["sources"]
    
    # Date bounds min(first) and max(last)
    assert record["first_seen"] == "2023-10-01T12:00:00Z"
    assert record["last_seen"] == "2023-10-03T12:00:00Z"

def test_training_weight_calculation():
    # Weight decay over time (recency)
    w_recent = compute_training_weight("orb_confirmed", 95.0, 1, 10.0)  # 10 days old
    w_stale = compute_training_weight("orb_confirmed", 95.0, 1, 300.0)  # 300 days old
    
    assert w_recent > w_stale
    
    # Weight change with source count overlap
    w_single = compute_training_weight("edge_relay_or_proxy_abuse", 90.0, 1, 10.0)
    w_multi = compute_training_weight("edge_relay_or_proxy_abuse", 90.0, 3, 10.0)
    
    assert w_multi > w_single

def test_redacted_export(tmp_path):
    records = [
        {
            "indicator_id": "ind_01",
            "entity_key": "198.51.100.42:443/tcp",
            "ip": "198.51.100.42",
            "raw_publishable": False,
            "redaction_required": True,
            "url": "http://198.51.100.42/payload"
        },
        {
            "indicator_id": "ind_02",
            "entity_key": "203.0.113.88",
            "ip": "203.0.113.88",
            "raw_publishable": True,
            "redaction_required": False,
            "url": ""
        }
    ]
    
    output_file = tmp_path / "redacted_export.csv"
    export_redacted_positive_set(records, str(output_file))
    
    df = pd.read_csv(output_file)
    
    # ind_01 should be redacted
    row_0 = df.iloc[0]
    assert row_0["ip"] == "198.51.100.xxx"
    assert row_0["entity_key"] == "198.51.100.xxx:443/tcp"
    assert row_0["url"] == "[REDACTED_VICTIM_IP]"

    # ind_02 should remain unredacted
    row_1 = df.iloc[1]
    assert row_1["ip"] == "203.0.113.88"


def test_positive_export_includes_dataset_metadata(tmp_path):
    records = [
        {
            "indicator_id": "ind_01",
            "entity_key": "8.8.8.8",
            "entity_type": "ip",
            "ip": "8.8.8.8",
            "source_id": "src",
            "source_name": "Source",
            "label_tier": "candidate_seed_only",
        }
    ]
    metadata = build_dataset_metadata(
        "cti",
        "historical_baseline",
        "2-3",
        "2026-06-22",
        "test cohort",
    )
    out = tmp_path / "processed" / "cti" / "positive_set.parquet"

    export_positive_set(records, str(out), metadata)

    df = pd.read_csv(out.with_suffix(".csv"))
    assert df.iloc[0]["dataset_id"] == "cti"
    assert df.iloc[0]["dataset_role"] == "historical_baseline"
    assert df.iloc[0]["lookback_window_years"] == "2-3"
    assert df.iloc[0]["evaluation_as_of"] == "2026-06-22"
