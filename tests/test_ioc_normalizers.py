from datetime import datetime, timezone
from orbhunt.cti.normalizers import normalize_row_to_indicator
from orbhunt.cti.ioc_extractors import extract_indicator_details

def test_extract_indicator_details():
    # Test IP
    t_type, val, port, proto = extract_indicator_details("1.2.3.4")
    assert t_type == "ip"
    assert val == "1.2.3.4"
    assert port is None
    assert proto == "tcp"

    # Test IP:Port
    t_type, val, port, proto = extract_indicator_details("198.51.100.42:8443")
    assert t_type == "ip:port"
    assert val == "198.51.100.42"
    assert port == 8443
    assert proto == "tcp"

    # Test Domain
    t_type, val, port, proto = extract_indicator_details("orb.example.com")
    assert t_type == "domain"
    assert val == "orb.example.com"
    assert port is None
    assert proto is None

def test_normalize_row_to_indicator():
    row = {
        "indicator": "198.51.100.42:443",
        "first_seen": "2023-10-01 12:00:00",  # naive string
        "confidence": "0.95",
        "notes": "operational relay network"
    }
    
    ind = normalize_row_to_indicator(
        row=row,
        source_id="test_src",
        source_name="Test Source",
        default_license="CC-0",
        default_publishable=False,
        input_file_hash="mock_hash"
    )
    
    assert ind.source_id == "test_src"
    assert ind.indicator_value == "198.51.100.42"
    assert ind.port == 443
    assert ind.indicator_type == "ip:port"
    
    # Verify strict UTC parsing
    assert ind.first_seen.tzinfo == timezone.utc
    assert ind.first_seen == datetime(2023, 10, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert ind.provenance_input_file_hashes == "mock_hash"
