from datetime import datetime, timezone
from orbhunt.censys.response_parsers import parse_censys_host_response
from orbhunt.censys.schema_probe import DEFAULT_SCHEMA_MAP

def test_parse_censys_host_response():
    mock_raw_response = {
        "ip": "198.51.100.42",
        "autonomous_system": {
            "asn": 13335,
            "name": "Cloudflare Inc."
        },
        "location": {
            "country": "United States",
            "country_code": "US",
            "city": "San Francisco"
        },
        "last_updated_at": "2023-10-01T12:00:00Z",
        "services": [
            {
                "port": 443,
                "transport_protocol": "TCP",
                "service_name": "HTTP",
                "observed_at": "2023-10-01T11:30:00Z",
                "banner": "Cloudflare Server",
                "tls": {
                    "jarm": "27d3d21b21d21b200021d21b21d21b4431e21b",
                    "certificate": {
                        "parsed": {
                            "fingerprint_sha256": "8a5f329910d64a2f8f7c9e011234abcd5678ef01",
                            "validity": {
                                "start": "2023-09-01T00:00:00Z",
                                "end": "2023-09-15T00:00:00Z"
                            },
                            "subject": {"dn": "CN=CloudflareEdge"},
                            "issuer": {"dn": "CN=CloudflareCA"}
                        }
                    }
                }
            }
        ]
    }

    start_w = datetime(2023, 9, 25, tzinfo=timezone.utc)
    end_w = datetime(2023, 10, 5, tzinfo=timezone.utc)

    obs_list = parse_censys_host_response(
        raw_response=mock_raw_response,
        ip="198.51.100.42",
        lookup_time=datetime.now(timezone.utc),
        schema_map=DEFAULT_SCHEMA_MAP,
        start_window=start_w,
        end_window=end_w
    )

    assert len(obs_list) == 1
    obs = obs_list[0]
    assert obs.ip == "198.51.100.42"
    assert obs.port == 443
    assert obs.protocol == "tcp"
    assert obs.asn == 13335
    assert obs.as_name == "Cloudflare Inc."
    assert obs.country == "US"
    assert obs.location == "San Francisco, United States"
    assert obs.tls_jarm == "27d3d21b21d21b200021d21b21d21b4431e21b"
    assert obs.tls_cert_fingerprint_sha256 == "8a5f329910d64a2f8f7c9e011234abcd5678ef01"
    assert obs.tls_cert_validity_days == 14.0
    
    # Check that observed_at is in window
    assert obs.matched_time_window is True

def test_parse_censys_host_response_missing_tls():
    # Verify parsing succeeds and populates nulls when TLS/fields are missing
    mock_raw_response_empty = {
        "ip": "192.0.2.5",
        "services": [
            {
                "port": 80,
                "transport_protocol": "TCP",
                "service_name": "HTTP"
            }
        ]
    }

    obs_list = parse_censys_host_response(
        raw_response=mock_raw_response_empty,
        ip="192.0.2.5",
        lookup_time=datetime.now(timezone.utc),
        schema_map=DEFAULT_SCHEMA_MAP,
        start_window=datetime.now(timezone.utc),
        end_window=datetime.now(timezone.utc)
    )

    assert len(obs_list) == 1
    obs = obs_list[0]
    assert obs.ip == "192.0.2.5"
    assert obs.port == 80
    assert obs.tls_jarm is None
    assert obs.tls_cert_fingerprint_sha256 is None
    assert obs.parsed_ok is True

def test_parse_censys_host_response_validity_features():
    # 1. Test Self-Signed, Validity <= 90 days, Expired, Not Yet Valid
    mock_raw_response = {
        "ip": "198.51.100.42",
        "last_updated_at": "2023-10-01T12:00:00Z",
        "services": [
            {
                "port": 443,
                "transport_protocol": "TCP",
                "service_name": "HTTP",
                "observed_at": "2023-10-01T12:00:00Z",
                "tls": {
                    "certificate": {
                        "parsed": {
                            "fingerprint_sha256": "8a5f329910d64a2f8f7c9e011234abcd5678ef01",
                            "validity": {
                                "start": "2023-09-01T00:00:00Z",
                                "end": "2023-09-15T00:00:00Z"
                            },
                            "subject": {"dn": "CN=CommonDomain"},
                            "issuer": {"dn": "CN=CommonDomain"}
                        }
                    }
                }
            }
        ]
    }

    obs_list = parse_censys_host_response(
        raw_response=mock_raw_response,
        ip="198.51.100.42",
        lookup_time=datetime.now(timezone.utc),
        schema_map=DEFAULT_SCHEMA_MAP,
        start_window=datetime(2023, 9, 20, tzinfo=timezone.utc),
        end_window=datetime(2023, 10, 5, tzinfo=timezone.utc)
    )

    assert len(obs_list) == 1
    obs = obs_list[0]
    assert obs.tls_cert_validity_days == 14.0
    assert obs.tls_cert_validity_le_30d is True
    assert obs.tls_cert_validity_le_90d is True
    assert obs.tls_cert_expired_at_observation_time is True
    assert obs.tls_cert_not_yet_valid_at_observation_time is False
    assert obs.tls_cert_self_signed is True

    # 2. Test Not Yet Valid (start date is after observation_time)
    mock_raw_response_future = {
        "ip": "198.51.100.42",
        "services": [
            {
                "port": 443,
                "observed_at": "2023-10-01T12:00:00Z",
                "tls": {
                    "certificate": {
                        "parsed": {
                            "fingerprint_sha256": "8a5f329910d64a2f8f7c9e011234abcd5678ef01",
                            "validity": {
                                "start": "2023-10-10T00:00:00Z",
                                "end": "2023-12-10T00:00:00Z"
                            },
                            "subject": {"dn": "CN=DomainA"},
                            "issuer": {"dn": "CN=DomainB"}
                        }
                    }
                }
            }
        ]
    }

    obs_list_future = parse_censys_host_response(
        raw_response=mock_raw_response_future,
        ip="198.51.100.42",
        lookup_time=datetime.now(timezone.utc),
        schema_map=DEFAULT_SCHEMA_MAP,
        start_window=datetime(2023, 9, 20, tzinfo=timezone.utc),
        end_window=datetime(2023, 10, 5, tzinfo=timezone.utc)
    )
    obs_fut = obs_list_future[0]
    assert obs_fut.tls_cert_validity_days == 61.0
    assert obs_fut.tls_cert_validity_le_30d is False
    assert obs_fut.tls_cert_validity_le_90d is True
    assert obs_fut.tls_cert_expired_at_observation_time is False
    assert obs_fut.tls_cert_not_yet_valid_at_observation_time is True
    assert obs_fut.tls_cert_self_signed is False

def test_parse_censys_host_response_match_type():
    mock_raw_response = {
        "ip": "198.51.100.42",
        "services": [
            {
                "port": 443,
                "transport_protocol": "TCP",
                "service_name": "HTTP"
            },
            {
                "port": 80,
                "transport_protocol": "TCP",
                "service_name": "HTTP"
            }
        ]
    }

    # IP only
    obs_ip_only = parse_censys_host_response(
        raw_response=mock_raw_response,
        ip="198.51.100.42",
        lookup_time=datetime.now(timezone.utc),
        schema_map=DEFAULT_SCHEMA_MAP,
        start_window=datetime(2023, 9, 20, tzinfo=timezone.utc),
        end_window=datetime(2023, 10, 5, tzinfo=timezone.utc)
    )
    assert all(o.match_type == "ip_only_all_services" for o in obs_ip_only)

    # Exact service port match
    obs_exact = parse_censys_host_response(
        raw_response=mock_raw_response,
        ip="198.51.100.42",
        lookup_time=datetime.now(timezone.utc),
        schema_map=DEFAULT_SCHEMA_MAP,
        start_window=datetime(2023, 9, 20, tzinfo=timezone.utc),
        end_window=datetime(2023, 10, 5, tzinfo=timezone.utc),
        target_port=443,
        target_protocol="tcp"
    )
    m_types = [o.match_type for o in obs_exact]
    assert "exact_service_match" in m_types
    assert "host_other_service" in m_types

def test_probe_censys_schema_logic():
    from orbhunt.censys.schema_probe import probe_censys_schema
    from pathlib import Path
    
    s_map = probe_censys_schema()
    assert s_map is not None
    assert s_map["tls_cert_fingerprint"] == "tls.certificate.parsed.fingerprint_sha256"
    assert Path("data/interim/censys_schema_map.json").exists()

