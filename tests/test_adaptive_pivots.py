import pytest
import os
import shutil
import json
from pathlib import Path
from datetime import datetime, timezone
from orbhunt.schemas import PositiveLabel, CensysObservation
from orbhunt.censys.adaptive_pivots import AdaptivePivots
from orbhunt.censys.client import CensysClient

class MockCensysClient:
    def __init__(self):
        self.queries_run = []
        self.mock_hits = []

    def search_hosts(self, query: str, limit: int = 100):
        self.queries_run.append(query)
        return {
            "result": {
                "hits": self.mock_hits
            }
        }

def test_pivot_pruning():
    # Setup test observations (one self-signed, one Let's Encrypt, one common/empty JARM)
    obs_self_signed = CensysObservation(
        entity_key="1.1.1.1:443:tcp",
        ip="1.1.1.1",
        port=443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime.now(timezone.utc),
        matched_time_window=True,
        tls_cert_fingerprint_sha256="1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a",
        tls_cert_self_signed=True,
        tls_cert_issuer="CN=SelfSignedCA",
        tls_cert_subject="CN=SelfSignedCA"
    )

    obs_lets_encrypt = CensysObservation(
        entity_key="2.2.2.2:443:tcp",
        ip="2.2.2.2",
        port=443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime.now(timezone.utc),
        matched_time_window=True,
        tls_cert_fingerprint_sha256="2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b",
        tls_cert_self_signed=False,
        tls_cert_issuer="CN=Let's Encrypt Authority X3, O=Let's Encrypt",
        tls_cert_subject="CN=trustedsite.com"
    )

    obs_bad_jarm = CensysObservation(
        entity_key="3.3.3.3:443:tcp",
        ip="3.3.3.3",
        port=443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime.now(timezone.utc),
        matched_time_window=True,
        tls_jarm="00000000000000000000000000000000000000000000000000000000000000"
    )

    obs_good_jarm = CensysObservation(
        entity_key="4.4.4.4:443:tcp",
        ip="4.4.4.4",
        port=443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime.now(timezone.utc),
        matched_time_window=True,
        tls_jarm="27d3d21b21d21b200021d21b21d21b4431e21b"
    )

    client = MockCensysClient()
    pivoter = AdaptivePivots(None, client)
    
    queries = pivoter.generate_queries_from_seeds(
        positive_labels=[],
        observations=[obs_self_signed, obs_lets_encrypt, obs_bad_jarm, obs_good_jarm]
    )

    # 1a1a1a... (self-signed) should be in queries
    # 2b2b2b... (Let's Encrypt) should NOT be in queries (Pruned)
    # 000000... (bad JARM) should NOT be in queries (Pruned)
    # 27d3d2... (good JARM) should be in queries
    
    query_texts = [q["query_text"] for q in queries]
    
    # Self-signed Cert fingerprint should be queried
    assert any("1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a" in qt for qt in query_texts)
    # Let's Encrypt should be pruned
    assert not any("2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b" in qt for qt in query_texts)
    # Bad JARM should be pruned (only good JARM is queried)
    assert any("27d3d21b21d21b200021d21b21d21b4431e21b" in qt for qt in query_texts)
    assert not any("000000000000000000000000000000" in qt for qt in query_texts)


def test_execute_and_log_pivots_optimization(tmp_path, monkeypatch):
    # Setup temp registry path
    monkeypatch.chdir(tmp_path)
    reg_file = tmp_path / "censys_queries.csv"
    
    # Mock hits response from Censys
    client = MockCensysClient()
    client.mock_hits = [
        {
            "ip": "203.0.113.100",
            "autonomous_system": {"asn": 15169, "name": "Google LLC"},
            "services": [
                {
                    "port": 443,
                    "transport_protocol": "TCP",
                    "service_name": "HTTP",
                    "observed_at": "2023-10-01T12:00:00Z",
                    "tls": {
                        "jarm": "jarm_hash_abc",
                        "certificate": {
                            "parsed": {
                                "fingerprint_sha256": "cert_hash_abc"
                            }
                        }
                    }
                }
            ]
        }
    ]

    pivoter = AdaptivePivots(None, client)
    pivoter.registry_path = reg_file

    # Build 52 dummy queries (exceeds chunk size of 50)
    queries = []
    for i in range(52):
        queries.append({
            "query_id": f"pivot_cert_{i}",
            "query_family": "cert_fingerprint",
            "query_text": f"services.tls.certificate.parsed.fingerprint_sha256: cert_hash_{i}",
            "query_date": "2023-10-01T00:00:00Z",
            "snapshot_id": "api_live",
            "purpose": "test",
            "seed_source": "test",
            "expected_signal": "test",
            "raw_count": 0,
            "dedup_count": 0,
            "notes": ""
        })

    # Execute pivots
    schema_map = {"tls_cert_fingerprint": "tls.certificate.parsed.fingerprint_sha256", "tls_jarm": "tls.jarm"}
    
    # Clean isolated cache dir to start clean
    cache_dir = tmp_path / "data" / "cache" / "censys"
    if cache_dir.exists():
        shutil.rmtree(cache_dir)
        
    candidates = pivoter.execute_and_log_pivots(queries, schema_map)

    # 1. Verify Hybrid Chunking: 52 queries should be chunked into 2 combined API calls (50 + 2)
    assert len(client.queries_run) == 2
    # Verify they were combined with OR
    assert " OR " in client.queries_run[0]
    
    # 2. Verify Post-Mapping: 203.0.113.100 has cert_hash_abc (which matches cert_hash_abc if it was in chunk,
    # but since our query has cert_hash_i, let's see if we get matching for cert_hash_abc. 
    # Let's check with a matching query in chunk)
    # Let's query matching values
    queries_matching = [
        {
            "query_id": "pivot_matching_cert",
            "query_family": "cert_fingerprint",
            "query_text": "services.tls.certificate.parsed.fingerprint_sha256: cert_hash_abc",
            "query_date": "2023-10-01T00:00:00Z",
            "snapshot_id": "api_live",
            "purpose": "test",
            "seed_source": "test",
            "expected_signal": "test",
            "raw_count": 0,
            "dedup_count": 0,
            "notes": ""
        }
    ]
    
    client.queries_run = [] # Reset
    candidates_matching = pivoter.execute_and_log_pivots(queries_matching, schema_map)
    
    assert len(candidates_matching) == 1
    obs = candidates_matching[0]
    assert obs.ip == "203.0.113.100"
    assert obs.match_type == "pivot_match"
    assert "matched_pivot_matching_cert" in obs.labels

    # 3. Verify Cache Hit: running again should load from cache and NOT make API queries
    client.queries_run = []
    candidates_cached = pivoter.execute_and_log_pivots(queries_matching, schema_map)
    
    assert len(client.queries_run) == 0
    assert len(candidates_cached) == 1
    assert candidates_cached[0].ip == "203.0.113.100"
