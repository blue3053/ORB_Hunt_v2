import json
from datetime import datetime, timezone
from orbhunt.config import AppConfig
from orbhunt.schemas import FeatureVector
from orbhunt.filters.stage2_scoring import Stage2Scoring

def test_stage2_scoring():
    config = AppConfig()
    scoring = Stage2Scoring(config)

    features = [
        # Candidate 1: High score node (Residential + Router + Cert seen in positive)
        FeatureVector(
            entity_key="192.0.2.1:443:tcp",
            ip="192.0.2.1",
            port=443,
            protocol="tcp",
            feature_time=datetime.now(timezone.utc),
            is_residential_or_broadband_asn=True,
            has_router_banner=True,
            cert_seen_in_positive=True
        ),
        # Candidate 2: Low score node (Only residential, no other features)
        FeatureVector(
            entity_key="192.0.2.2:80:tcp",
            ip="192.0.2.2",
            port=80,
            protocol="tcp",
            feature_time=datetime.now(timezone.utc),
            is_residential_or_broadband_asn=True
        ),
        # Candidate 3: Stage 1 removed - should score 0
        FeatureVector(
            entity_key="192.0.2.3:443:tcp",
            ip="192.0.2.3",
            port=443,
            protocol="tcp",
            feature_time=datetime.now(timezone.utc),
            stage1_removed=True,
            stage1_reason="Cloud provider"
        )
    ]

    scored = scoring.score_candidates(features)

    assert len(scored) == 3
    
    # Candidate 1 validation
    # weights: is_residential_or_broadband_asn = 15.0, has_router_banner = 20.0, cert_seen_in_positive = 35.0
    # expected score: 15.0 + 20.0 + 35.0 = 70.0 (high/medium threshold check)
    assert scored[0].stage2_score == 70.0
    bd_0 = json.loads(scored[0].stage2_score_breakdown)
    assert bd_0["is_residential_or_broadband_asn"] == 15.0
    assert bd_0["has_router_banner"] == 20.0
    assert bd_0["cert_seen_in_positive"] == 35.0
    assert bd_0["confidence_flag"] == "medium"  # since threshold high_confidence is 75.0, medium is 45.0
    
    # Candidate 2 validation
    # expected score: 15.0
    assert scored[1].stage2_score == 15.0
    bd_1 = json.loads(scored[1].stage2_score_breakdown)
    assert bd_1["is_residential_or_broadband_asn"] == 15.0
    assert bd_1["confidence_flag"] == "low"

    # Candidate 3 validation (Stage 1 removed)
    assert scored[2].stage2_score == 0.0
    bd_2 = json.loads(scored[2].stage2_score_breakdown)
    assert "Stage 1 Filtered Out" in bd_2["note"]
