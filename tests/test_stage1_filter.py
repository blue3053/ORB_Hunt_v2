from datetime import datetime, timezone
from orbhunt.config import AppConfig
from orbhunt.schemas import FeatureVector
from orbhunt.filters.allowlist import Allowlist
from orbhunt.filters.stage1_filter import Stage1Filter

def test_stage1_filter():
    config = AppConfig()
    allowlist = Allowlist(config)
    stage1 = Stage1Filter(allowlist)

    features = [
        # Candidate 1: Cloud hosting (AWS) - should be filtered
        FeatureVector(
            entity_key="192.0.2.1:443:tcp",
            ip="192.0.2.1",
            port=443,
            protocol="tcp",
            feature_time=datetime.now(timezone.utc),
            asn=16509,
            as_name="Amazon.com Inc.",
            is_cloud_or_cdn_asn=True
        ),
        # Candidate 2: Tor Exit Node - should be filtered
        FeatureVector(
            entity_key="192.0.2.2:443:tcp",
            ip="192.0.2.2",
            port=443,
            protocol="tcp",
            feature_time=datetime.now(timezone.utc),
            is_tor_exit=True
        ),
        # Candidate 3: Residential IP - should NOT be filtered
        FeatureVector(
            entity_key="192.0.2.3:80:tcp",
            ip="192.0.2.3",
            port=80,
            protocol="tcp",
            feature_time=datetime.now(timezone.utc),
            asn=20115,
            as_name="Charter Communications",
            is_residential_or_broadband_asn=True
        )
    ]

    filtered = stage1.filter_candidates(features)

    assert len(filtered) == 3
    assert filtered[0].stage1_removed is True
    assert "Cloud or CDN" in filtered[0].stage1_reason or "Amazon" in filtered[0].stage1_reason
    
    assert filtered[1].stage1_removed is True
    assert "Tor exit" in filtered[1].stage1_reason
    
    assert filtered[2].stage1_removed is False
    assert filtered[2].stage1_reason is None
