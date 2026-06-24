from datetime import datetime, timezone
from orbhunt.schemas import CensysObservation, PositiveLabel
from orbhunt.features.extractors import FeatureExtractor

def test_feature_extractor():
    # Setup positive label seeds
    pos_labels = [
        PositiveLabel(
            indicator_id="test_id",
            entity_key="198.51.100.42:443:tcp",
            entity_type="ip_port",
            ip="198.51.100.42",
            port=443,
            protocol="tcp",
            label_tier="orb_confirmed",
            label_reason="Test primary",
            confidence_score=95.0,
            orb_specificity=0.9,
            evidence_level="high",
            sources="Test Source",
            source_count=1,
            publish_raw_allowed=False,
            training_weight=0.95
        )
    ]
    
    pos_obs = [
        CensysObservation(
            entity_key="198.51.100.42:443:tcp",
            ip="198.51.100.42",
            port=443,
            protocol="tcp",
            lookup_time=datetime.now(timezone.utc),
            observation_time=datetime(2023, 10, 1, tzinfo=timezone.utc),
            matched_time_window=True,
            asn=15169,
            as_name="Google LLC",
            tls_jarm="jarm_hash_12345",
            tls_cert_fingerprint_sha256="cert_hash_12345",
            banner="covert proxy daemon"
        )
    ]

    extractor = FeatureExtractor(positive_labels=pos_labels, positive_observations=pos_obs)

    # 1. Test extraction for a candidate matching cert/JARM/ASN seeds
    cand_obs = CensysObservation(
        entity_key="192.0.2.10:8443:tcp",
        ip="192.0.2.10",
        port=8443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime(2023, 10, 2, tzinfo=timezone.utc),
        matched_time_window=True,
        asn=15169,
        as_name="Google LLC",
        tls_jarm="jarm_hash_12345",
        tls_cert_fingerprint_sha256="cert_hash_12345",
        banner="covert proxy server"  # similar token
    )

    fv = extractor.extract_features(cand_obs)

    # Proximity verification
    assert fv.same_asn_as_positive is True
    assert fv.same_jarm_as_positive is True
    assert fv.same_cert_as_positive is True
    assert fv.jarm_seen_in_positive is True
    assert fv.cert_seen_in_positive is True
    
    # Banner similarity (Jaccard of token sets)
    # covert proxy daemon -> covert, proxy, daemon
    # covert proxy server -> covert, proxy, server
    # intersection: covert, proxy (2)
    # union: covert, proxy, daemon, server (4)
    # similarity: 2 / 4 = 0.5
    assert fv.banner_similarity_to_positive == 0.5

    # 2. Test candidate in residential ISP with router banner
    cand_obs_res = CensysObservation(
        entity_key="192.0.2.20:80:tcp",
        ip="192.0.2.20",
        port=80,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime(2023, 10, 2, tzinfo=timezone.utc),
        matched_time_window=True,
        asn=9999,
        as_name="Residential Comcast ISP",
        banner="MicroTik router login"
    )

    fv_res = extractor.extract_features(cand_obs_res)
    assert fv_res.is_residential_or_broadband_asn is True
    assert fv_res.has_router_banner is True
    assert fv_res.is_cloud_or_cdn_asn is False

def test_feature_extractor_new_features():
    extractor = FeatureExtractor(positive_labels=[], positive_observations=[])

    cand_obs = CensysObservation(
        entity_key="192.0.2.10:8443:tcp",
        ip="192.0.2.10",
        port=8443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime(2023, 10, 2, tzinfo=timezone.utc),
        matched_time_window=True,
        asn=15169,
        as_name="Google LLC",
        tls_cert_validity_days=61.0,
        tls_cert_validity_le_30d=False,
        tls_cert_validity_le_90d=True,
        tls_cert_expired_at_observation_time=True,
        tls_cert_not_yet_valid_at_observation_time=False,
        tls_cert_self_signed=True
    )

    fv = extractor.extract_features(cand_obs)

    assert fv.cert_validity_days == 61.0
    assert fv.cert_validity_le_30d is False
    assert fv.cert_validity_le_90d is True
    assert fv.cert_expired_at_observation_time is True
    assert fv.cert_not_yet_valid_at_observation_time is False
    assert fv.cert_self_signed is True

