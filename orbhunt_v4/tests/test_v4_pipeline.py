import pytest
import pandas as pd
from datetime import datetime, timezone

from orbhunt.cti.ioc_extractors import refang
from orbhunt.cti.normalizers import classify_entity, normalize_domain
from orbhunt.cti.validators import is_public_routable_ip, exclusion_reason
from orbhunt.schemas.enums import EntityType, PivotType
from orbhunt.schemas.models import PositiveIndicator
from orbhunt.clustering.cluster_builder import build_orb_clusters, derive_cluster_key
from orbhunt.clustering.pivot_extractor import extract_cluster_pivots, should_drop_pivot
from orbhunt.scoring.common_matrix import score_feature_vector, score_all
from orbhunt.privacy.redaction import redact_ip, redact_candidate_table

def test_refang():
    assert refang("192[.]0[.]2[.]5") == "192.0.2.5"
    assert refang("hxxp://example.com") == "http://example.com"
    assert refang("abc(dot)com") == "abc.com"

def test_indicator_classification():
    assert classify_entity("192.0.2.5") == EntityType.IP
    assert classify_entity("abc.w8510.com") == EntityType.FQDN
    assert classify_entity("jarm:00000000000000000000000000000000000000000000000000000000000000") == EntityType.JARM
    # sha256 cert
    assert classify_entity("cert_sha256:" + "a"*64) == EntityType.CERT_SHA256

def test_reserved_ip_exclusion():
    assert is_public_routable_ip("192.0.2.55") is False
    assert is_public_routable_ip("198.51.100.42") is False
    assert is_public_routable_ip("10.0.0.1") is False
    assert is_public_routable_ip("8.8.8.8") is True

def test_cluster_key_uses_campaign_before_source():
    policy = {
        "cluster_key_priority": ["campaign_name", "source_id_source_name"]
    }
    row_campaign = pd.Series({
        "campaign_name": "Raptor Train",
        "source_id": "lumen_2024",
        "source_name": "Lumen"
    })
    row_no_campaign = pd.Series({
        "campaign_name": None,
        "source_id": "lumen_2024",
        "source_name": "Lumen"
    })
    
    assert derive_cluster_key(row_campaign, policy) == "raptor_train"
    assert derive_cluster_key(row_no_campaign, policy) == "lumen_2024_lumen"

def test_cert_pivot_gets_very_strong_strength():
    # Setup df
    df = pd.DataFrame([{
        "indicator_id": "ind_001",
        "entity_type": "cert_sha256",
        "entity_key": "cert_sha256:" + "a"*64,
        "cert_sha256": "a"*64,
        "orb_cluster_id": "cluster_001",
        "notes": "",
        "publication_date": datetime.now(timezone.utc)
    }])
    pivs = extract_cluster_pivots(df)
    assert not pivs.empty
    assert pivs.iloc[0]["pivot_strength"] == "very_strong"

def test_registered_domain_pivot_is_not_created_for_public_suffix():
    from orbhunt.schemas.models import ClusterPivot
    p_bad = ClusterPivot(
        pivot_id="p1",
        orb_cluster_id="c1",
        pivot_type=PivotType.REGISTERED_DOMAIN,
        pivot_value="com",
        pivot_strength="strong_but_broad",
        query_template_id="registered_domain"
    )
    p_good = ClusterPivot(
        pivot_id="p2",
        orb_cluster_id="c1",
        pivot_type=PivotType.REGISTERED_DOMAIN,
        pivot_value="w8510.com",
        pivot_strength="strong_but_broad",
        query_template_id="registered_domain"
    )
    assert should_drop_pivot(p_bad) is True
    assert should_drop_pivot(p_good) is False

def test_common_scoring_same_features_same_score_across_clusters():
    weights = {
        "direct_pivots": {"cti_cert_exact_match": 45},
        "topology": {"is_soho_or_iot": 18},
        "temporal": {},
        "negative": {},
        "similarity": {"banner_similarity_multiplier": 20}
    }
    
    f1 = pd.Series({
        "candidate_id": "cand_001",
        "orb_cluster_id": "cluster_001",
        "cti_cert_exact_match": True,
        "is_soho_or_iot": True,
        "banner_similarity": 0.5
    })
    
    f2 = pd.Series({
        "candidate_id": "cand_002",
        "orb_cluster_id": "cluster_002",
        "cti_cert_exact_match": True,
        "is_soho_or_iot": True,
        "banner_similarity": 0.5
    })
    
    s1 = score_feature_vector(f1, weights)
    s2 = score_feature_vector(f2, weights)
    
    assert s1.final_score == s2.final_score
    assert s1.final_score == 45 + 18 + (0.5 * 20)

def test_redacted_export_removes_raw_ip():
    assert redact_ip("192.168.1.100") == "192.168.1.xxx"
    
    df = pd.DataFrame([{"candidate_id": "cand_001", "ip": "1.2.3.4"}])
    redacted_df = redact_candidate_table(df)
    assert "ip" not in redacted_df.columns
    assert redacted_df.iloc[0]["ip_redacted"] == "1.2.3.xxx"
