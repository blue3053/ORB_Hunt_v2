from datetime import datetime, timezone
from orbhunt.config import AppConfig
from orbhunt.cti.label_policy import LabelPolicy
from orbhunt.schemas import RawIndicator, CensysObservation

def test_label_policy_rules():
    config = AppConfig()
    policy = LabelPolicy(config)

    # 1. Test Rule A: Notes contain primary keywords + primary source
    ind_primary = RawIndicator(
        source_id="lumen_2023",
        source_name="Lumen Labs",
        indicator_type="ip",
        indicator_value="192.0.2.1",
        first_seen=datetime(2023, 10, 1, tzinfo=timezone.utc),
        notes="operational relay network proxy node"
    )
    label_primary = policy.evaluate_indicator(ind_primary, observations=[])
    assert label_primary.label_tier == "orb_confirmed"
    assert "Rule A" in label_primary.label_reason

    # 2. Test Rule E: Trusted partner + router banner
    ind_trusted = RawIndicator(
        source_id="shadowserver",
        source_name="Shadowserver",
        indicator_type="ip",
        indicator_value="192.0.2.2",
        first_seen=datetime(2023, 10, 1, tzinfo=timezone.utc),
        notes="infected iot device"
    )
    obs_router = CensysObservation(
        entity_key="192.0.2.2:80:tcp",
        ip="192.0.2.2",
        port=80,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime(2023, 10, 1, tzinfo=timezone.utc),
        matched_time_window=True,
        banner="netgear router login page",
        as_name="some isp"
    )
    label_trusted = policy.evaluate_indicator(ind_trusted, observations=[obs_router])
    assert label_trusted.label_tier == "botnet_c2_or_iot_c2"
    assert "Rule E" in label_trusted.label_reason

    # 3. Test Exclusion: Cloud provider
    ind_cloud = RawIndicator(
        source_id="misp",
        source_name="MISP Feed",
        indicator_type="ip",
        indicator_value="192.0.2.3",
        first_seen=datetime(2023, 10, 1, tzinfo=timezone.utc),
        notes="malicious relay"
    )
    obs_cloud = CensysObservation(
        entity_key="192.0.2.3:443:tcp",
        ip="192.0.2.3",
        port=443,
        protocol="tcp",
        lookup_time=datetime.now(timezone.utc),
        observation_time=datetime(2023, 10, 1, tzinfo=timezone.utc),
        matched_time_window=True,
        as_name="Amazon AWS Hosting"
    )
    label_cloud = policy.evaluate_indicator(ind_cloud, observations=[obs_cloud])
    assert label_cloud.label_tier == "exclude"
    assert "Exclusion: Plain Tor/CDN/VPN/cloud" in label_cloud.label_reason
