from datetime import datetime, timezone
from typing import List, Dict, Any, Set, Optional
import pandas as pd
from orbhunt.config import AppConfig
from orbhunt.schemas import CensysObservation, FeatureVector, PositiveLabel
from orbhunt.features.asn_features import (
    check_is_residential, check_is_cloud_or_cdn, check_is_tor_exit, check_is_known_vpn
)
from orbhunt.features.banner_features import (
    check_has_router_banner, check_has_vpn_banner, check_has_iot_banner,
    check_has_proxy_banner, check_has_eol_device_hint, calculate_banner_similarity
)
from orbhunt.features.tls_features import (
    check_has_high_port_tls, check_cert_validity_le_30d, check_cert_validity_le_90d,
    check_cert_self_signed, check_cert_seen_in_positive, check_jarm_seen_in_positive
)
from orbhunt.features.temporal_features import check_reobserved_within_15d
from orbhunt.features.ti_proximity_features import (
    check_same_asn_as_positive, check_same_jarm_as_positive, check_same_cert_as_positive
)

class FeatureExtractor:
    def __init__(
        self,
        positive_labels: List[PositiveLabel] = None,
        positive_observations: List[CensysObservation] = None,
        config: Optional[AppConfig] = None
    ):
        self.config = config
        self.common_ports = None
        if config and hasattr(config, "censys"):
            self.common_ports = config.censys.get("common_tls_ports")

        self.pos_labels_map: Dict[str, PositiveLabel] = {}
        if positive_labels:
            for pl in positive_labels:
                self.pos_labels_map[pl.ip] = pl
                self.pos_labels_map[pl.entity_key] = pl

        # Proximity references
        self.positive_asns: Set[int] = set()
        self.positive_fingerprints: Set[str] = set()
        self.positive_jarms: Set[str] = set()
        self.positive_banners: List[str] = []

        if positive_observations:
            for obs in positive_observations:
                if obs.asn:
                    self.positive_asns.add(obs.asn)
                if obs.tls_cert_fingerprint_sha256:
                    self.positive_fingerprints.add(obs.tls_cert_fingerprint_sha256)
                if obs.tls_jarm:
                    self.positive_jarms.add(obs.tls_jarm)
                if obs.banner:
                    self.positive_banners.append(obs.banner)

    def extract_features(
        self,
        obs: CensysObservation,
        all_obs_times_for_ip: Optional[List[datetime]] = None
    ) -> FeatureVector:
        """
        Builds a FeatureVector from a CensysObservation.
        """
        ip = obs.ip
        asn = obs.asn
        as_name = obs.as_name
        labels_str = obs.labels or ""
        banner = obs.banner
        title = obs.http_title
        port = obs.port
        transport = obs.transport
        jarm = obs.tls_jarm
        fp = obs.tls_cert_fingerprint_sha256
        subject = obs.tls_cert_subject
        issuer = obs.tls_cert_issuer
        validity = obs.tls_cert_validity_days

        # Extract features
        is_res = check_is_residential(as_name)
        is_cloud = check_is_cloud_or_cdn(as_name)
        is_tor = check_is_tor_exit(labels_str, as_name)
        is_vpn = check_is_known_vpn(as_name, labels_str)

        has_router = check_has_router_banner(banner, title)
        has_vpn = check_has_vpn_banner(banner, title)
        has_iot = check_has_iot_banner(banner, title)
        has_proxy = check_has_proxy_banner(banner, obs.service_name)
        has_eol = check_has_eol_device_hint(banner, title)
        has_high_port = check_has_high_port_tls(port, transport, jarm, self.common_ports)

        # Proximity features
        jarm_seen = check_jarm_seen_in_positive(jarm, self.positive_jarms)
        cert_seen = check_cert_seen_in_positive(fp, self.positive_fingerprints)
        same_asn = check_same_asn_as_positive(asn, self.positive_asns)
        same_jarm = check_same_jarm_as_positive(jarm, self.positive_jarms)
        same_cert = check_same_cert_as_positive(fp, self.positive_fingerprints)

        # Banner similarity
        sim_score = calculate_banner_similarity(banner, self.positive_banners)

        # TLS specifics
        cert_le_30 = check_cert_validity_le_30d(validity)
        cert_le_90 = check_cert_validity_le_90d(validity)
        cert_expired = bool(obs.tls_cert_expired_at_observation_time)
        cert_not_yet_valid = bool(obs.tls_cert_not_yet_valid_at_observation_time)
        cert_self = bool(obs.tls_cert_self_signed)
        
        cert_reused = False 

        # Temporal
        reobserved = False
        if all_obs_times_for_ip:
            reobserved = check_reobserved_within_15d(all_obs_times_for_ip, obs.observation_time)

        # Label lookup
        label_val = None
        label_tier = None
        training_weight = 1.0
        source_count = 0
        raw_publishable = False

        # Match either by entity_key or ip
        matching_label = self.pos_labels_map.get(obs.entity_key) or self.pos_labels_map.get(ip)
        if matching_label:
            label_val = "positive"
            label_tier = matching_label.label_tier
            training_weight = matching_label.training_weight
            source_count = matching_label.source_count
            raw_publishable = matching_label.publish_raw_allowed

        dataset_source = matching_label or obs

        return FeatureVector(
            dataset_id=getattr(dataset_source, "dataset_id", None),
            dataset_role=getattr(dataset_source, "dataset_role", None),
            lookback_window_years=getattr(dataset_source, "lookback_window_years", None),
            evaluation_as_of=getattr(dataset_source, "evaluation_as_of", None),
            dataset_notes=getattr(dataset_source, "dataset_notes", None),
            entity_key=obs.entity_key,
            ip=ip,
            port=port,
            protocol=obs.protocol,
            feature_time=obs.observation_time,
            label=label_val,
            label_tier=label_tier,
            training_weight=training_weight,
            source_count=source_count,
            asn=asn,
            as_name=as_name,
            country=obs.country,
            is_residential_or_broadband_asn=is_res,
            is_cloud_or_cdn_asn=is_cloud,
            is_tor_exit=is_tor,
            is_known_vpn=is_vpn,
            has_router_banner=has_router,
            has_vpn_banner=has_vpn,
            has_iot_banner=has_iot,
            has_proxy_banner=has_proxy,
            has_eol_device_hint=has_eol,
            has_high_port_tls=has_high_port,
            tls_jarm=jarm,
            jarm_seen_in_positive=jarm_seen,
            cert_validity_days=validity,
            cert_validity_le_30d=cert_le_30,
            cert_validity_le_90d=cert_le_90,
            cert_expired_at_observation_time=cert_expired,
            cert_not_yet_valid_at_observation_time=cert_not_yet_valid,
            cert_self_signed=cert_self,
            cert_reused_across_asns=cert_reused,
            cert_seen_in_positive=cert_seen,
            banner_similarity_to_positive=sim_score,
            same_asn_as_positive=same_asn,
            same_jarm_as_positive=same_jarm,
            same_cert_as_positive=same_cert,
            reobserved_within_15d=reobserved,
            stage1_removed=False,
            stage1_reason=None,
            stage2_score=0.0,
            stage2_score_breakdown="{}",
            raw_publishable=raw_publishable,
            provenance_pipeline_execution_time=obs.provenance_pipeline_execution_time,
            provenance_input_file_hashes=obs.provenance_input_file_hashes
        )
