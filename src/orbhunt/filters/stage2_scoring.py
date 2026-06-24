import json
from typing import List, Dict, Any
from orbhunt.schemas import FeatureVector
from orbhunt.config import AppConfig
from orbhunt.logging_utils import get_logger

logger = get_logger("stage2_scoring")

class Stage2Scoring:
    def __init__(self, config: AppConfig):
        self.config = config
        self.weights = config.get_scoring_weights()
        self.thresholds = config.get_scoring_thresholds()

    def score_candidates(self, features: List[FeatureVector]) -> List[FeatureVector]:
        """
        Calculates Stage 2 score for each candidate feature vector using configured weights.
        Sets stage2_score and stage2_score_breakdown fields.
        """
        for f in features:
            # If already removed in Stage 1, skip or score as 0
            if f.stage1_removed:
                f.stage2_score = 0.0
                f.stage2_score_breakdown = json.dumps({"note": "Stage 1 Filtered Out", "score": 0.0})
                continue

            score = 0.0
            breakdown: Dict[str, float] = {}

            # 1. ASN and network context
            if f.is_residential_or_broadband_asn:
                w = self.weights.get("is_residential_or_broadband_asn", 15.0)
                score += w
                breakdown["is_residential_or_broadband_asn"] = w
            if f.is_cloud_or_cdn_asn:
                w = self.weights.get("is_cloud_or_cdn_asn", -20.0)
                score += w
                breakdown["is_cloud_or_cdn_asn"] = w
            if f.is_tor_exit:
                w = self.weights.get("is_tor_exit", -30.0)
                score += w
                breakdown["is_tor_exit"] = w
            if f.is_known_vpn:
                w = self.weights.get("is_known_vpn", -20.0)
                score += w
                breakdown["is_known_vpn"] = w

            # 2. Device/banner exposure
            if f.has_router_banner:
                w = self.weights.get("has_router_banner", 20.0)
                score += w
                breakdown["has_router_banner"] = w
            if f.has_vpn_banner:
                w = self.weights.get("has_vpn_banner", 10.0)
                score += w
                breakdown["has_vpn_banner"] = w
            if f.has_iot_banner:
                w = self.weights.get("has_iot_banner", 15.0)
                score += w
                breakdown["has_iot_banner"] = w
            if f.has_proxy_banner:
                w = self.weights.get("has_proxy_banner", 25.0)
                score += w
                breakdown["has_proxy_banner"] = w
            if f.has_eol_device_hint:
                w = self.weights.get("has_eol_device_hint", 10.0)
                score += w
                breakdown["has_eol_device_hint"] = w
            if f.has_high_port_tls:
                w = self.weights.get("has_high_port_tls", 15.0)
                score += w
                breakdown["has_high_port_tls"] = w

            # 3. TLS/certificate behavior
            if f.jarm_seen_in_positive:
                w = self.weights.get("jarm_seen_in_positive", 25.0)
                score += w
                breakdown["jarm_seen_in_positive"] = w
            if f.cert_validity_le_30d:
                w = self.weights.get("cert_validity_le_30d", 15.0)
                score += w
                breakdown["cert_validity_le_30d"] = w
            if f.cert_self_signed:
                w = self.weights.get("cert_self_signed", 10.0)
                score += w
                breakdown["cert_self_signed"] = w
            if f.cert_reused_across_asns:
                w = self.weights.get("cert_reused_across_asns", 20.0)
                score += w
                breakdown["cert_reused_across_asns"] = w
            if f.cert_seen_in_positive:
                w = self.weights.get("cert_seen_in_positive", 35.0)
                score += w
                breakdown["cert_seen_in_positive"] = w

            # 4. Proximity
            if f.same_asn_as_positive:
                w = self.weights.get("same_asn_as_positive", 10.0)
                score += w
                breakdown["same_asn_as_positive"] = w
            if f.same_jarm_as_positive:
                w = self.weights.get("same_jarm_as_positive", 15.0)
                score += w
                breakdown["same_jarm_as_positive"] = w
            if f.same_cert_as_positive:
                w = self.weights.get("same_cert_as_positive", 30.0)
                score += w
                breakdown["same_cert_as_positive"] = w

            # 5. Banner similarity
            sim = f.banner_similarity_to_positive or 0.0
            if sim > 0.0:
                mult = self.weights.get("banner_similarity_weight_multiplier", 20.0)
                w = sim * mult
                score += w
                breakdown["banner_similarity_to_positive"] = round(w, 2)

            # 6. Temporal
            if f.reobserved_within_15d:
                w = self.weights.get("reobserved_within_15d", 15.0)
                score += w
                breakdown["reobserved_within_15d"] = w

            # Check thresholds to attach flag in breakdown
            high_th = self.thresholds.get("high_confidence", 75.0)
            med_th = self.thresholds.get("medium_confidence", 45.0)
            
            confidence = "low"
            if score >= high_th:
                confidence = "high"
            elif score >= med_th:
                confidence = "medium"

            breakdown["confidence_flag"] = confidence
            breakdown["total_score"] = score

            f.stage2_score = score
            f.stage2_score_breakdown = json.dumps(breakdown)

        return features
