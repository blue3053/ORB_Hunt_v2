import os
from copy import deepcopy
from pathlib import Path
from typing import Dict, Any

try:
    import yaml
except ImportError:
    yaml = None

DEFAULT_CONFIG_DIR = Path("configs")

DEFAULT_CONFIGS: Dict[str, Dict[str, Any]] = {
    "censys.yaml": {
        "censys": {
            "api_url": "https://search.censys.io/api",
            "timeout_seconds": 30,
            "max_retries": 5,
            "backoff_factor": 2.0,
            "rate_limit_per_second": 5,
            "historical_matching": {
                "default_window_days_before": 7,
                "default_window_days_after": 7,
                "publication_fallback_days_before": 30,
                "publication_fallback_days_after": 7,
            },
            "adaptive_pivoting": {
                "max_candidates_per_pivot": 1000,
                "expected_signal_types": ["same_cert", "same_jarm", "same_banner"],
            },
        }
    },
    "scoring_weights.yaml": {
        "scoring": {
            "thresholds": {
                "high_confidence": 75.0,
                "medium_confidence": 45.0,
                "low_confidence": 20.0,
            },
            "weights": {
                "is_residential_or_broadband_asn": 15.0,
                "is_cloud_or_cdn_asn": -20.0,
                "is_tor_exit": -30.0,
                "is_known_vpn": -20.0,
                "has_router_banner": 20.0,
                "has_vpn_banner": 10.0,
                "has_iot_banner": 15.0,
                "has_proxy_banner": 25.0,
                "has_eol_device_hint": 10.0,
                "has_high_port_tls": 15.0,
                "jarm_seen_in_positive": 25.0,
                "cert_validity_le_30d": 15.0,
                "cert_self_signed": 10.0,
                "cert_reused_across_asns": 20.0,
                "cert_seen_in_positive": 35.0,
                "banner_similarity_weight_multiplier": 20.0,
                "same_asn_as_positive": 10.0,
                "same_jarm_as_positive": 15.0,
                "same_cert_as_positive": 30.0,
                "reobserved_within_15d": 15.0,
            },
        }
    },
    "allowlists.yaml": {
        "allowlist_config": {
            "registry_path": "data_registry/allowlists.csv",
            "local_allowlists_dir": "data/raw/allowlists/",
            "default_asns": [15169, 16509, 24940, 16276, 8075, 13335, 20940],
            "default_ips": ["8.8.8.8", "8.8.4.4", "1.1.1.1"],
            "default_user_agents_or_banners": ["censys-scanner", "shodan", "shadowserver"],
        }
    },
}

class AppConfig:
    def __init__(self, config_dir: Path = DEFAULT_CONFIG_DIR):
        self.config_dir = Path(config_dir)
        self.sources = self._load_yaml("sources.yaml").get("sources", [])
        self.censys = self._load_yaml("censys.yaml").get("censys", {})
        self.label_policy = self._load_yaml("labeling_policy.yaml").get("label_policy", {})
        self.scoring = self._load_yaml("scoring_weights.yaml").get("scoring", {})
        self.allowlist_cfg = self._load_yaml("allowlists.yaml").get("allowlist_config", {})

    def _load_yaml(self, filename: str) -> Dict[str, Any]:
        filepath = self.config_dir / filename
        if yaml is None:
            return deepcopy(DEFAULT_CONFIGS.get(filename, {}))
        if not filepath.exists():
            # Fallback to absolute check or empty dictionary
            return deepcopy(DEFAULT_CONFIGS.get(filename, {}))
        with open(filepath, "r", encoding="utf-8") as f:
            try:
                return yaml.safe_load(f) or {}
            except Exception:
                return deepcopy(DEFAULT_CONFIGS.get(filename, {}))

    def get_scoring_weights(self) -> Dict[str, float]:
        return self.scoring.get("weights", {})

    def get_scoring_thresholds(self) -> Dict[str, float]:
        return self.scoring.get("thresholds", {})
