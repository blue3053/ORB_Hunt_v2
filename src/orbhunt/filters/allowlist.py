import csv
from pathlib import Path
from typing import Set, List, Tuple, Optional
from orbhunt.config import AppConfig
from orbhunt.logging_utils import get_logger

logger = get_logger("allowlist")

class Allowlist:
    def __init__(self, config: AppConfig):
        self.config = config
        self.allowlisted_asns: Set[int] = set()
        self.allowlisted_ips: Set[str] = set()
        self.allowlisted_domains: Set[str] = set()
        self.allowlisted_banners: List[str] = []

        # Load defaults from config
        allowlist_cfg = config.allowlist_cfg
        self.allowlisted_asns.update(allowlist_cfg.get("default_asns", []))
        self.allowlisted_ips.update(allowlist_cfg.get("default_ips", []))
        self.allowlisted_banners.extend(allowlist_cfg.get("default_user_agents_or_banners", []))

        # Load from data_registry/allowlists.csv
        registry_path = Path(allowlist_cfg.get("registry_path", "data_registry/allowlists.csv"))
        self._load_from_csv(registry_path)

        # Load from data/raw/allowlists/ directory if it exists
        local_dir = Path(allowlist_cfg.get("local_allowlists_dir", "data/raw/allowlists/"))
        if local_dir.exists() and local_dir.is_dir():
            for f in local_dir.glob("*.csv"):
                self._load_from_csv(f)

    def _load_from_csv(self, filepath: Path):
        if not filepath.exists():
            return
        logger.info("Loading allowlist file", path=str(filepath))
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    al_type = str(row.get("allowlist_type", "")).strip().lower()
                    val = str(row.get("value", "")).strip()
                    if not al_type or not val:
                        continue
                    
                    if al_type == "asn":
                        try:
                            self.allowlisted_asns.add(int(val))
                        except ValueError:
                            pass
                    elif al_type == "ip":
                        self.allowlisted_ips.add(val)
                    elif al_type in ("domain", "scanner", "banner"):
                        self.allowlisted_banners.append(val.lower())
        except Exception as e:
            logger.error("Failed loading allowlist file", path=str(filepath), error=str(e))

    def check_match(
        self,
        ip: str,
        asn: Optional[int],
        as_name: Optional[str],
        banner: Optional[str]
    ) -> Tuple[bool, Optional[str], Optional[str], Optional[str]]:
        """
        Checks if the host features match any allowlist items.
        Returns: (is_matched, reason, source, match_type)
        """
        # 1. IP match
        if ip in self.allowlisted_ips:
            return True, "IP is explicitly allowlisted", "allowlist_csv", "ip_exact"

        # 2. ASN match
        if asn is not None and asn in self.allowlisted_asns:
            return True, f"ASN {asn} ({as_name or ''}) is allowlisted", "allowlist_csv", "asn_exact"

        # 3. Banner or AS Name pattern match
        text_to_check = f"{(as_name or '')} {(banner or '')}".lower()
        for pattern in self.allowlisted_banners:
            if pattern in text_to_check:
                return True, f"Matched allowlist pattern: '{pattern}'", "allowlist_csv", "pattern_match"

        return False, None, None, None
