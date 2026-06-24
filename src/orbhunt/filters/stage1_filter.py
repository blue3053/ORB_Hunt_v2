from typing import List
from orbhunt.schemas import FeatureVector
from orbhunt.filters.allowlist import Allowlist

class Stage1Filter:
    def __init__(self, allowlist: Allowlist):
        self.allowlist = allowlist

    def filter_candidates(self, features: List[FeatureVector]) -> List[FeatureVector]:
        """
        Applies allowlist filtering to feature vectors.
        Mutates features list in place and sets stage1_removed / stage1_reason.
        """
        for f in features:
            matched, reason, src, match_type = self.allowlist.check_match(
                ip=f.ip,
                asn=f.asn,
                as_name=f.as_name,
                banner=None  # banner matching handled via AS Name or other patterns
            )
            
            # Additional checks using feature fields
            if not matched:
                if f.is_tor_exit:
                    matched = True
                    reason = "Tor exit node"
                elif f.is_known_vpn:
                    matched = True
                    reason = "Known VPN node"
                elif f.is_cloud_or_cdn_asn:
                    matched = True
                    reason = "Major Cloud or CDN ASN"

            if matched:
                f.stage1_removed = True
                f.stage1_reason = reason
            else:
                f.stage1_removed = False
                f.stage1_reason = None
                
        return features
