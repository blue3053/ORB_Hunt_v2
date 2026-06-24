import re
from typing import List, Set

def tokenize_banner(text: str) -> Set[str]:
    if not text:
        return set()
    # Normalize and split on non-alphanumeric chars
    tokens = re.findall(r"\b\w+\b", text.lower())
    return set(tokens)

def jaccard(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

def max_banner_similarity(candidate_banner: str, positive_banners: List[str]) -> float:
    c_tokens = tokenize_banner(candidate_banner)
    if not c_tokens or not positive_banners:
        return 0.0
    return max((jaccard(c_tokens, tokenize_banner(p)) for p in positive_banners if p), default=0.0)
