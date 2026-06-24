from typing import List, Dict
from orbhunt.schemas.models import PositiveIndicator

def deduplicate_positive_set(rows: List[PositiveIndicator]) -> List[PositiveIndicator]:
    """
    Merge by entity_key.
    Keep strongest label_tier.
    Merge sources, source_count, notes, date ranges.
    """
    grouped: Dict[str, List[PositiveIndicator]] = {}
    for row in rows:
        grouped.setdefault(row.entity_key, []).append(row)

    deduplicated = []
    
    tier_priority = {
        "orb_confirmed": 4,
        "edge_relay_or_proxy_abuse": 3,
        "botnet_c2_or_iot_c2": 2,
        "candidate_seed_only": 1,
        "exclude": 0
    }

    for key, group in grouped.items():
        # Find the one with highest priority tier
        best_row = max(group, key=lambda r: tier_priority.get(r.label_tier, 0))
        
        # Merge values
        all_sources = set()
        all_source_ids = set()
        all_campaigns = set()
        all_notes = []
        
        first_seens = []
        last_seens = []
        pub_dates = []
        
        confidence_scores = []
        
        for r in group:
            if r.source_name:
                all_sources.add(r.source_name)
            if r.source_id:
                all_source_ids.add(r.source_id)
            if r.campaign_name:
                all_campaigns.add(r.campaign_name)
            if r.notes:
                all_notes.append(r.notes)
            
            if r.first_seen:
                first_seens.append(r.first_seen)
            if r.last_seen:
                last_seens.append(r.last_seen)
            if r.publication_date:
                pub_dates.append(r.publication_date)
            
            confidence_scores.append(r.confidence_score)

        # Build merged object
        merged = best_row.model_copy()
        
        merged.source_id = ", ".join(sorted(all_source_ids))
        merged.source_name = ", ".join(sorted(all_sources))
        merged.campaign_name = ", ".join(sorted(all_campaigns)) if all_campaigns else None
        merged.notes = "; ".join(set(all_notes)) if all_notes else None
        
        merged.first_seen = min(first_seens) if first_seens else None
        merged.last_seen = max(last_seens) if last_seens else None
        merged.publication_date = min(pub_dates) if pub_dates else None
        
        merged.confidence_score = max(confidence_scores) if confidence_scores else 0.0
        
        deduplicated.append(merged)

    return deduplicated
