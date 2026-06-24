from datetime import datetime, timedelta
from typing import List

def check_reobserved_within_15d(obs_times: List[datetime], target_time: datetime) -> bool:
    """
    Returns True if there is another observation within 15 days of the target_time,
    implying persistent re-observation.
    """
    if len(obs_times) < 2:
        return False
        
    diff_limit = timedelta(days=15)
    for t in obs_times:
        # Avoid comparing the exact target observation with itself
        if abs(t - target_time) > timedelta(seconds=1):
            if abs(t - target_time) <= diff_limit:
                return True
                
    return False
