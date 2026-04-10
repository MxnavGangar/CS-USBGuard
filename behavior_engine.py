"""
behavior_engine.py — Attack Profiling & Behavioral Analysis Engine
Maps DecoyShield interaction patterns to known malware archetypes.
"""

from dataclasses import dataclass
from typing import List


ARCHETYPES = {
    'Ransomware': {
        'description': 'Rapid rename + modification across multiple targets.',
        'score':        30,
    },
    'Data Exfiltration Scout': {
        'description': 'Systematically reads all sensitive-looking files.',
        'score':        20,
    },
    'Wiper / Destructive Malware': {
        'description': 'Aggressively deletes files.',
        'score':        35,
    },
    'Automated Script / Dropper': {
        'description': 'High-frequency uniform access pattern.',
        'score':        25,
    },
    'Curious Insider': {
        'description': 'Single manual access; possible human exploration.',
        'score':         8,
    },
    'Unknown / Unclassified': {
        'description': 'Pattern does not match a known archetype.',
        'score':         5,
    },
}


@dataclass
class BehaviorReport:
    suspicion_level:    str
    matched_archetype:  str
    archetype_desc:     str
    behavioral_score:   int
    behavioral_events:  List[str]
    narrative:          str


def _match(profile) -> str:
    ec     = profile.event_type_counts
    n      = len(profile.unique_decoys_touched)
    vel    = profile.max_velocity

    if ec.get('deleted', 0) >= 1:
        return 'Wiper / Destructive Malware'
    if ec.get('renamed', 0) >= 1 and n >= 2:
        return 'Ransomware'
    if vel >= 5:
        return 'Automated Script / Dropper'
    if n >= 3 and ec.get('deleted', 0) == 0 and ec.get('renamed', 0) == 0:
        return 'Data Exfiltration Scout'
    if n == 1 and ec.get('modified', 0) == 0 and vel <= 2:
        return 'Curious Insider'
    return 'Unknown / Unclassified'


def _events(profile) -> List[str]:
    ec  = profile.event_type_counts
    n   = len(profile.unique_decoys_touched)
    out = []
    if ec.get('deleted', 0) >= 1:
        out.append('deletion_attempt')
    if ec.get('renamed', 0) >= 1:
        out.append('rename_attempt')
    if ec.get('modified', 0) >= 1:
        out.append('rapid_modification')
    if n >= 2:
        out.append('multi_access')
    elif n == 1:
        out.append('single_access')
    if profile.max_velocity >= 5:
        out.append('high_frequency')
    return out


def profile_to_score(profile) -> int:
    return ARCHETYPES.get(_match(profile), {}).get('score', 5)


def analyze_behavior(profile) -> BehaviorReport:
    archetype = _match(profile)
    info      = ARCHETYPES.get(archetype, ARCHETYPES['Unknown / Unclassified'])
    bev       = _events(profile)
    ec        = profile.event_type_counts
    n         = len(profile.unique_decoys_touched)
    ev_str    = ', '.join(f"{k}×{v}" for k, v in ec.items()) or 'none'

    narrative = (
        f"Interacted with {n} decoy file(s). "
        f"Events: [{ev_str}]. "
        f"Peak velocity: {profile.max_velocity:.0f} events/{10}s. "
        f"Archetype matched: '{archetype}'. "
        f"Behavioral contribution: +{info['score']} pts."
    )

    return BehaviorReport(
        suspicion_level=profile.suspicion_level,
        matched_archetype=archetype,
        archetype_desc=info['description'],
        behavioral_score=info['score'],
        behavioral_events=bev,
        narrative=narrative,
    )
