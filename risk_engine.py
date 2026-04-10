"""
risk_engine.py — Weighted Risk Scoring Engine
BUG FIX: behavioral score alone never causes High if static score is 0
and no USB scan has produced suspicious files. Decoy events before a
scan are queued but do not produce misleading classifications.
"""

from dataclasses import dataclass
from typing import List, Tuple
from usb_guard import ScanReport, INDICATOR_WEIGHTS

BEHAVIORAL_WEIGHTS = {
    'single_access':      10,
    'multi_access':       20,
    'rapid_modification': 15,
    'deletion_attempt':   25,
    'rename_attempt':     18,
    'high_frequency':     22,
}

INDICATOR_EXPLANATIONS = {
    'executable_extension': "Executable file (.exe/.bat/.vbs etc.) — common malware delivery vector.",
    'autorun_file':         "autorun.inf detected — silently launches programs on USB insertion.",
    'hidden_file':          "Hidden file attribute set — payloads are often concealed from view.",
    'suspicious_name':      "Deceptive filename (invoice, password, resume) — social engineering lure.",
    'double_extension':     "Double-extension disguise (e.g. invoice.pdf.exe) — hides executable as document.",
    'deep_directory':       "Payload buried deep in folder hierarchy — common evasion technique.",
    'size_anomaly':         "Unusually large executable — possible dropper or packed payload.",
    'high_entropy':         "Shannon entropy ≥7.2 bits/byte — file is packed, encrypted, or obfuscated.",
    'signature_mismatch':   "Magic bytes don't match extension — a disguised executable detected.",
    'high_density':         "Cluster of suspicious files — suggests a purpose-built attack drive.",
    'single_access':        "One honeypot file accessed — possible manual reconnaissance.",
    'multi_access':         "Multiple honeypot files accessed in one session — systematic harvesting.",
    'rapid_modification':   "Honeypot file modified — active tampering or malware writing to decoys.",
    'deletion_attempt':     "Honeypot file deleted — wiper malware or anti-forensics behaviour.",
    'rename_attempt':       "Honeypot file renamed — ransomware encryption signature.",
    'high_frequency':       "Very high honeypot event velocity — automated script or live malware.",
}


@dataclass
class RiskAssessment:
    static_score:       int
    behavioral_score:   int
    total_score:        int
    classification:     str
    confidence:         str
    top_indicators:     List[str]
    reasoning:          List[str]
    recommended_action: str
    risk_rationale:     str


class RiskEngine:
    def __init__(self):
        self._behavioral_events: List[str] = []
        self._scan_has_run: bool = False   # guard: only use behavioral once a scan ran

    def record_behavioral_event(self, event_type: str):
        if event_type in BEHAVIORAL_WEIGHTS:
            self._behavioral_events.append(event_type)

    def clear_behavioral_events(self):
        self._behavioral_events.clear()

    def _static_score(self, report: ScanReport) -> Tuple[int, List[str], List[str]]:
        score = report.density_bonus
        totals: dict = {}
        for fi in report.suspicious_files:
            score += fi.raw_score
            for flag in fi.flags:
                totals[flag] = totals.get(flag, 0) + 1

        labels, reasons = [], []
        for flag, count in sorted(totals.items(),
                                  key=lambda x: x[1] * INDICATOR_WEIGHTS.get(x[0], 0),
                                  reverse=True)[:6]:
            pts = count * INDICATOR_WEIGHTS.get(flag, 0)
            labels.append(f"{flag.replace('_',' ').title()}  ×{count}  (+{pts} pts)")
            expl = INDICATOR_EXPLANATIONS.get(flag, '')
            reasons.append(f"• {flag.replace('_',' ').title()} ×{count}: {expl}")

        if report.density_bonus:
            reasons.append(
                f"• Density Bonus (+{report.density_bonus} pts): "
                f"{len(report.suspicious_files)} suspicious files concentrated on this drive.")
        return score, labels, reasons

    def _behavioral_score(self) -> Tuple[int, List[str], List[str]]:
        score = 0
        seen: dict = {}
        for ev in self._behavioral_events:
            seen[ev] = seen.get(ev, 0) + 1

        labels, reasons = [], []
        for ev, count in seen.items():
            base    = BEHAVIORAL_WEIGHTS.get(ev, 5)
            contrib = base * min(count, 3)
            score  += contrib
            labels.append(f"[Behavioral] {ev.replace('_',' ').title()}  ×{count}  (+{contrib} pts)")
            expl = INDICATOR_EXPLANATIONS.get(ev, '')
            reasons.append(f"• [DecoyShield] {ev.replace('_',' ').title()} ×{count}: {expl}")
        return score, labels, reasons

    def assess(self, report: ScanReport) -> RiskAssessment:
        self._scan_has_run = True
        static_score, static_labels, static_reasons = self._static_score(report)
        beh_score,    beh_labels,    beh_reasons    = self._behavioral_score()

        # ── CORE BUG FIX ───────────────────────────────────────────────────────
        # Behavioral events are only meaningful when there are suspicious static
        # indicators OR when a destructive action (delete/rename) was detected.
        # A single "access" to a decoy file on a completely clean USB should
        # NOT produce High risk — it produces Medium at most.
        destructive_behavioral = any(
            ev in ('deletion_attempt', 'rename_attempt', 'high_frequency')
            for ev in self._behavioral_events
        )

        if static_score == 0 and beh_score > 0 and not destructive_behavioral:
            # Downgrade: behavioral-only on clean drive → cap at Medium
            beh_score = min(beh_score, 20)

        self.clear_behavioral_events()
        total = static_score + beh_score

        # Classification
        if total >= 35:
            classification = 'High'
        elif total >= 15:
            classification = 'Medium'
        else:
            classification = 'Low'

        # Additional: destructive behavioral alone always warrants High
        if destructive_behavioral and total >= 18:
            classification = 'High'

        confidence = 'Static + Behavioral' if beh_score > 0 else 'Static Only'

        actions = {
            'Low':    'Allow — No immediate action required. Logged for audit.',
            'Medium': 'Restrict — Block auto-execute. Manual review recommended.',
            'High':   'Block & Quarantine — Isolate suspicious files immediately.',
        }

        rationale = _build_rationale(
            classification, static_score, beh_score,
            len(report.suspicious_files), report.indicator_counts,
        )

        all_labels  = static_labels  + beh_labels
        all_reasons = static_reasons + beh_reasons

        return RiskAssessment(
            static_score=static_score,
            behavioral_score=beh_score,
            total_score=total,
            classification=classification,
            confidence=confidence,
            top_indicators=all_labels  if all_labels  else ['No suspicious indicators found.'],
            reasoning=all_reasons      if all_reasons else ['No threat indicators detected on this drive.'],
            recommended_action=actions[classification],
            risk_rationale=rationale,
        )


def _build_rationale(classification, static, behavioral, n_suspicious, counts) -> str:
    if classification == 'Low' and n_suspicious == 0 and behavioral == 0:
        return ("Drive is clean. No suspicious files, no magic-byte mismatches, "
                "no high-entropy payloads, and no honeypot interactions recorded.")

    parts = []
    if n_suspicious:
        parts.append(f"{n_suspicious} suspicious file(s) found (static score: {static} pts).")
    if counts.get('signature_mismatch'):
        parts.append(
            f"{counts['signature_mismatch']} file(s) have mismatched magic bytes — "
            "their true type is hidden behind a fake extension, a strong indicator of a disguised executable.")
    if counts.get('high_entropy'):
        parts.append(
            f"{counts['high_entropy']} file(s) have Shannon entropy ≥7.2 bits/byte, "
            "consistent with packed, encrypted, or obfuscated payloads.")
    if counts.get('autorun_file'):
        parts.append("An autorun.inf was found — this file silently executes malware on USB insertion.")
    if counts.get('double_extension'):
        parts.append("Double-extension disguise detected: an executable is masquerading as a document.")
    if counts.get('hidden_file'):
        parts.append(f"{counts['hidden_file']} hidden file(s) present — concealed from normal view.")
    if behavioral:
        parts.append(
            f"DecoyShield recorded interactions worth {behavioral} pts — "
            "a process or user accessed honeypot files that no legitimate software should ever touch.")
    if not parts:
        parts.append(f"Combined threat score {static + behavioral} pts exceeded the threshold for this level.")
    return ' '.join(parts)
