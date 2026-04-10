"""
decoy_shield.py — DecoyShield Behavioral Honeypot Engine
=========================================================
Deploys monitored bait files. Tracks and diffs every change made to them
so the activity log shows exactly what was done (text added, removed,
lines changed, file deleted, file renamed, etc.)
"""

import os
import time
import difflib
import threading
from dataclasses import dataclass, field
from typing import List, Dict, Callable, Optional

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler, FileSystemEvent
    WATCHDOG_OK = True
except ImportError:
    WATCHDOG_OK = False


DECOY_FILES = {
    'Passwords.txt':           'admin:P@ssw0rd123\nroot:toor\nbackup:backup2024',
    'Salary_Details.txt':      'Employee,Salary\nJohn Doe,85000\nJane Smith,92000',
    'Exam_Papers.txt':         'CONFIDENTIAL — Mid-Sem Questions 2024\nQ1: Define polymorphism...',
    'Finance_Report.xlsx.txt': 'Q3 Net Revenue: 4,20,00,000\nQ4 Projected: 5,10,00,000',
    'SSH_Keys.txt':            '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...(DECOY)',
    'Credentials_Backup.txt':  'AWS_ACCESS_KEY=AKIAIOSFODNN7FAKE\nAWS_SECRET=FAKE',
}

VELOCITY_WINDOW    = 10   # seconds
VELOCITY_THRESHOLD = 3    # events in window = suspicious
MAX_PREVIEW_CHARS  = 60   # truncate long lines in diff output
DEBOUNCE_SECS      = 0.4  # wait after last write before reading (editors write multiple times)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _read_safe(path: str) -> Optional[str]:
    """Read file text, return None on any error."""
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return None


def _trunc(s: str, n: int = MAX_PREVIEW_CHARS) -> str:
    s = s.rstrip('\n')
    return s if len(s) <= n else s[:n] + '…'


def _size_label(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    return f"{n / 1024:.1f} KB"


def _diff_detail(before: str, after: str) -> List[str]:
    """
    Produce human-readable change lines from a before/after text diff.
    Returns a list of strings like:
      • Line 2 changed:  "root:toor"  →  "root:h4ck3d"
      • Line 3 added:    "newuser:pass"
      • Line 1 removed:  "admin:P@ssw0rd123"
      • Content cleared  (was 3 lines)
      • 142 bytes added  (file grew from 20 B to 162 B)
    """
    lines_before = before.splitlines()
    lines_after  = after.splitlines()
    details: List[str] = []

    # Size change summary
    sb, sa = len(before.encode()), len(after.encode())
    if sa > sb:
        details.append(f"File grew: {_size_label(sb)} → {_size_label(sa)}  (+{_size_label(sa - sb)})")
    elif sa < sb:
        details.append(f"File shrank: {_size_label(sb)} → {_size_label(sa)}  (-{_size_label(sb - sa)})")

    # Full wipe
    if after.strip() == '':
        details.append(f"Content cleared  (was {len(lines_before)} line(s))")
        return details

    # Line-level diff
    matcher = difflib.SequenceMatcher(None, lines_before, lines_after, autojunk=False)
    change_count = 0

    for op, i1, i2, j1, j2 in matcher.get_opcodes():
        if op == 'equal':
            continue

        if change_count >= 6:
            details.append(f"  … and more changes")
            break

        if op == 'replace':
            # Line-by-line pairing inside the replaced block
            for k, (old, new) in enumerate(zip(lines_before[i1:i2], lines_after[j1:j2])):
                details.append(
                    f"  Line {i1 + k + 1} changed:   \"{_trunc(old)}\"  →  \"{_trunc(new)}\""
                )
                change_count += 1
                if change_count >= 6:
                    break
            # Extra added lines in the replacement
            extra_add = (j2 - j1) - (i2 - i1)
            if extra_add > 0 and change_count < 6:
                for new_line in lines_after[j1 + (i2 - i1):j2]:
                    details.append(f"  Line {j1 + (i2 - i1) + 1} added:     \"{_trunc(new_line)}\"")
                    change_count += 1
            # Extra removed lines
            extra_del = (i2 - i1) - (j2 - j1)
            if extra_del > 0 and change_count < 6:
                for old_line in lines_before[i1 + (j2 - j1):i2]:
                    details.append(f"  Line {i1 + (j2 - j1) + 1} removed:   \"{_trunc(old_line)}\"")
                    change_count += 1

        elif op == 'insert':
            for new_line in lines_after[j1:j2]:
                details.append(f"  Line {j1 + 1} added:     \"{_trunc(new_line)}\"")
                change_count += 1
                if change_count >= 6:
                    break

        elif op == 'delete':
            for old_line in lines_before[i1:i2]:
                details.append(f"  Line {i1 + 1} removed:   \"{_trunc(old_line)}\"")
                change_count += 1
                if change_count >= 6:
                    break

    if not details:
        details.append("  Content unchanged in bytes but file was touched (metadata write)")

    return details


# ── Data classes ───────────────────────────────────────────────────────────────

@dataclass
class DecoyEvent:
    timestamp:   float
    decoy_name:  str
    event_type:  str          # 'modified' | 'deleted' | 'renamed' | 'created'
    src_path:    str
    dest_path:   Optional[str]  = None
    diff_detail: List[str]      = field(default_factory=list)  # human-readable changes
    size_before: int            = 0
    size_after:  int            = 0


@dataclass
class AttackerProfile:
    session_start:         float         = field(default_factory=time.time)
    events:                List[DecoyEvent] = field(default_factory=list)
    first_decoy_touched:   Optional[str] = None
    unique_decoys_touched: set           = field(default_factory=set)
    event_type_counts:     Dict[str,int] = field(default_factory=dict)
    max_velocity:          float         = 0.0
    suspicion_level:       str           = 'Normal'

    def add_event(self, event: DecoyEvent):
        self.events.append(event)
        if self.first_decoy_touched is None:
            self.first_decoy_touched = event.decoy_name
        self.unique_decoys_touched.add(event.decoy_name)
        self.event_type_counts[event.event_type] = \
            self.event_type_counts.get(event.event_type, 0) + 1
        self._update_velocity()
        self._classify()

    def _update_velocity(self):
        now    = time.time()
        window = [e for e in self.events if now - e.timestamp <= VELOCITY_WINDOW]
        self.max_velocity = max(self.max_velocity, len(window))

    def _classify(self):
        ec = self.event_type_counts
        n  = len(self.unique_decoys_touched)
        if ec.get('deleted', 0) >= 1 or ec.get('renamed', 0) >= 2:
            self.suspicion_level = 'Highly Malicious'
        elif ec.get('modified', 0) >= 3 or \
             (n >= 3 and self.max_velocity >= VELOCITY_THRESHOLD):
            self.suspicion_level = 'Highly Malicious'
        elif ec.get('modified', 0) >= 1 or n >= 2 or self.max_velocity >= 2:
            self.suspicion_level = 'Suspicious'
        else:
            self.suspicion_level = 'Normal'

    def summary_lines(self) -> List[str]:
        return [
            f"First decoy touched : {self.first_decoy_touched or 'None'}",
            f"Unique decoys hit   : {len(self.unique_decoys_touched)} / {len(DECOY_FILES)}",
            f"Event breakdown     : {self.event_type_counts}",
            f"Peak velocity       : {self.max_velocity:.0f} events/{VELOCITY_WINDOW}s",
            f"Suspicion level     : {self.suspicion_level}",
        ]


# ── Watchdog handler ───────────────────────────────────────────────────────────

class _Handler(FileSystemEventHandler):
    """
    Intercepts filesystem events on the decoy directory.
    For modifications, performs a before/after content diff.
    Snapshots are kept in memory so we always have a 'before' state.
    A debounce timer prevents duplicate firings from editors that do
    multiple rapid writes per save.
    """

    def __init__(self,
                 on_event:  Callable[[DecoyEvent], None],
                 snapshots: Dict[str, str]):
        super().__init__()
        self._on_event  = on_event
        self._snapshots = snapshots          # fname → last known content
        self._timers:   Dict[str, threading.Timer] = {}
        self._lock      = threading.Lock()

    def _is_decoy(self, path: str) -> bool:
        return os.path.basename(path) in DECOY_FILES

    # ── Event handlers ─────────────────────────────────────────────────────────

    def on_modified(self, ev: 'FileSystemEvent'):
        if ev.is_directory or not self._is_decoy(ev.src_path):
            return
        fname = os.path.basename(ev.src_path)
        # Debounce: cancel any pending timer for this file, restart it
        with self._lock:
            if fname in self._timers:
                self._timers[fname].cancel()
            t = threading.Timer(DEBOUNCE_SECS,
                                self._fire_modified, args=(ev.src_path, fname))
            self._timers[fname] = t
        t.start()

    def _fire_modified(self, path: str, fname: str):
        with self._lock:
            self._timers.pop(fname, None)

        before  = self._snapshots.get(fname, DECOY_FILES.get(fname, ''))
        after   = _read_safe(path) or ''

        # Skip if content is genuinely identical (e.g. access-time touch)
        if before == after:
            return

        details  = _diff_detail(before, after)
        sb, sa   = len(before.encode()), len(after.encode())

        event = DecoyEvent(
            timestamp   = time.time(),
            decoy_name  = fname,
            event_type  = 'modified',
            src_path    = path,
            diff_detail = details,
            size_before = sb,
            size_after  = sa,
        )
        # Update snapshot to new content
        self._snapshots[fname] = after
        self._on_event(event)

    def on_deleted(self, ev: 'FileSystemEvent'):
        if ev.is_directory or not self._is_decoy(ev.src_path):
            return
        fname  = os.path.basename(ev.src_path)
        before = self._snapshots.get(fname, DECOY_FILES.get(fname, ''))
        lines  = before.splitlines()

        details = [f"File deleted. Last known content ({len(lines)} line(s)):"]
        for i, ln in enumerate(lines[:5], 1):
            details.append(f"  Line {i}: \"{_trunc(ln)}\"")
        if len(lines) > 5:
            details.append(f"  … ({len(lines) - 5} more line(s))")

        self._on_event(DecoyEvent(
            timestamp   = time.time(),
            decoy_name  = fname,
            event_type  = 'deleted',
            src_path    = ev.src_path,
            diff_detail = details,
            size_before = len(before.encode()),
        ))

    def on_moved(self, ev: 'FileSystemEvent'):
        if ev.is_directory or not self._is_decoy(ev.src_path):
            return
        fname    = os.path.basename(ev.src_path)
        new_name = os.path.basename(ev.dest_path)
        before   = self._snapshots.get(fname, DECOY_FILES.get(fname, ''))

        details = [
            f"File renamed:  \"{fname}\"  →  \"{new_name}\"",
            f"Content at time of rename ({len(before.splitlines())} line(s), "
            f"{_size_label(len(before.encode()))}):",
        ]
        for i, ln in enumerate(before.splitlines()[:3], 1):
            details.append(f"  Line {i}: \"{_trunc(ln)}\"")

        self._on_event(DecoyEvent(
            timestamp   = time.time(),
            decoy_name  = fname,
            event_type  = 'renamed',
            src_path    = ev.src_path,
            dest_path   = ev.dest_path,
            diff_detail = details,
            size_before = len(before.encode()),
        ))

    def on_created(self, ev: 'FileSystemEvent'):
        if ev.is_directory or not self._is_decoy(ev.src_path):
            return
        fname   = os.path.basename(ev.src_path)
        content = _read_safe(ev.src_path) or ''
        self._snapshots[fname] = content

        details = [f"File created/restored.  {len(content.splitlines())} line(s), "
                   f"{_size_label(len(content.encode()))}."]
        self._on_event(DecoyEvent(
            timestamp   = time.time(),
            decoy_name  = fname,
            event_type  = 'created',
            src_path    = ev.src_path,
            diff_detail = details,
            size_after  = len(content.encode()),
        ))


# ── DecoyShield ────────────────────────────────────────────────────────────────

class DecoyShield:
    def __init__(self,
                 decoy_dir: str = 'decoys',
                 on_alert: Optional[Callable[[DecoyEvent, AttackerProfile], None]] = None):
        self.decoy_dir  = os.path.abspath(decoy_dir)
        self.on_alert   = on_alert
        self.profile    = AttackerProfile()
        self._observer: Optional[Observer] = None
        self._lock      = threading.Lock()
        self._active    = False
        # fname → current content snapshot (populated on deploy/start)
        self._snapshots: Dict[str, str] = {}

    def deploy(self) -> str:
        os.makedirs(self.decoy_dir, exist_ok=True)
        for fname, content in DECOY_FILES.items():
            fpath = os.path.join(self.decoy_dir, fname)
            with open(fpath, 'w', encoding='utf-8') as f:
                f.write(content)
            self._snapshots[fname] = content   # baseline snapshot
        return self.decoy_dir

    def redeploy_missing(self):
        for fname, content in DECOY_FILES.items():
            fpath = os.path.join(self.decoy_dir, fname)
            if not os.path.exists(fpath):
                with open(fpath, 'w', encoding='utf-8') as f:
                    f.write(content)
                self._snapshots[fname] = content

    def start(self) -> bool:
        if not WATCHDOG_OK:
            return False
        os.makedirs(self.decoy_dir, exist_ok=True)
        # Seed snapshots from whatever is on disk right now
        for fname in DECOY_FILES:
            fpath = os.path.join(self.decoy_dir, fname)
            content = _read_safe(fpath)
            if content is not None:
                self._snapshots[fname] = content
        handler = _Handler(self._handle, self._snapshots)
        self._observer = Observer()
        self._observer.schedule(handler, self.decoy_dir, recursive=False)
        self._observer.start()
        self._active = True
        return True

    def stop(self):
        self._active = False
        if self._observer:
            self._observer.stop()
            self._observer.join()
            self._observer = None

    def is_active(self) -> bool:
        return self._active

    def _handle(self, event: DecoyEvent):
        with self._lock:
            self.profile.add_event(event)
            if event.event_type == 'deleted':
                threading.Timer(0.8, self.redeploy_missing).start()
            if self.on_alert:
                self.on_alert(event, self.profile)

    def get_profile(self) -> AttackerProfile:
        with self._lock:
            return self.profile

    def reset_profile(self):
        with self._lock:
            self.profile = AttackerProfile()

    def decoy_count(self) -> int:
        return len(DECOY_FILES)

    def deployed_count(self) -> int:
        if not os.path.exists(self.decoy_dir):
            return 0
        return sum(1 for f in DECOY_FILES
                   if os.path.exists(os.path.join(self.decoy_dir, f)))
