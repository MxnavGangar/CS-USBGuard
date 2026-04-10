"""
usb_guard.py — USB Detection & Advanced File Scanner
Includes: magic-byte signature checking, Shannon entropy analysis,
hidden file detection, double-extension, depth anomaly, and more.
"""

import os
import re
import math
import stat
import struct
import psutil
import time
from typing import Dict, List, Optional
from dataclasses import dataclass, field

# ── Indicator weights ──────────────────────────────────────────────────────────
INDICATOR_WEIGHTS = {
    'executable_extension': 5,
    'autorun_file':         8,
    'hidden_file':          4,
    'suspicious_name':      6,
    'size_anomaly':         3,
    'deep_directory':       2,
    'double_extension':     5,
    'high_density':         4,
    'high_entropy':         7,   # INNOVATIVE: packed/encrypted payload
    'signature_mismatch':   9,   # INNOVATIVE: magic bytes don't match extension
}

SUSPICIOUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.vbs', '.js',
    '.ps1', '.scr', '.pif', '.msi', '.com', '.hta',
}
SUSPICIOUS_EXACT_NAMES = {'autorun.inf', 'desktop.ini'}
SUSPICIOUS_NAME_PATTERNS = [
    re.compile(r'\.(pdf|docx?|xlsx?|jpg|png)\.(exe|bat|cmd|vbs|ps1)$', re.IGNORECASE),
    re.compile(r'\s+\.(exe|bat|vbs)$', re.IGNORECASE),
    re.compile(r'^(invoice|salary|password|credentials|resume|report|cv)\b', re.IGNORECASE),
]

MAX_SAFE_DEPTH    = 4
SIZE_ANOMALY_CEIL = 50 * 1024 * 1024
ENTROPY_THRESHOLD = 7.2   # bits/byte — above this = likely packed/encrypted
MAX_ENTROPY_BYTES = 65536  # read up to 64 KB for entropy calc

# ── Magic byte signatures: extension → expected header bytes ──────────────────
# INNOVATIVE: detects renamed executables (PE header under .pdf etc.)
MAGIC_SIGNATURES: Dict[str, List[bytes]] = {
    '.exe': [b'MZ'],
    '.com': [b'MZ'],
    '.pdf': [b'%PDF'],
    '.png': [b'\x89PNG'],
    '.jpg': [b'\xff\xd8\xff'],
    '.gif': [b'GIF87a', b'GIF89a'],
    '.zip': [b'PK\x03\x04'],
    '.docx': [b'PK\x03\x04'],
    '.xlsx': [b'PK\x03\x04'],
    '.elf': [b'\x7fELF'],
}
# Any extension pretending to be a doc but having PE/ELF header = mismatch
NON_EXEC_EXTENSIONS = {'.pdf', '.docx', '.xlsx', '.jpg', '.png', '.gif', '.zip', '.txt', '.csv'}


def _is_hidden(filepath: str) -> bool:
    if os.path.basename(filepath).startswith('.'):
        return True
    try:
        attrs = os.stat(filepath).st_file_attributes
        return bool(attrs & stat.FILE_ATTRIBUTE_HIDDEN)
    except AttributeError:
        pass
    return False


def _depth(root: str, base: str) -> int:
    rel = os.path.relpath(root, base)
    return 0 if rel == '.' else len(rel.split(os.sep))


def _double_ext(filename: str) -> bool:
    parts = filename.lower().split('.')
    if len(parts) >= 3:
        inner, outer = '.' + parts[-2], '.' + parts[-1]
        if inner in NON_EXEC_EXTENSIONS and outer in SUSPICIOUS_EXTENSIONS:
            return True
    return False


def _shannon_entropy(data: bytes) -> float:
    """INNOVATIVE: compute Shannon entropy of a byte sequence (bits/byte)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    entropy = 0.0
    for f in freq:
        if f:
            p = f / n
            entropy -= p * math.log2(p)
    return entropy


def _read_magic(filepath: str, n: int = 8) -> Optional[bytes]:
    try:
        with open(filepath, 'rb') as f:
            return f.read(n)
    except OSError:
        return None


def _check_signature_mismatch(filepath: str, ext: str) -> bool:
    """
    INNOVATIVE: Read the first few bytes of a file and compare against
    known magic signatures. Returns True if the file header suggests it
    is actually an executable disguised as an innocuous file type.
    """
    magic = _read_magic(filepath)
    if not magic:
        return False
    # If file has a non-exec extension but starts with PE or ELF header → mismatch
    if ext in NON_EXEC_EXTENSIONS:
        if magic[:2] == b'MZ' or magic[:4] == b'\x7fELF':
            return True
    # Check expected signature for this extension
    expected = MAGIC_SIGNATURES.get(ext)
    if expected:
        if not any(magic.startswith(sig) for sig in expected):
            # Only flag as mismatch if it looks like an executable header
            if magic[:2] == b'MZ' or magic[:4] == b'\x7fELF':
                return True
    return False


def _check_entropy(filepath: str) -> Optional[float]:
    """INNOVATIVE: Measure file entropy. High entropy = packed/encrypted payload."""
    try:
        with open(filepath, 'rb') as f:
            data = f.read(MAX_ENTROPY_BYTES)
        return _shannon_entropy(data)
    except OSError:
        return None


@dataclass
class FileIndicator:
    path:        str
    filename:    str
    size_bytes:  int
    depth:       int
    flags:       List[str] = field(default_factory=list)
    raw_score:   int = 0
    entropy:     float = 0.0
    magic_bytes: str = ''


@dataclass
class ScanReport:
    drive_path:       str
    total_files:      int
    suspicious_files: List[FileIndicator]
    indicator_counts: Dict[str, int]
    scan_duration_s:  float
    density_bonus:    int


class USBGuard:
    def __init__(self):
        self.known_drives: set = self._removable()

    def _removable(self) -> set:
        drives = set()
        for p in psutil.disk_partitions(all=True):
            if 'removable' in p.opts:
                drives.add(p.device)
        return drives

    def detect_new_drive(self) -> Optional[str]:
        current = self._removable()
        new = current - self.known_drives
        self.known_drives = current
        return new.pop() if new else None

    def get_current_drives(self) -> set:
        return self._removable()

    def scan_drive(self, drive_path: str) -> ScanReport:
        t0 = time.time()
        suspicious: List[FileIndicator] = []
        counts: Dict[str, int] = {k: 0 for k in INDICATOR_WEIGHTS}
        total = 0

        try:
            for root, dirs, files in os.walk(drive_path):
                d = _depth(root, drive_path)
                # Skip system dirs to avoid scanning 140K Windows system files
                dirs[:] = [x for x in dirs if x.lower() not in
                           {'windows', 'system volume information', '$recycle.bin',
                            'program files', 'program files (x86)', 'programdata'}]

                for fname in files:
                    total += 1
                    fpath  = os.path.join(root, fname)
                    flower = fname.lower()
                    _, ext = os.path.splitext(flower)
                    flags: List[str] = []
                    file_entropy = 0.0
                    magic_str    = ''

                    # 1. Executable extension
                    if ext in SUSPICIOUS_EXTENSIONS:
                        flags.append('executable_extension')
                        counts['executable_extension'] += 1

                    # 2. autorun.inf / exact name match
                    if flower in SUSPICIOUS_EXACT_NAMES:
                        flags.append('autorun_file')
                        counts['autorun_file'] += 1

                    # 3. Hidden file
                    if _is_hidden(fpath):
                        flags.append('hidden_file')
                        counts['hidden_file'] += 1

                    # 4. Double extension disguise
                    if _double_ext(fname):
                        flags.append('double_extension')
                        counts['double_extension'] += 1

                    # 5. Suspicious naming pattern
                    for pat in SUSPICIOUS_NAME_PATTERNS:
                        if pat.search(fname):
                            flags.append('suspicious_name')
                            counts['suspicious_name'] += 1
                            break

                    # 6. Deep directory
                    if d > MAX_SAFE_DEPTH:
                        flags.append('deep_directory')
                        counts['deep_directory'] += 1

                    # 7. INNOVATIVE: Signature mismatch (magic bytes check)
                    if ext in (SUSPICIOUS_EXTENSIONS | NON_EXEC_EXTENSIONS):
                        if _check_signature_mismatch(fpath, ext):
                            flags.append('signature_mismatch')
                            counts['signature_mismatch'] += 1

                    # 8. INNOVATIVE: Shannon entropy analysis
                    if ext in SUSPICIOUS_EXTENSIONS or 'signature_mismatch' in flags:
                        ent = _check_entropy(fpath)
                        if ent is not None:
                            file_entropy = ent
                            if ent > ENTROPY_THRESHOLD:
                                flags.append('high_entropy')
                                counts['high_entropy'] += 1

                    try:
                        size = os.path.getsize(fpath)
                    except OSError:
                        size = 0

                    # 9. Size anomaly
                    if ext in SUSPICIOUS_EXTENSIONS and size > SIZE_ANOMALY_CEIL:
                        flags.append('size_anomaly')
                        counts['size_anomaly'] += 1

                    # Magic bytes preview string
                    mb = _read_magic(fpath, 4)
                    if mb:
                        magic_str = mb.hex().upper()

                    if flags:
                        score = sum(INDICATOR_WEIGHTS.get(f, 0) for f in flags)
                        suspicious.append(FileIndicator(
                            path=fpath, filename=fname,
                            size_bytes=size, depth=d,
                            flags=flags, raw_score=score,
                            entropy=round(file_entropy, 2),
                            magic_bytes=magic_str,
                        ))
        except (PermissionError, OSError):
            pass

        density_bonus = 0
        if len(suspicious) >= 10:
            density_bonus = INDICATOR_WEIGHTS['high_density'] * 3
            counts['high_density'] = 3
        elif len(suspicious) >= 5:
            density_bonus = INDICATOR_WEIGHTS['high_density']
            counts['high_density'] = 1

        return ScanReport(
            drive_path=drive_path,
            total_files=total,
            suspicious_files=suspicious,
            indicator_counts=counts,
            scan_duration_s=round(time.time() - t0, 3),
            density_bonus=density_bonus,
        )
