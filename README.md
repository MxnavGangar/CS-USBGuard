# USBGuard+ with DecoyShield Integration
### Multi-Layer USB Threat Detection, Access Control & Deception-Based Defense System

> **NMIMS Cybersecurity Project** — C109 Manav Gangar · C111 Nikhil Dsouza · C112 Shlok Agheda

---

## Project Overview

USBGuard+ is a production-quality USB security prototype that goes far beyond basic file scanning. It combines three independent detection mechanisms into a unified threat intelligence pipeline:

| Layer | Module | What It Does |
|---|---|---|
| **Static Analysis** | `usb_guard.py` + `risk_engine.py` | Scans USB file system for 7+ indicator types with weighted scoring |
| **Behavioral Detection** | `decoy_shield.py` + `behavior_engine.py` | Honeypot files catch malware through behavior, not signatures |
| **Automated Response** | `response_engine.py` | Alerts, restricts USB, quarantines files based on risk level |

---

## Folder Structure

```
usbguard_plus/
├── main.py              # Entry point — orchestrates all modules
├── usb_guard.py         # USB detection + advanced file scanner
├── risk_engine.py       # Weighted multi-axis risk scoring engine
├── decoy_shield.py      # Honeypot deployment + watchdog monitoring
├── behavior_engine.py   # Attacker profiling + archetype matching
├── response_engine.py   # Automated alerts, restriction, quarantine
├── dashboard.py         # Live tkinter security dashboard
├── logger.py            # Unified SQLite + JSON audit logger
├── test_simulator.py    # Full test suite (no USB required)
├── requirements.txt     # Python dependencies
├── logs/                # Auto-created: usbguard.db + events.jsonl
├── quarantine/          # Auto-created: isolated suspicious files
└── decoys/              # Auto-created: honeypot lure files
```

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Test Suite (No USB Needed)
```bash
python main.py --test
# OR
python test_simulator.py
```

### 3. Run Full Live System
```bash
python main.py           # With tkinter dashboard
python main.py --no-gui  # Headless / terminal only
```
Insert a USB drive — the system auto-detects and scans it.

---

## Module Descriptions

### `usb_guard.py` — Advanced File Scanner
Goes beyond extension matching with **7 indicator types**:
- Executable extensions (`.exe`, `.bat`, `.vbs`, `.ps1`, etc.)
- `autorun.inf` detection
- Hidden files (dot-prefix + Windows file attribute)
- **Double-extension disguise** (`invoice.pdf.exe`)
- **Suspicious naming patterns** (regex-matched deceptive names)
- **Deep directory anomalies** (files buried >4 levels deep)
- **File size anomalies** (0-byte or oversized executables)
- **Density bonus** — clusters of suspicious files amplify the score

### `risk_engine.py` — Weighted Risk Scoring Engine ⭐ INNOVATIVE
Not a file counter. A **multi-axis threat scoring model**:
```
Final Score = Static Score (file indicators × weights) 
            + Behavioral Score (DecoyShield events × weights)
```
- Each indicator type has a calibrated weight (e.g., `autorun.inf` = 8pts, `.exe` = 5pts)
- **Behavioral evidence alone can trigger High Risk** (catches fileless/zero-day malware)
- Three classification tiers: Low (0–14) / Medium (15–34) / High (35+)

### `decoy_shield.py` — Honeypot Engine ⭐ INNOVATIVE
Deploys bait files with names like `Passwords.txt`, `SSH_Keys.txt`, `Credentials_Backup.txt`.
- Uses `watchdog` for real-time filesystem monitoring
- **Self-healing**: deleted decoys are automatically recreated
- Tracks: first decoy touched, interaction velocity, event type distribution
- Builds a per-session `AttackerProfile`

### `behavior_engine.py` — Attack Profiling ⭐ INNOVATIVE
Classifies attacker behavior against known malware archetypes:

| Archetype | Pattern | Score Bonus |
|---|---|---|
| Ransomware | Rapid rename + multi-file | +30 pts |
| Wiper | Deletion events | +35 pts |
| Data Exfil Scout | Sequential reads across all decoys | +20 pts |
| Automated Script | Very high event velocity (>5/10s) | +25 pts |
| Curious Insider | Single access, no modification | +8 pts |

### `response_engine.py` — Automated Defense
Policy-driven response based on classification:
- **Low**: Log + info notification
- **Medium**: Log + warning alert + logical USB restriction
- **High**: Critical alert + USB restriction + **file quarantine** (moved to `quarantine/` with timestamp prefix)

### `logger.py` — Unified Audit Trail
All events written to **both** SQLite (`logs/usbguard.db`) and JSON Lines (`logs/events.jsonl`):
- USB scans with full suspicious file details
- Risk assessments with score breakdown
- Decoy interaction events with suspicion level
- Alert history
- Quarantine actions

### `dashboard.py` — Live Security Dashboard
Dark-themed tkinter GUI showing:
- Connected USB drive + risk level badge (color-coded)
- Suspicious files list with per-file scores
- Behavioral profile panel (archetype + narrative)
- Live scrollable audit log with color-coded severity

---

## Sample Test Output

```
TEST 3 — High Threat USB
  Suspicious files : 12
  Static score     : 92
  Classification   : High
  Top indicators   :
    • Executable Extension ×11  (+55 pts)
    • Autorun File ×1  (+8 pts)
    • Double Extension ×1  (+5 pts)
  Action : 🚨 Block & Quarantine

TEST 4 — DecoyShield (Ransomware Simulation)
  Archetype     : Ransomware
  Suspicion     : Highly Malicious
  Behavioral Score: +30 pts
  FINAL RISK (behavioral only): HIGH  (score=75, static=0)
```

---

## Innovation Highlights

1. **Behavioral Threat Detection** — Catches malware that bypasses static scanners by monitoring *what it does* after connection
2. **Dynamic Risk Scoring** — Weighted multi-factor model; no hard rules, severity-proportional
3. **Deception-Based Honeypot** — Self-healing decoy files act as tripwires with zero false-positive rate
4. **Attack Profiling** — Matches event patterns to known malware archetypes (ransomware, wiper, exfil scout)
5. **Defense-in-Depth Fusion** — Either static or behavioral evidence alone can trigger High Risk

---

## Technology Stack
- Python 3.8+, `psutil`, `watchdog`, `tkinter`, `sqlite3`
- No external APIs, no internet required, no paid tools
- Runs on standard Windows/macOS/Linux development machine
