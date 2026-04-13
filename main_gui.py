"""
main_gui.py — USBGuard+ with DecoyShield  |  Full GUI Application
Run:  python main_gui.py
"""

import os, sys, shutil, threading, time, queue, subprocess
from datetime import datetime
from typing import Optional, List

import customtkinter as ctk
from tkinter import messagebox, filedialog

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from usb_guard        import USBGuard, ScanReport
from risk_engine      import RiskEngine, RiskAssessment
from decoy_shield     import DecoyShield, DecoyEvent, AttackerProfile, DECOY_FILES
from behavior_engine  import analyze_behavior, BehaviorReport
from logger           import Logger
from report_generator import generate_report, REPORTLAB_OK
from quarantine_manager import (quarantine_file, load_index, QuarantineResult,
                                 ZIP_PASSWORD, VAULT_SUBDIR)

# ── System tray (optional) ─────────────────────────────────────────────────────
try:
    import pystray
    from PIL import Image, ImageDraw
    TRAY_OK = True
except Exception:
    TRAY_OK = False

# ── Paths ──────────────────────────────────────────────────────────────────────
BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
DECOY_DIR      = os.path.join(BASE_DIR, 'decoys')
QUARANTINE_DIR = os.path.join(BASE_DIR, 'quarantine')
REPORTS_DIR    = os.path.join(BASE_DIR, 'reports')
for d in (QUARANTINE_DIR, REPORTS_DIR):
    os.makedirs(d, exist_ok=True)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

C_BG     = "#0d1117";  C_SURF   = "#161b22";  C_SURF2  = "#21262d"
C_BORDER = "#30363d";  C_TEXT   = "#e6edf3";  C_DIM    = "#8b949e"
C_BLUE   = "#58a6ff";  C_GREEN  = "#3fb950";  C_YELLOW = "#d29922"
C_RED    = "#f85149";  C_PURPLE = "#bc8cff";  C_TEAL   = "#39d353"
RISK_COLORS = {"Low": C_GREEN, "Medium": C_YELLOW, "High": C_RED}


# ══════════════════════════════════════════════════════════════════════════════
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("USB Security System Dashboard")
        self.geometry("1380x900")
        self.minsize(1200, 750)
        self.configure(fg_color=C_BG)

        self._guard         = USBGuard()
        self._risk_engine   = RiskEngine()
        self._shield        = DecoyShield(decoy_dir=DECOY_DIR, on_alert=self._on_decoy_event)
        self._logger        = Logger.get()
        self._q: queue.Queue = queue.Queue()

        self._monitoring    = False
        self._last_report:  Optional[ScanReport]     = None
        self._last_assess:  Optional[RiskAssessment] = None
        self._last_behavior: Optional[BehaviorReport] = None
        self._decoy_events: List[DecoyEvent]          = []
        self._tray_icon = None

        self._build_ui()
        self._poll_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close_btn)

        self._log("USBGuard+ initialized. All modules ready.", C_BLUE)
        self._log(f"Quarantine: {QUARANTINE_DIR}", C_DIM)
        if not REPORTLAB_OK:
            self._log("reportlab not installed — PDF export disabled. Run: pip install reportlab", C_YELLOW)
        if not TRAY_OK:
            self._log("pystray/Pillow not installed — background tray disabled. Run: pip install pystray pillow", C_DIM)

    # ══════════════════════════════════════════════════════════════════════════
    #  UI CONSTRUCTION
    # ══════════════════════════════════════════════════════════════════════════

    def _build_ui(self):
        # Header
        hdr = ctk.CTkFrame(self, fg_color=C_SURF, corner_radius=0, height=52)
        hdr.pack(side="top", fill="x")
        hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="⚡  USBGuard+  /  DecoyShield",
                     font=ctk.CTkFont("Courier", 16, "bold"),
                     text_color=C_BLUE).pack(side="left", padx=20)
        ctk.CTkLabel(hdr, text="NMIMS Cybersecurity  |  C109 · C111 · C112",
                     font=ctk.CTkFont("Courier", 11), text_color=C_DIM).pack(side="right", padx=20)

        # Status bar
        sbar = ctk.CTkFrame(self, fg_color=C_SURF, corner_radius=0, height=28)
        sbar.pack(side="bottom", fill="x")
        sbar.pack_propagate(False)
        self._lbl_status = ctk.CTkLabel(sbar, text="Ready",
                                         font=ctk.CTkFont("Courier", 10), text_color=C_DIM)
        self._lbl_status.pack(side="left", padx=14)
        self._lbl_clock = ctk.CTkLabel(sbar, text="",
                                        font=ctk.CTkFont("Courier", 10), text_color=C_DIM)
        self._lbl_clock.pack(side="right", padx=14)
        self._tick_clock()

        # Body
        body = ctk.CTkFrame(self, fg_color=C_BG)
        body.pack(side="top", fill="both", expand=True, padx=8, pady=8)

        left = ctk.CTkFrame(body, fg_color=C_BG, width=310)
        left.pack(side="left", fill="y", padx=(0, 6))
        left.pack_propagate(False)

        right = ctk.CTkFrame(body, fg_color=C_BG)
        right.pack(side="left", fill="both", expand=True)

        self._build_left(left)
        self._build_right(right)

    # ── LEFT COLUMN ─────────────────────────────────────────────────────────────

    def _build_left(self, p):
        self._card_status(p)
        self._card_controls(p)
        self._card_decoy(p)

    def _card_status(self, p):
        c = self._card(p, "USB STATUS", expand=False)

        badge = ctk.CTkFrame(c, fg_color=C_SURF2, corner_radius=8)
        badge.pack(fill="x", padx=10, pady=(10, 6))
        ctk.CTkLabel(badge, text="RISK LEVEL",
                     font=ctk.CTkFont("Courier", 9, "bold"), text_color=C_DIM).pack(pady=(8,0))
        self._lbl_risk = ctk.CTkLabel(badge, text="—",
                                       font=ctk.CTkFont("Courier", 30, "bold"), text_color=C_DIM)
        self._lbl_risk.pack(pady=(0, 8))

        for attr, label, default, clr in [
            ("_lbl_conn",   "Connection", "● Not Connected", C_DIM),
            ("_lbl_drive",  "Drive",      "—",               C_TEXT),
            ("_lbl_score",  "Score",      "—",               C_TEXT),
            ("_lbl_files",  "Files",      "—",               C_TEXT),
            ("_lbl_conf",   "Confidence", "—",               C_DIM),
        ]:
            row = ctk.CTkFrame(c, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=2)
            ctk.CTkLabel(row, text=label, font=ctk.CTkFont("Courier", 11),
                         text_color=C_DIM, width=100, anchor="w").pack(side="left")
            lbl = ctk.CTkLabel(row, text=default, font=ctk.CTkFont("Courier", 11, "bold"),
                               text_color=clr, anchor="w")
            lbl.pack(side="left", fill="x", expand=True)
            setattr(self, attr, lbl)

        row_a = ctk.CTkFrame(c, fg_color="transparent")
        row_a.pack(fill="x", padx=10, pady=(2, 10))
        ctk.CTkLabel(row_a, text="Action", font=ctk.CTkFont("Courier", 11),
                     text_color=C_DIM, width=100, anchor="w").pack(side="left")
        self._lbl_action = ctk.CTkLabel(row_a, text="Awaiting scan",
                                         font=ctk.CTkFont("Courier", 10),
                                         text_color=C_DIM, anchor="w",
                                         wraplength=175, justify="left")
        self._lbl_action.pack(side="left", fill="x", expand=True)

    def _card_controls(self, p):
        c = self._card(p, "CONTROLS", expand=False)

        self._btn_monitor = ctk.CTkButton(
            c, text="▶  Start Monitoring",
            font=ctk.CTkFont("Courier", 12, "bold"),
            fg_color="#1f6feb", hover_color="#388bfd",
            height=36, command=self._toggle_monitor)
        self._btn_monitor.pack(fill="x", padx=10, pady=(10, 4))

        btns = [
            ("🔍  Scan USB",           C_SURF2, C_BORDER, C_TEXT,   self._manual_scan),
            ("🪤  Deploy DecoyShield",  C_SURF2, C_BORDER, C_PURPLE, self._deploy_decoy),
            ("🗂  Quarantine Threats",  C_SURF2, C_BORDER, C_YELLOW, self._quarantine_threats),
            ("📄  Export PDF Report",   C_SURF2, C_BORDER, C_TEAL,   self._export_pdf),
            ("🖥  Run in Background",   C_SURF2, C_BORDER, C_BLUE,   self._run_in_tray),
            ("✕  Clear Logs",           C_SURF2, C_BORDER, C_DIM,    self._clear_logs),
        ]
        for text, fg, hov, tc, cmd in btns:
            b = ctk.CTkButton(c, text=text, font=ctk.CTkFont("Courier", 11),
                              fg_color=fg, hover_color=hov, text_color=tc,
                              height=33, command=cmd)
            b.pack(fill="x", padx=10, pady=3)
            if "Scan" in text:         self._btn_scan       = b
            if "Deploy" in text:       self._btn_deploy     = b
            if "Quarantine" in text:   self._btn_quarantine = b
            if "PDF" in text:          self._btn_pdf        = b
            if "Background" in text:   self._btn_tray       = b

        ctk.CTkFrame(c, fg_color="transparent", height=6).pack()

    def _card_decoy(self, p):
        c = self._card(p, "DECOYSHIELD STATUS", expand=False)
        for attr, label, default, clr in [
            ("_lbl_decoy_status", "Status",          "● Inactive", C_DIM),
            ("_lbl_decoy_count",  "Decoys deployed", "0 / 6",      C_TEXT),
            ("_lbl_decoy_events", "Events detected", "0",          C_TEXT),
            ("_lbl_suspicion",    "Suspicion",        "Normal",     C_GREEN),
            ("_lbl_archetype",    "Archetype",        "—",          C_PURPLE),
        ]:
            row = ctk.CTkFrame(c, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=3)
            ctk.CTkLabel(row, text=label, font=ctk.CTkFont("Courier", 11),
                         text_color=C_DIM, width=120, anchor="w").pack(side="left")
            lbl = ctk.CTkLabel(row, text=default, font=ctk.CTkFont("Courier", 11, "bold"),
                               text_color=clr, anchor="w")
            lbl.pack(side="left")
            setattr(self, attr, lbl)
        ctk.CTkFrame(c, fg_color="transparent", height=8).pack()

    # ── RIGHT COLUMN — uses a tabview for Scan / Reasoning / Log ──────────────

    def _build_right(self, p):
        self._tabs = ctk.CTkTabview(p, fg_color=C_SURF,
                                     segmented_button_fg_color=C_SURF2,
                                     segmented_button_selected_color="#1f6feb",
                                     segmented_button_selected_hover_color="#388bfd",
                                     segmented_button_unselected_color=C_SURF2,
                                     segmented_button_unselected_hover_color=C_BORDER,
                                     text_color=C_TEXT,
                                     text_color_disabled=C_DIM,
                                     border_color=C_BORDER, border_width=1)
        self._tabs.pack(fill="both", expand=True)

        self._tabs.add("Scan Results")
        self._tabs.add("Threat Reasoning")
        self._tabs.add("Quarantine Vault")
        self._tabs.add("Live Log")

        self._build_tab_scan(self._tabs.tab("Scan Results"))
        self._build_tab_reasoning(self._tabs.tab("Threat Reasoning"))
        self._build_tab_quarantine(self._tabs.tab("Quarantine Vault"))
        self._build_tab_log(self._tabs.tab("Live Log"))

    def _build_tab_scan(self, tab):
        # Stats strip
        stats = ctk.CTkFrame(tab, fg_color=C_SURF2, corner_radius=6, height=80)
        stats.pack(fill="x", padx=10, pady=(10, 6))
        stats.pack_propagate(False)
        self._sum_total = self._stat_cell(stats, "Total Files",   "—",  C_TEXT)
        self._sum_susp  = self._stat_cell(stats, "Suspicious",    "—",  C_RED)
        self._sum_dur   = self._stat_cell(stats, "Scan Time",     "—",  C_TEXT)
        self._sum_bonus = self._stat_cell(stats, "Density Bonus", "—",  C_YELLOW)
        self._sum_entropy = self._stat_cell(stats, "High Entropy", "—", C_PURPLE)
        self._sum_magic   = self._stat_cell(stats, "Sig Mismatch", "—", C_RED)

        # Column headers
        hdr = ctk.CTkFrame(tab, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(2, 1))
        for txt, w in [("Score", 50), ("Filename", 260), ("Flags", 220), ("Entropy", 70), ("Magic", 0)]:
            ctk.CTkLabel(hdr, text=txt, font=ctk.CTkFont("Courier", 10, "bold"),
                         text_color=C_DIM, width=w, anchor="w").pack(side="left", padx=2)

        ctk.CTkFrame(tab, fg_color=C_BORDER, height=1).pack(fill="x", padx=10)

        self._file_scroll = ctk.CTkScrollableFrame(tab, fg_color=C_SURF2, corner_radius=6)
        self._file_scroll.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        ctk.CTkLabel(self._file_scroll,
                     text="No scan results yet. Insert a USB and press Scan USB.",
                     font=ctk.CTkFont("Courier", 11), text_color=C_DIM).pack(pady=20)

    def _build_tab_reasoning(self, tab):
        # Risk summary at top
        top = ctk.CTkFrame(tab, fg_color=C_SURF2, corner_radius=8)
        top.pack(fill="x", padx=10, pady=(10, 6))
        ctk.CTkLabel(top, text="WHY THIS RISK LEVEL?",
                     font=ctk.CTkFont("Courier", 10, "bold"), text_color=C_DIM).pack(anchor="w", padx=12, pady=(8,2))
        self._lbl_rationale = ctk.CTkLabel(top, text="Run a scan to see the detailed threat rationale.",
                                            font=ctk.CTkFont("Courier", 11),
                                            text_color=C_DIM, wraplength=800,
                                            justify="left", anchor="w")
        self._lbl_rationale.pack(fill="x", padx=12, pady=(0, 10))

        ctk.CTkLabel(tab, text="INDICATOR BREAKDOWN",
                     font=ctk.CTkFont("Courier", 10, "bold"), text_color=C_DIM).pack(anchor="w", padx=14, pady=(4, 2))
        ctk.CTkFrame(tab, fg_color=C_BORDER, height=1).pack(fill="x", padx=10)

        self._reason_scroll = ctk.CTkScrollableFrame(tab, fg_color=C_SURF2, corner_radius=6)
        self._reason_scroll.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        ctk.CTkLabel(self._reason_scroll,
                     text="Reasoning will appear here after a scan.",
                     font=ctk.CTkFont("Courier", 11), text_color=C_DIM).pack(pady=20)

    def _build_tab_quarantine(self, tab):
        """Quarantine Vault viewer — shows every isolated file with metadata."""
        # Top bar
        top = ctk.CTkFrame(tab, fg_color=C_SURF2, corner_radius=6)
        top.pack(fill="x", padx=10, pady=(10, 4))

        ctk.CTkLabel(top, text="Quarantine Vault  —  Isolated Threat Files",
                     font=ctk.CTkFont("Courier", 11, "bold"),
                     text_color=C_YELLOW).pack(side="left", padx=12, pady=8)

        ctk.CTkButton(top, text="↻  Refresh",
                      font=ctk.CTkFont("Courier", 10),
                      fg_color=C_SURF2, hover_color=C_BORDER,
                      text_color=C_TEAL, width=80, height=26,
                      command=self._refresh_quarantine_tab).pack(side="right", padx=8)

        # Info strip
        info = ctk.CTkFrame(tab, fg_color="transparent")
        info.pack(fill="x", padx=14, pady=(0, 2))
        self._lbl_vault_info = ctk.CTkLabel(
            info,
            text="Files are encrypted in password-locked ZIPs. "
                 "Execute permissions stripped. Cannot run from vault.",
            font=ctk.CTkFont("Courier", 9),
            text_color=C_DIM, anchor="w")
        self._lbl_vault_info.pack(side="left")

        # Column headers
        hdr = ctk.CTkFrame(tab, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(2, 1))
        for txt, w in [("Timestamp", 148), ("Filename", 220),
                       ("Method", 110), ("Score", 50),
                       ("SHA-256 (first 20)", 0)]:
            ctk.CTkLabel(hdr, text=txt,
                         font=ctk.CTkFont("Courier", 10, "bold"),
                         text_color=C_DIM, width=w, anchor="w").pack(side="left", padx=2)

        ctk.CTkFrame(tab, fg_color=C_BORDER, height=1).pack(fill="x", padx=10)

        self._quarantine_scroll = ctk.CTkScrollableFrame(
            tab, fg_color=C_SURF2, corner_radius=6)
        self._quarantine_scroll.pack(fill="both", expand=True, padx=10, pady=(4, 4))

        # Password note at bottom
        pwd_bar = ctk.CTkFrame(tab, fg_color=C_SURF2, corner_radius=6, height=28)
        pwd_bar.pack(fill="x", padx=10, pady=(0, 8))
        pwd_bar.pack_propagate(False)
        ctk.CTkLabel(pwd_bar,
                     text=f"  ZIP vault password (for analyst extraction):  {ZIP_PASSWORD.decode()}",
                     font=ctk.CTkFont("Courier", 9),
                     text_color=C_DIM).pack(side="left", pady=4)

        self._refresh_quarantine_tab()

    def _refresh_quarantine_tab(self):
        """Reload quarantine index and redraw the vault list."""
        for w in self._quarantine_scroll.winfo_children():
            w.destroy()
        try:
            entries = load_index(QUARANTINE_DIR)
        except Exception:
            entries = []

        if not entries:
            ctk.CTkLabel(self._quarantine_scroll,
                         text="Quarantine vault is empty.  "
                              "Scan a USB and click Quarantine Threats to isolate files.",
                         font=ctk.CTkFont("Courier", 11),
                         text_color=C_DIM).pack(pady=20)
            return

        # Header count
        ctk.CTkLabel(self._quarantine_scroll,
                     text=f"{len(entries)} file(s) isolated in vault:",
                     font=ctk.CTkFont("Courier", 10, "bold"),
                     text_color=C_YELLOW).pack(anchor="w", padx=4, pady=(8, 4))

        method_colors = {
            "encrypted_zip":  C_GREEN,
            "plain_zip":      C_YELLOW,
            "header_nulled":  C_YELLOW,
            "failed":         C_RED,
        }
        method_labels = {
            "encrypted_zip": "AES-ZIP",
            "plain_zip":     "ZIP",
            "header_nulled": "Nulled",
            "failed":        "Failed",
        }

        for e in reversed(entries):   # newest first
            row = ctk.CTkFrame(self._quarantine_scroll,
                               fg_color=C_SURF, corner_radius=4)
            row.pack(fill="x", pady=2, padx=2)

            method    = e.get("method", "—")
            m_color   = method_colors.get(method, C_DIM)
            m_label   = method_labels.get(method, method)
            sha_short = e.get("sha256","")[:20] + "..." if e.get("sha256") else "—"

            ctk.CTkLabel(row, text=e.get("timestamp","")[:19],
                         font=ctk.CTkFont("Courier", 10),
                         text_color=C_DIM, width=148, anchor="w"
                         ).pack(side="left", padx=(8,2), pady=5)

            ctk.CTkLabel(row, text=e.get("filename","")[:30],
                         font=ctk.CTkFont("Courier", 10),
                         text_color=C_TEXT, width=220, anchor="w"
                         ).pack(side="left", padx=2)

            ctk.CTkLabel(row, text=m_label,
                         font=ctk.CTkFont("Courier", 10, "bold"),
                         text_color=m_color, width=110, anchor="w"
                         ).pack(side="left", padx=2)

            score_col = C_RED if e.get("risk_score",0) >= 8 else C_YELLOW
            ctk.CTkLabel(row, text=str(e.get("risk_score","—")),
                         font=ctk.CTkFont("Courier", 10),
                         text_color=score_col, width=50, anchor="w"
                         ).pack(side="left", padx=2)

            ctk.CTkLabel(row, text=sha_short,
                         font=ctk.CTkFont("Courier", 9),
                         text_color=C_DIM, anchor="w"
                         ).pack(side="left", padx=(2,8))

    def _build_tab_log(self, tab):
        self._log_box = ctk.CTkTextbox(
            tab, font=ctk.CTkFont("Courier", 11),
            fg_color=C_SURF2, text_color=C_TEXT,
            corner_radius=6, state="disabled", wrap="word")
        self._log_box.pack(fill="both", expand=True, padx=10, pady=(8, 10))
        for tag, fg in [("green", C_GREEN), ("yellow", C_YELLOW), ("red", C_RED),
                        ("blue", C_BLUE), ("purple", C_PURPLE), ("dim", C_DIM),
                        ("teal", C_TEAL)]:
            self._log_box._textbox.tag_config(tag, foreground=fg)

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _card(self, parent, title: str, expand: bool = True) -> ctk.CTkFrame:
        outer = ctk.CTkFrame(parent, fg_color=C_BORDER, corner_radius=8)
        outer.pack(fill="both" if expand else "x", expand=expand, pady=(0, 8))
        inner = ctk.CTkFrame(outer, fg_color=C_SURF, corner_radius=7)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        hdr = ctk.CTkFrame(inner, fg_color="transparent", height=28)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text=f"  {title}",
                     font=ctk.CTkFont("Courier", 9, "bold"), text_color=C_DIM).pack(side="left", padx=2, pady=5)
        ctk.CTkFrame(inner, fg_color=C_BORDER, height=1).pack(fill="x")
        return inner

    def _stat_cell(self, parent, label, value, color=C_TEXT):
        f = ctk.CTkFrame(parent, fg_color=C_SURF, corner_radius=6, width=150)
        f.pack(side="left", padx=4, pady=8)
        f.pack_propagate(False)
        ctk.CTkLabel(f, text=label, font=ctk.CTkFont("Courier", 9),
                     text_color=C_DIM).pack(pady=(6, 1))
        lbl = ctk.CTkLabel(f, text=value, font=ctk.CTkFont("Courier", 16, "bold"),
                           text_color=color)
        lbl.pack(pady=(0, 6))
        return lbl

    def _tick_clock(self):
        self._lbl_clock.configure(text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._tick_clock)

    # ══════════════════════════════════════════════════════════════════════════
    #  CONTROL ACTIONS
    # ══════════════════════════════════════════════════════════════════════════

    def _toggle_monitor(self):
        if not self._monitoring:
            self._monitoring = True
            self._btn_monitor.configure(text="⏹  Stop Monitoring",
                                        fg_color="#da3633", hover_color="#f85149")
            self._set_status("Monitoring active — waiting for USB insertion...")
            self._log("Monitoring started. Waiting for USB insertion.", C_BLUE)
            threading.Thread(target=self._monitor_loop, daemon=True).start()
        else:
            self._monitoring = False
            self._btn_monitor.configure(text="▶  Start Monitoring",
                                        fg_color="#1f6feb", hover_color="#388bfd")
            self._set_status("Monitoring stopped.")
            self._log("Monitoring stopped.", C_DIM)

    def _manual_scan(self):
        drives = self._guard.get_current_drives()
        if not drives:
            self._log("No removable drive detected. Insert a USB drive first.", C_YELLOW)
            messagebox.showwarning("No Drive", "No removable USB drive detected.\nInsert a USB drive first.")
            return
        self._start_scan(next(iter(drives)))

    def _deploy_decoy(self):
        if self._shield.is_active():
            self._log("DecoyShield is already active.", C_DIM)
            return
        def _do():
            self._log("Deploying DecoyShield honeypot files...", C_PURPLE)
            path = self._shield.deploy()
            ok   = self._shield.start()
            if ok:
                self._q.put(('decoy_deployed', path))
                self._log(f"DecoyShield active — {self._shield.decoy_count()} decoys deployed at: {path}", C_PURPLE)
                self._logger.log_alert('DECOY_DEPLOYED', 'Info', f'Deployed at {path}')
            else:
                self._log("watchdog not found. Install: pip install watchdog", C_YELLOW)
        threading.Thread(target=_do, daemon=True).start()

    def _quarantine_threats(self):
        if not self._last_report or not self._last_report.suspicious_files:
            self._log("No suspicious files to quarantine. Run a scan first.", C_DIM)
            return

        # Run secure quarantine in background thread so UI stays live
        def _do():
            results = []
            for fi in self._last_report.suspicious_files:
                if not os.path.exists(fi.path):
                    self._log(f"  Skipped (not found): {fi.filename}", C_DIM)
                    continue

                self._log(f"  Isolating: {fi.filename} ...", C_YELLOW)
                result = quarantine_file(
                    src_path=fi.path,
                    quarantine_dir=QUARANTINE_DIR,
                    flags=fi.flags,
                    risk_score=fi.raw_score,
                )
                results.append(result)

                if result.success:
                    method_label = {
                        "encrypted_zip": "AES-encrypted ZIP",
                        "plain_zip":     "ZIP archive",
                        "header_nulled": "header-nulled binary",
                    }.get(result.method, result.method)
                    self._log(
                        f"  ✓ Isolated [{method_label}]: {fi.filename}",
                        C_GREEN)
                    self._logger.log_quarantine(fi.path, result.vault_path)
                else:
                    self._log(
                        f"  ✗ Failed: {fi.filename} — {result.reason}",
                        C_RED)

            ok    = [r for r in results if r.success]
            fail  = [r for r in results if not r.success]
            self._q.put(('quarantine_done', ok, fail))

        threading.Thread(target=_do, daemon=True).start()
        self._log("Secure quarantine started — isolating files...", C_YELLOW)

    def _export_pdf(self):
        if not REPORTLAB_OK:
            messagebox.showwarning("ReportLab Missing",
                                   "ReportLab is not installed.\n\nRun:\n  pip install reportlab\n\nthen restart.")
            return
        if not self._last_report or not self._last_assess:
            messagebox.showwarning("No Data", "Run a scan first before exporting a report.")
            return

        def _do():
            self._log("Generating PDF report...", C_TEAL)
            try:
                path = generate_report(
                    self._last_report, self._last_assess,
                    decoy_events=self._decoy_events,
                    behavior_report=self._last_behavior,
                )
                if path:
                    self._q.put(('pdf_ready', path))
                else:
                    self._log("PDF generation failed.", C_RED)
            except Exception as e:
                self._log(f"PDF error: {e}", C_RED)

        threading.Thread(target=_do, daemon=True).start()

    def _run_in_tray(self):
        """Minimise to system tray and keep monitoring in background."""
        if not TRAY_OK:
            messagebox.showinfo(
                "Background Mode",
                "pystray / Pillow not installed.\n\nInstall with:\n  pip install pystray pillow\n\n"
                "Then restart. After clicking this button the window will hide\n"
                "and monitoring continues in the background.")
            return
        self._log("Minimised to system tray. Monitoring continues in background.", C_BLUE)
        self._set_status("Running in background (system tray)")
        self.withdraw()
        self._start_tray_icon()

    def _clear_logs(self):
        self._log_box.configure(state="normal")
        self._log_box.delete("1.0", "end")
        self._log_box.configure(state="disabled")
        self._log("Log cleared.", C_DIM)

    # ══════════════════════════════════════════════════════════════════════════
    #  SYSTEM TRAY
    # ══════════════════════════════════════════════════════════════════════════

    def _make_tray_icon_image(self):
        img = Image.new('RGB', (64, 64), color='#0d1117')
        d = ImageDraw.Draw(img)
        d.rectangle([8, 16, 56, 52], outline='#58a6ff', width=3)
        d.rectangle([20, 8, 44, 18], outline='#58a6ff', width=3)
        d.line([32, 18, 32, 36], fill='#f85149', width=3)
        d.ellipse([26, 32, 38, 44], fill='#f85149')
        return img

    def _start_tray_icon(self):
        if not TRAY_OK:
            return

        def show(icon, item):
            icon.stop()
            self._tray_icon = None
            self.after(0, self.deiconify)

        def quit_app(icon, item):
            icon.stop()
            self.after(0, self.destroy)

        menu = pystray.Menu(
            pystray.MenuItem('Show Dashboard', show, default=True),
            pystray.MenuItem('Quit', quit_app),
        )
        img = self._make_tray_icon_image()
        self._tray_icon = pystray.Icon("USBGuard+", img, "USBGuard+ — Monitoring", menu)
        threading.Thread(target=self._tray_icon.run, daemon=True).start()

    def _on_close_btn(self):
        if self._monitoring and TRAY_OK:
            if messagebox.askyesno("Minimise to Tray?",
                                   "Monitoring is active.\n\n"
                                   "Minimise to system tray and keep running in background?"):
                self._run_in_tray()
                return
        self.destroy()

    # ══════════════════════════════════════════════════════════════════════════
    #  BACKGROUND WORKERS
    # ══════════════════════════════════════════════════════════════════════════

    def _monitor_loop(self):
        while self._monitoring:
            new_drive = self._guard.detect_new_drive()
            if new_drive:
                self._q.put(('usb_detected', new_drive))
                self._start_scan(new_drive)
            time.sleep(2)

    def _start_scan(self, drive_path: str):
        self._q.put(('usb_connected', drive_path))
        self._log(f"Scan started on: {drive_path}", C_BLUE)
        self._set_status(f"Scanning {drive_path} …")
        threading.Thread(target=self._run_scan, args=(drive_path,), daemon=True).start()

    def _run_scan(self, drive_path: str):
        try:
            report     = self._guard.scan_drive(drive_path)
            # Collect behavioral events accumulated since last scan
            # (from DecoyShield interactions DURING this session)
            assessment = self._risk_engine.assess(report)
            self._last_report = report
            self._last_assess = assessment
            self._logger.log_scan(report, assessment)
            self._q.put(('scan_complete', report, assessment))
            if assessment.classification == 'High':
                self._q.put(('alert_high', assessment, drive_path))
        except Exception as e:
            self._q.put(('scan_error', str(e)))

    def _on_decoy_event(self, event: DecoyEvent, profile: AttackerProfile):
        behavior = analyze_behavior(profile)
        self._last_behavior = behavior
        self._decoy_events.append(event)

        for ev_type in behavior.behavioral_events:
            self._risk_engine.record_behavioral_event(ev_type)

        self._logger.log_decoy_event(event, profile.suspicion_level)
        self._logger.log_alert('DECOY_TRIGGERED', profile.suspicion_level,
                               f"{event.decoy_name} was {event.event_type}")
        self._q.put(('decoy_event', event, profile, behavior))
        if profile.suspicion_level == 'Highly Malicious':
            self._q.put(('alert_decoy', event, profile, behavior))

    # ══════════════════════════════════════════════════════════════════════════
    #  UI QUEUE
    # ══════════════════════════════════════════════════════════════════════════

    def _poll_ui(self):
        try:
            while True:
                self._dispatch(self._q.get_nowait())
        except queue.Empty:
            pass
        self.after(80, self._poll_ui)

    def _dispatch(self, item: tuple):
        cmd = item[0]
        if cmd == 'usb_connected':
            _, drive = item
            self._lbl_conn.configure(text="● Connected", text_color=C_GREEN)
            self._lbl_drive.configure(text=drive)
            self._set_status(f"USB connected: {drive}")
        elif cmd == 'usb_detected':
            self._log(f"USB insertion detected: {item[1]}", C_GREEN)
        elif cmd == 'scan_complete':
            self._apply_scan(item[1], item[2])
        elif cmd == 'scan_error':
            self._log(f"Scan error: {item[1]}", C_RED)
            self._set_status("Scan failed.")
        elif cmd == 'decoy_deployed':
            self._lbl_decoy_status.configure(text="● Active", text_color=C_GREEN)
            n = self._shield.decoy_count()
            self._lbl_decoy_count.configure(text=f"{n} / {n}")
            self._set_status("DecoyShield active.")
        elif cmd == 'decoy_event':
            self._apply_decoy(item[1], item[2], item[3])
        elif cmd == 'alert_high':
            _, assessment, drive = item
            self.after(0, lambda: self._popup_high(assessment, drive))
        elif cmd == 'alert_decoy':
            _, event, profile, behavior = item
            self.after(0, lambda: self._popup_decoy(event, profile, behavior))
        elif cmd == 'quarantine_done':
            _, ok, fail = item
            if ok:
                methods = set(r.method for r in ok)
                method_str = " + ".join(methods)
                self._log(
                    f"{len(ok)} file(s) securely isolated "
                    f"({method_str}). Vault: {QUARANTINE_DIR}/vault/",
                    C_GREEN)
                messagebox.showinfo(
                    "Quarantine Complete",
                    f"{len(ok)} file(s) securely isolated in vault:\n"
                    f"{QUARANTINE_DIR}\n\n"
                    f"Isolation method: {method_str}\n"
                    f"• Execute permissions stripped\n"
                    f"• Archived in password-protected ZIP\n"
                    f"• Original overwritten and removed from USB\n"
                    f"• SHA-256 hashes recorded in metadata\n\n"
                    f"See the Quarantine Vault tab for details.")
                # Refresh vault tab
                self._tabs.set("Quarantine Vault")
                self._refresh_quarantine_tab()
            if fail:
                self._log(
                    f"{len(fail)} file(s) could not be quarantined.",
                    C_RED)

        elif cmd == 'pdf_ready':
            _, path = item
            self._log(f"PDF report saved: {path}", C_TEAL)
            if messagebox.askyesno("PDF Report Ready",
                                   f"Report saved to:\n{path}\n\nOpen it now?"):
                try:
                    os.startfile(path)
                except Exception:
                    subprocess.Popen(['xdg-open', path])

    # ══════════════════════════════════════════════════════════════════════════
    #  UI UPDATERS
    # ══════════════════════════════════════════════════════════════════════════

    def _apply_scan(self, report: ScanReport, assessment: RiskAssessment):
        color = RISK_COLORS.get(assessment.classification, C_DIM)

        self._lbl_risk.configure(text=assessment.classification, text_color=color)
        self._lbl_conn.configure(text="● Connected", text_color=C_GREEN)
        self._lbl_score.configure(
            text=f"{assessment.total_score} pts  (s:{assessment.static_score} b:{assessment.behavioral_score})")
        self._lbl_files.configure(
            text=f"{len(report.suspicious_files)} susp / {report.total_files} total")
        self._lbl_conf.configure(text=assessment.confidence)
        self._lbl_action.configure(text=assessment.recommended_action, text_color=color)

        # Stats strip
        ec = report.indicator_counts
        self._sum_total.configure(text=str(report.total_files))
        self._sum_susp.configure(text=str(len(report.suspicious_files)),
                                  text_color=C_RED if report.suspicious_files else C_GREEN)
        self._sum_dur.configure(text=f"{report.scan_duration_s}s")
        self._sum_bonus.configure(text=f"+{report.density_bonus}" if report.density_bonus else "—",
                                   text_color=C_YELLOW if report.density_bonus else C_DIM)
        he = ec.get('high_entropy', 0)
        sm = ec.get('signature_mismatch', 0)
        self._sum_entropy.configure(text=str(he) if he else "—",
                                     text_color=C_PURPLE if he else C_DIM)
        self._sum_magic.configure(text=str(sm) if sm else "—",
                                   text_color=C_RED if sm else C_DIM)

        # File list
        for w in self._file_scroll.winfo_children():
            w.destroy()

        if not report.suspicious_files:
            ctk.CTkLabel(self._file_scroll, text="✓  No suspicious files detected.",
                         font=ctk.CTkFont("Courier", 11), text_color=C_GREEN).pack(pady=20)
        else:
            for fi in report.suspicious_files[:60]:
                row = ctk.CTkFrame(self._file_scroll, fg_color=C_SURF, corner_radius=4)
                row.pack(fill="x", pady=2, padx=2)
                sc = C_RED if fi.raw_score >= 8 else C_YELLOW
                ctk.CTkLabel(row, text=f"{fi.raw_score:3d}",
                             font=ctk.CTkFont("Courier", 11, "bold"),
                             text_color=sc, width=42).pack(side="left", padx=(6,2), pady=4)
                ctk.CTkLabel(row, text=fi.filename,
                             font=ctk.CTkFont("Courier", 11),
                             text_color=C_TEXT, width=240, anchor="w").pack(side="left", padx=2)
                ctk.CTkLabel(row, text="  ·  ".join(fi.flags),
                             font=ctk.CTkFont("Courier", 10),
                             text_color=C_DIM, width=210, anchor="w").pack(side="left", padx=2)
                ent_str = f"{fi.entropy:.2f}" if fi.entropy else "—"
                ent_c   = C_PURPLE if fi.entropy and fi.entropy > 7.2 else C_DIM
                ctk.CTkLabel(row, text=ent_str, font=ctk.CTkFont("Courier", 10),
                             text_color=ent_c, width=60).pack(side="left", padx=2)
                ctk.CTkLabel(row, text=fi.magic_bytes or "—",
                             font=ctk.CTkFont("Courier", 10),
                             text_color=C_DIM, anchor="w").pack(side="left", padx=(2,6))

        # Reasoning tab
        self._update_reasoning(assessment)

        # Log
        lc = {"High": C_RED, "Medium": C_YELLOW, "Low": C_GREEN}[assessment.classification]
        self._log(f"Scan complete — {report.total_files} files, "
                  f"{len(report.suspicious_files)} suspicious, score: {assessment.total_score}", lc)
        self._log(f"Classification: {assessment.classification.upper()}  |  {assessment.recommended_action}", lc)
        if he:
            self._log(f"  ⚠  {he} high-entropy file(s) detected (packed/encrypted payload suspected)", C_PURPLE)
        if sm:
            self._log(f"  ⚠  {sm} signature mismatch(es) — disguised executable(s) found", C_RED)
        for ind in assessment.top_indicators[:4]:
            self._log(f"  • {ind}", C_DIM)
        self._set_status(f"Scan complete — {assessment.classification} risk  (score: {assessment.total_score})")

    def _update_reasoning(self, assessment: RiskAssessment):
        color = RISK_COLORS.get(assessment.classification, C_DIM)
        self._lbl_rationale.configure(text=assessment.risk_rationale, text_color=color)

        for w in self._reason_scroll.winfo_children():
            w.destroy()

        if not assessment.reasoning or assessment.reasoning == ['No threat indicators detected on this drive.']:
            ctk.CTkLabel(self._reason_scroll,
                         text="No threat indicators detected — drive is clean.",
                         font=ctk.CTkFont("Courier", 11), text_color=C_GREEN).pack(pady=16)
            return

        for line in assessment.reasoning:
            # Parse out "• Flag ×N: explanation"
            row = ctk.CTkFrame(self._reason_scroll, fg_color=C_SURF, corner_radius=6)
            row.pack(fill="x", pady=3, padx=2)

            is_behavioral = '[DecoyShield]' in line
            dot_color = C_PURPLE if is_behavioral else C_RED

            # Coloured dot
            ctk.CTkLabel(row, text="●", font=ctk.CTkFont("Courier", 14),
                         text_color=dot_color, width=20).pack(side="left", padx=(8, 4), pady=8)

            # Split at first colon for bold label
            clean = line.lstrip('• ')
            if ':' in clean:
                label_part, desc_part = clean.split(':', 1)
            else:
                label_part, desc_part = clean, ''

            txt_frame = ctk.CTkFrame(row, fg_color="transparent")
            txt_frame.pack(side="left", fill="x", expand=True, pady=6, padx=(0, 8))

            ctk.CTkLabel(txt_frame, text=label_part.strip(),
                         font=ctk.CTkFont("Courier", 11, "bold"),
                         text_color=C_TEXT, anchor="w").pack(fill="x")
            if desc_part.strip():
                ctk.CTkLabel(txt_frame, text=desc_part.strip(),
                             font=ctk.CTkFont("Courier", 10),
                             text_color=C_DIM, anchor="w",
                             wraplength=700, justify="left").pack(fill="x")

    def _apply_decoy(self, event: DecoyEvent, profile: AttackerProfile, behavior: BehaviorReport):
        self._lbl_decoy_events.configure(text=str(len(profile.events)))
        sc = {'Normal': C_GREEN, 'Suspicious': C_YELLOW,
              'Highly Malicious': C_RED}.get(profile.suspicion_level, C_DIM)
        self._lbl_suspicion.configure(text=profile.suspicion_level, text_color=sc)
        self._lbl_archetype.configure(text=behavior.matched_archetype)

        action_label = {'modified': 'MODIFIED', 'deleted': 'DELETED',
                        'renamed': 'RENAMED', 'created': 'CREATED'}.get(
                            event.event_type, event.event_type.upper())
        self._log(f"[DecoyShield]  {event.decoy_name}  →  {action_label}"
                  f"  |  Suspicion: {profile.suspicion_level}", C_PURPLE)
        for detail in event.diff_detail:
            self._log(f"               {detail}", C_DIM)

        # Switch to log tab so user sees it
        self._tabs.set("Live Log")

    # ══════════════════════════════════════════════════════════════════════════
    #  POPUPS
    # ══════════════════════════════════════════════════════════════════════════

    def _popup_high(self, assessment: RiskAssessment, drive: str):
        messagebox.showerror(
            "HIGH RISK USB DETECTED",
            f"Drive:          {drive}\n"
            f"Risk Score:     {assessment.total_score} pts\n"
            f"Classification: HIGH RISK\n\n"
            f"Why:\n{assessment.risk_rationale}\n\n"
            f"Action:\n{assessment.recommended_action}\n\n"
            f"Top Indicators:\n" +
            "\n".join(f"  • {i}" for i in assessment.top_indicators[:4]))

    def _popup_decoy(self, event: DecoyEvent, profile: AttackerProfile, behavior: BehaviorReport):
        diff_lines = "\n".join(event.diff_detail) if event.diff_detail else "No details captured."
        messagebox.showwarning(
            "DECOY FILE TRIGGERED",
            f"File:        {event.decoy_name}\n"
            f"Action:      {event.event_type}\n"
            f"Suspicion:   {profile.suspicion_level}\n"
            f"Archetype:   {behavior.matched_archetype}\n"
            f"\nChanges detected:\n{diff_lines}\n"
            f"\n{behavior.narrative}")

    # ══════════════════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════════════════

    def _log(self, msg: str, color: str = C_TEXT):
        tag = {C_GREEN: "green", C_YELLOW: "yellow", C_RED: "red",
               C_BLUE: "blue", C_PURPLE: "purple", C_DIM: "dim",
               C_TEAL: "teal"}.get(color, "")
        ts = datetime.now().strftime("%H:%M:%S")
        self._log_box.configure(state="normal")
        start = self._log_box._textbox.index("end-1c")
        self._log_box.insert("end", f"[{ts}]  {msg}\n")
        if tag:
            self._log_box._textbox.tag_add(tag, start, self._log_box._textbox.index("end-1c"))
        self._log_box.configure(state="disabled")
        self._log_box._textbox.see("end")

    def _set_status(self, msg: str):
        self._lbl_status.configure(text=msg)


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app = App()
    app.mainloop()
