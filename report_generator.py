"""
report_generator.py — PDF Report Generator
Produces a formatted security assessment report using ReportLab.
FIX: Suspicious files table now uses Paragraph cells with proper word-wrap
     so long filenames and flag lists never overflow into adjacent columns.
"""

import os
from datetime import datetime
from typing import Optional

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                    Table, TableStyle, HRFlowable, KeepTogether)
    from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
    REPORTLAB_OK = True
except ImportError:
    REPORTLAB_OK = False

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, 'reports')

# A4 usable width (mm: 210 - 40 margins = 170mm = 17cm)
USABLE_W = 17.0 * cm


def _risk_color(classification: str):
    return {
        'High':   colors.HexColor('#f85149'),
        'Medium': colors.HexColor('#d29922'),
        'Low':    colors.HexColor('#3fb950'),
    }.get(classification, colors.grey)


def generate_report(scan_report, risk_assessment,
                    decoy_events: list = None,
                    behavior_report=None) -> Optional[str]:
    if not REPORTLAB_OK:
        return None

    os.makedirs(REPORTS_DIR, exist_ok=True)
    ts       = datetime.now().strftime('%Y%m%d_%H%M%S')
    filepath = os.path.join(REPORTS_DIR, f"USBGuard_Report_{ts}.pdf")

    doc = SimpleDocTemplate(filepath, pagesize=A4,
                             leftMargin=2*cm, rightMargin=2*cm,
                             topMargin=2*cm, bottomMargin=2*cm)
    SS  = getSampleStyleSheet()

    # ── Style factory ──────────────────────────────────────────────────────────
    def sty(name, **kw):
        base = SS['Normal'] if name not in SS else SS[name]
        return ParagraphStyle(name + '_c', parent=base, **kw)

    title_sty   = sty('h1', fontSize=20, textColor=colors.HexColor('#58a6ff'),
                       fontName='Helvetica-Bold', spaceAfter=4)
    sub_sty     = sty('sub', fontSize=9,  textColor=colors.HexColor('#8b949e'),
                       fontName='Helvetica', spaceAfter=12)
    section_sty = sty('sec', fontSize=12, textColor=colors.HexColor('#e6edf3'),
                       fontName='Helvetica-Bold', spaceBefore=14, spaceAfter=6,
                       backColor=colors.HexColor('#161b22'), borderPad=4, leftIndent=4)
    body_sty    = sty('body', fontSize=9, textColor=colors.HexColor('#c9d1d9'),
                       fontName='Helvetica', leading=14, spaceAfter=4)
    risk_sty    = sty('risk', fontSize=28, fontName='Helvetica-Bold',
                       textColor=_risk_color(risk_assessment.classification),
                       alignment=TA_CENTER, spaceAfter=4)
    mono_sty    = sty('mono', fontSize=8, fontName='Courier',
                       textColor=colors.HexColor('#8b949e'),
                       backColor=colors.HexColor('#161b22'),
                       leftIndent=12, spaceAfter=3)
    bullet_sty  = sty('bul', fontSize=9, fontName='Helvetica',
                       textColor=colors.HexColor('#c9d1d9'),
                       leftIndent=16, spaceAfter=3, leading=13)

    # Cell styles for the suspicious-files table
    # Each column gets its own Paragraph style so text wraps inside the cell
    fname_sty   = sty('fn', fontSize=7.5, fontName='Courier',
                       textColor=colors.HexColor('#e6edf3'), leading=10,
                       wordWrap='CJK')   # CJK mode breaks on ANY character
    flag_sty    = sty('fl', fontSize=7,  fontName='Helvetica',
                       textColor=colors.HexColor('#8b949e'), leading=10,
                       wordWrap='CJK')
    small_sty   = sty('sm', fontSize=7.5, fontName='Courier',
                       textColor=colors.HexColor('#8b949e'), leading=10,
                       alignment=TA_CENTER)
    hdr_sty     = sty('th', fontSize=8,  fontName='Helvetica-Bold',
                       textColor=colors.HexColor('#58a6ff'), leading=10)

    # ── Dark background callback ───────────────────────────────────────────────
    def dark_bg(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor('#0d1117'))
        canvas.rect(0, 0, *A4, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor('#161b22'))
        canvas.rect(0, A4[1]-1.2*cm, A4[0], 1.2*cm, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor('#161b22'))
        canvas.rect(0, 0, A4[0], 0.8*cm, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor('#8b949e'))
        canvas.setFont('Helvetica', 7)
        canvas.drawString(2*cm, 0.25*cm,
            f"USBGuard+ Security Report  |  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        canvas.drawRightString(A4[0]-2*cm, 0.25*cm, f"Page {doc.page}")
        canvas.restoreState()

    story = []

    # ── Title ──────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 0.3*cm))
    story.append(Paragraph("USBGuard+ Security Assessment Report", title_sty))
    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%A, %d %B %Y  %H:%M:%S')}  |  "
        f"Drive: {scan_report.drive_path}  |  "
        "NMIMS Cybersecurity — C109 · C111 · C112", sub_sty))
    story.append(HRFlowable(width='100%', thickness=1,
                              color=colors.HexColor('#30363d'), spaceAfter=10))

    # ── Risk verdict box ───────────────────────────────────────────────────────
    rc = _risk_color(risk_assessment.classification)
    vt = Table([[
        Paragraph(risk_assessment.classification, risk_sty),
        Paragraph(
            f"<b>Score:</b> {risk_assessment.total_score} pts<br/>"
            f"<b>Static:</b> {risk_assessment.static_score}  |  "
            f"<b>Behavioral:</b> {risk_assessment.behavioral_score}<br/>"
            f"<b>Confidence:</b> {risk_assessment.confidence}<br/><br/>"
            f"{risk_assessment.risk_rationale}",
            sty('vb', fontSize=9, fontName='Helvetica',
                textColor=colors.HexColor('#c9d1d9'), leading=14))
    ]], colWidths=[4*cm, USABLE_W-4*cm])
    vt.setStyle(TableStyle([
        ('BACKGROUND',    (0,0),(-1,-1), colors.HexColor('#161b22')),
        ('BOX',           (0,0),(-1,-1), 1.5, rc),
        ('LINEAFTER',     (0,0),(0, 0),  1.5, rc),
        ('VALIGN',        (0,0),(-1,-1), 'MIDDLE'),
        ('TOPPADDING',    (0,0),(-1,-1), 10),
        ('BOTTOMPADDING', (0,0),(-1,-1), 10),
        ('LEFTPADDING',   (0,0),(-1,-1), 10),
        ('RIGHTPADDING',  (0,0),(-1,-1), 10),
    ]))
    story.append(KeepTogether(vt))
    story.append(Spacer(1, 0.4*cm))

    # ── Recommended action ─────────────────────────────────────────────────────
    story.append(Paragraph("Recommended Action", section_sty))
    story.append(Paragraph(risk_assessment.recommended_action, body_sty))

    # ── Scan summary ───────────────────────────────────────────────────────────
    story.append(Paragraph("Scan Summary", section_sty))
    _table(story, [
        ['Metric', 'Value'],
        ['Drive Path',          scan_report.drive_path],
        ['Total Files Scanned', str(scan_report.total_files)],
        ['Suspicious Files',    str(len(scan_report.suspicious_files))],
        ['Scan Duration',       f"{scan_report.scan_duration_s} s"],
        ['Density Bonus',       f"+{scan_report.density_bonus} pts"
                                 if scan_report.density_bonus else "—"],
    ])

    # ── Threat reasoning ───────────────────────────────────────────────────────
    story.append(Paragraph("Threat Indicators & Reasoning", section_sty))
    if risk_assessment.reasoning == ['No threat indicators detected on this drive.']:
        story.append(Paragraph("No threat indicators detected on this drive.", body_sty))
    else:
        for line in risk_assessment.reasoning:
            story.append(Paragraph(line, bullet_sty))

    # ── Suspicious files table (FIXED layout) ─────────────────────────────────
    if scan_report.suspicious_files:
        story.append(Paragraph("Suspicious Files Detail", section_sty))
        story.append(Paragraph(
            "Each row shows the threat score, full filename, all flags, "
            "Shannon entropy, and magic byte header. Text wraps within columns.",
            sty('note', fontSize=8, fontName='Helvetica',
                textColor=colors.HexColor('#8b949e'), spaceAfter=6)))

        # Column widths that sum to USABLE_W:
        #   Score  Filename  Flags  Entropy  Magic
        #   1.2cm  6.5cm     6.8cm  1.5cm    1.0cm  = 17.0cm
        COL_W = [1.2*cm, 6.5*cm, 6.8*cm, 1.5*cm, 1.0*cm]

        # Header row uses Paragraph so styling is consistent
        tdata = [[
            Paragraph("Score",   hdr_sty),
            Paragraph("Filename", hdr_sty),
            Paragraph("Flags",    hdr_sty),
            Paragraph("Entropy",  hdr_sty),
            Paragraph("Magic",    hdr_sty),
        ]]

        for fi in scan_report.suspicious_files[:50]:
            # ── Filename cell ──────────────────────────────────────────────────
            # Use Paragraph with wordWrap='CJK' so underscores can break.
            # Truncate only if absurdly long (>120 chars).
            fname_display = fi.filename
            if len(fname_display) > 120:
                fname_display = fname_display[:117] + "..."

            # ── Flags cell ────────────────────────────────────────────────────
            # One flag per line so they stack vertically — never overflow right.
            flags_text = "\n".join(fi.flags) if fi.flags else "—"
            # Replace underscores with en-space for cleaner line breaks
            flags_text = flags_text.replace("_", "_ ")

            # ── Entropy cell ──────────────────────────────────────────────────
            ent_str  = f"{fi.entropy:.2f}" if fi.entropy else "—"
            ent_col  = colors.HexColor('#bc8cff') if (fi.entropy and fi.entropy > 7.2) \
                       else colors.HexColor('#8b949e')
            ent_sty  = sty(f'ent_{id(fi)}', fontSize=7.5, fontName='Courier',
                           textColor=ent_col, leading=10, alignment=TA_CENTER)

            # ── Score colouring ───────────────────────────────────────────────
            score_col = colors.HexColor('#f85149') if fi.raw_score >= 8 \
                        else colors.HexColor('#d29922')
            sc_sty    = sty(f'sc_{id(fi)}', fontSize=8, fontName='Courier',
                            textColor=score_col, leading=10, alignment=TA_CENTER)

            tdata.append([
                Paragraph(str(fi.raw_score), sc_sty),
                Paragraph(fname_display,      fname_sty),
                Paragraph(flags_text,         flag_sty),
                Paragraph(ent_str,            ent_sty),
                Paragraph(fi.magic_bytes or "—", small_sty),
            ])

        t = Table(tdata, colWidths=COL_W, repeatRows=1)
        t.setStyle(TableStyle([
            # Header
            ('BACKGROUND',    (0,0),(-1,0),  colors.HexColor('#21262d')),
            ('LINEBELOW',     (0,0),(-1,0),  1, colors.HexColor('#30363d')),
            # Body alternating rows
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [colors.HexColor('#0d1117'),
                                              colors.HexColor('#161b22')]),
            # Grid
            ('GRID',          (0,0),(-1,-1), 0.4, colors.HexColor('#30363d')),
            # Padding — generous vertical so wrapped text has room
            ('TOPPADDING',    (0,0),(-1,-1), 5),
            ('BOTTOMPADDING', (0,0),(-1,-1), 5),
            ('LEFTPADDING',   (0,0),(-1,-1), 5),
            ('RIGHTPADDING',  (0,0),(-1,-1), 4),
            # Vertical alignment
            ('VALIGN',        (0,0),(-1,-1), 'TOP'),
        ]))
        story.append(t)

    # ── Quarantine summary ─────────────────────────────────────────────────────
    try:
        from quarantine_manager import load_index, VAULT_SUBDIR
        BASE = os.path.dirname(os.path.abspath(__file__))
        QDIR = os.path.join(BASE, 'quarantine')
        q_entries = load_index(QDIR)
        if q_entries:
            story.append(Paragraph("Quarantine Vault Summary", section_sty))
            story.append(Paragraph(
                f"{len(q_entries)} file(s) currently isolated in the quarantine vault.",
                body_sty))
            qdata = [['Timestamp', 'Filename', 'SHA-256 (first 16)', 'Method', 'Score']]
            for e in q_entries[-20:]:
                qdata.append([
                    e.get('timestamp','')[:19],
                    e.get('filename','')[:35],
                    e.get('sha256','')[:16] + '...',
                    e.get('method',''),
                    str(e.get('risk_score','')),
                ])
            _table(story, qdata)
    except Exception:
        pass

    # ── DecoyShield events ─────────────────────────────────────────────────────
    if decoy_events:
        story.append(Paragraph("DecoyShield — Honeypot Interaction Log", section_sty))
        for ev in decoy_events[-20:]:
            ts_str = datetime.fromtimestamp(ev.timestamp).strftime('%H:%M:%S')
            story.append(Paragraph(
                f"<b>{ts_str}</b>  {ev.decoy_name}  →  {ev.event_type.upper()}",
                body_sty))
            for detail in (ev.diff_detail or []):
                story.append(Paragraph(detail, mono_sty))

    # ── Behavioral profile ─────────────────────────────────────────────────────
    if behavior_report and behavior_report.matched_archetype != 'Unknown / Unclassified':
        story.append(Paragraph("Behavioral Analysis", section_sty))
        story.append(Paragraph(
            f"<b>Matched Archetype:</b> {behavior_report.matched_archetype}<br/>"
            f"<b>Description:</b> {behavior_report.archetype_desc}<br/>"
            f"<b>Suspicion Level:</b> {behavior_report.suspicion_level}<br/>"
            f"<b>Behavioral Score:</b> +{behavior_report.behavioral_score} pts<br/><br/>"
            f"{behavior_report.narrative}", body_sty))

    # ── Indicator counts ───────────────────────────────────────────────────────
    non_zero = {k: v for k, v in scan_report.indicator_counts.items() if v}
    if non_zero:
        story.append(Paragraph("Indicator Count Summary", section_sty))
        idata = [['Indicator', 'Count', 'Weight', 'Subtotal']]
        from usb_guard import INDICATOR_WEIGHTS as IW
        for flag, cnt in sorted(non_zero.items(), key=lambda x: -x[1]):
            w = IW.get(flag, 0)
            idata.append([flag.replace('_', ' ').title(), str(cnt), str(w), str(cnt*w)])
        _table(story, idata)

    doc.build(story, onFirstPage=dark_bg, onLaterPages=dark_bg)
    return filepath


def _table(story, data):
    """Render a simple auto-width two-tone summary table."""
    t = Table(data, hAlign='LEFT')
    t.setStyle(TableStyle([
        ('BACKGROUND',    (0,0),(-1,0),  colors.HexColor('#21262d')),
        ('TEXTCOLOR',     (0,0),(-1,0),  colors.HexColor('#58a6ff')),
        ('FONTNAME',      (0,0),(-1,0),  'Helvetica-Bold'),
        ('FONTSIZE',      (0,0),(-1,-1), 9),
        ('TEXTCOLOR',     (0,1),(-1,-1), colors.HexColor('#c9d1d9')),
        ('ROWBACKGROUNDS',(0,1),(-1,-1), [colors.HexColor('#0d1117'),
                                          colors.HexColor('#161b22')]),
        ('GRID',          (0,0),(-1,-1), 0.4, colors.HexColor('#30363d')),
        ('TOPPADDING',    (0,0),(-1,-1), 5),
        ('BOTTOMPADDING', (0,0),(-1,-1), 5),
        ('LEFTPADDING',   (0,0),(-1,-1), 8),
        ('RIGHTPADDING',  (0,0),(-1,-1), 8),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.2*cm))
