"""PDF report generator for the IDS desktop app.

Builds a presentable A4 landscape PDF for the live capture report with
ReportLab. The report has a dark header bar, summary cards, a traffic
breakdown, the flow tables and short notes that explain the scores.

Only the live capture report uses this module. The saved-data tabs still
read output/alerts.db and the live database stays output/live_alerts.db.
"""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

PAGE_W, PAGE_H = landscape(A4)
MARGIN = 40
CONTENT_W = PAGE_W - 2 * MARGIN

NAVY = colors.HexColor("#0f172a")
INK = colors.HexColor("#0f172a")
BODY = colors.HexColor("#1e293b")
MUTED = colors.HexColor("#64748b")
LINE = colors.HexColor("#dbe3ef")
ZEBRA = colors.HexColor("#f1f5f9")
HEAD_BG = colors.HexColor("#e2e8f0")
CYAN = colors.HexColor("#0284c7")
CRIMSON = colors.HexColor("#dc2626")
EMERALD = colors.HexColor("#059669")
AMBER = colors.HexColor("#b45309")
VIOLET = colors.HexColor("#6d28d9")

SEV_TEXT = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#a16207",
    "low": "#0369a1",
    "info": "#475569",
    "normal": "#047857",
}


def _setup_fonts() -> tuple[str, str, str, str]:
    """Register Segoe UI and Consolas when they exist, else use PDF fonts."""
    font_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    wanted = {
        "IDSSans": "segoeui.ttf",
        "IDSSans-Bold": "segoeuib.ttf",
        "IDSMono": "consola.ttf",
        "IDSMono-Bold": "consolab.ttf",
    }
    have = set(pdfmetrics.getRegisteredFontNames())
    for name, filename in wanted.items():
        if name in have:
            continue
        try:
            pdfmetrics.registerFont(TTFont(name, str(font_dir / filename)))
            have.add(name)
        except Exception:
            pass
    sans = "IDSSans" if "IDSSans" in have else "Helvetica"
    sans_b = "IDSSans-Bold" if "IDSSans-Bold" in have else "Helvetica-Bold"
    mono = "IDSMono" if "IDSMono" in have else "Courier"
    mono_b = "IDSMono-Bold" if "IDSMono-Bold" in have else "Courier-Bold"
    return sans, sans_b, mono, mono_b


def _text(value) -> str:
    text = "" if value is None else str(value)
    return text if text.strip() else "—"


def _kpi_card(label: str, value: str, note: str, accent, value_color: str,
              styles: dict, width: float) -> Table:
    inner = Table(
        [
            [Paragraph(escape(label.upper()), styles["kpi_label"])],
            [Paragraph(escape(value), styles["kpi_value"])],
            [Paragraph(escape(note), styles["kpi_note"])],
        ],
        colWidths=[width],
    )
    inner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
        ("BOX", (0, 0), (-1, -1), 0.6, LINE),
        ("LINEABOVE", (0, 0), (-1, 0), 3, accent),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (0, 0), 7),
        ("TOPPADDING", (0, 1), (0, 1), 2),
        ("TOPPADDING", (0, 2), (0, 2), 1),
        ("BOTTOMPADDING", (0, 0), (0, 0), 0),
        ("BOTTOMPADDING", (0, 1), (0, 1), 0),
        ("BOTTOMPADDING", (0, 2), (0, 2), 7),
        ("TEXTCOLOR", (0, 1), (0, 1), colors.HexColor(value_color)),
    ]))
    return inner


def _summary_table(title: str, counts: Counter, styles: dict,
                   value_color: str, width: float) -> Table:
    total = sum(counts.values()) or 1
    rows = [[
        Paragraph(escape(title), styles["th"]),
        Paragraph("FLOWS", styles["th"]),
        Paragraph("SHARE", styles["th"]),
    ]]
    for name, count in counts.most_common(8):
        rows.append([
            Paragraph(escape(str(name)), styles["td"]),
            Paragraph(f"{count:,}", styles["td"]),
            Paragraph(f"{100 * count / total:.1f}%", styles["td"]),
        ])
    if len(rows) == 1:
        rows.append([Paragraph("No flows", styles["td"]), Paragraph("0", styles["td"]),
                     Paragraph("—", styles["td"])])
    table = Table(rows, colWidths=[width - 150, 70, 80], repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA]),
        ("LINEBELOW", (0, 0), (-1, -1), 0.35, LINE),
        ("BOX", (0, 0), (-1, -1), 0.6, LINE),
    ]
    table.setStyle(TableStyle(style))
    return table


def write_live_report(
    path: Path,
    *,
    written: str,
    host: str,
    interface: str,
    packets: int,
    flows: int,
    attacks: int,
    normal: int,
    saved: int,
    blocked: list[str],
    rows: list[dict],
) -> Path:
    """Write the live capture report as a PDF and return the saved path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    sans, sans_b, mono, mono_b = _setup_fonts()

    styles = {
        "title": ParagraphStyle("RP-Title", fontName=sans_b, fontSize=22, leading=26, textColor=INK),
        "sub": ParagraphStyle("RP-Sub", fontName=sans, fontSize=8.8, leading=12.5, textColor=MUTED),
        "section": ParagraphStyle("RP-Section", fontName=sans_b, fontSize=10.5, leading=13,
                                  textColor=INK, spaceBefore=12, spaceAfter=5),
        "kpi_label": ParagraphStyle("RP-KpiLabel", fontName=sans_b, fontSize=6.8, leading=8.5,
                                    textColor=MUTED),
        "kpi_value": ParagraphStyle("RP-KpiValue", fontName=sans_b, fontSize=20, leading=24,
                                    textColor=INK),
        "kpi_note": ParagraphStyle("RP-KpiNote", fontName=sans, fontSize=7, leading=9,
                                   textColor=MUTED),
        "meta_label": ParagraphStyle("RP-MetaLabel", fontName=sans_b, fontSize=6.6, leading=8.5,
                                     textColor=MUTED),
        "meta_value": ParagraphStyle("RP-MetaValue", fontName=mono, fontSize=8, leading=10.5,
                                     textColor=BODY),
        "th": ParagraphStyle("RP-Th", fontName=sans_b, fontSize=6.8, leading=8.4,
                             textColor=colors.white),
        "td": ParagraphStyle("RP-Td", fontName=mono, fontSize=7.1, leading=8.8, textColor=BODY),
        "note": ParagraphStyle("RP-Note", fontName=sans, fontSize=8.1, leading=11.4, textColor=MUTED),
    }

    def cell(value, color: str | None = None, bold: bool = False) -> Paragraph:
        text = escape(_text(value))
        if color or bold:
            face = mono_b if bold else mono
            color_attr = f' color="{color}"' if color else ""
            text = f'<font name="{face}"{color_attr}>{text}</font>'
        return Paragraph(text, styles["td"])

    def decorate(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, PAGE_H - 36, PAGE_W, 36, fill=1, stroke=0)
        canvas.setFillColor(CYAN)
        canvas.rect(0, PAGE_H - 38.5, PAGE_W, 2.5, fill=1, stroke=0)
        canvas.setFont(sans_b, 8.5)
        canvas.setFillColor(colors.white)
        canvas.drawString(MARGIN, PAGE_H - 23, "IDS CONSOLE  ·  LIVE CAPTURE REPORT")
        canvas.setFont(mono, 7.5)
        canvas.setFillColor(colors.HexColor("#94a3b8"))
        canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 23,
                               "NSL-KDD  ·  RANDOM FOREST  ·  3 MODELS")
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.6)
        canvas.line(MARGIN, 30, PAGE_W - MARGIN, 30)
        canvas.setFont(sans, 7.3)
        canvas.setFillColor(MUTED)
        canvas.drawString(MARGIN, 19, f"Generated by IDS Console on {host} · {written}")
        canvas.setFont(mono_b, 8)
        canvas.drawRightString(PAGE_W - MARGIN, 19, f"Page {doc.page}")
        canvas.restoreState()

    story: list = []
    story.append(Paragraph("Live capture report", styles["title"]))
    story.append(Spacer(1, 2))
    story.append(Paragraph(
        f"Network traffic seen on <b>{escape(host)}</b> · written {escape(written)} · "
        f"live flows are stored in output/live_alerts.db",
        styles["sub"],
    ))
    story.append(Spacer(1, 12))

    # Summary cards
    gap = 8
    card_w = (CONTENT_W - 4 * gap) / 5
    cards = [
        _kpi_card("Packets seen", f"{packets:,}", "this session", CYAN, "#0f172a", styles, card_w),
        _kpi_card("Flows scored", f"{flows:,}", "this session", colors.HexColor("#06b6d4"),
                  "#0f172a", styles, card_w),
        _kpi_card("Attack flows", f"{attacks:,}", "this session", CRIMSON,
                  "#b91c1c" if attacks else "#0f172a", styles, card_w),
        _kpi_card("Normal flows", f"{normal:,}", "this session", EMERALD,
                  "#047857" if normal else "#0f172a", styles, card_w),
        _kpi_card("Saved attacks", f"{saved:,}", "live_alerts.db total", VIOLET,
                  "#0f172a", styles, card_w),
    ]
    card_table = Table([cards], colWidths=[card_w + 1.5] * 5)
    card_table.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), gap),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(card_table)
    story.append(Spacer(1, 10))

    blocked_text = ", ".join(blocked) if blocked else "none"
    meta = Table(
        [
            [Paragraph("LAPTOP", styles["meta_label"]), Paragraph("NETWORK CARD", styles["meta_label"]),
             Paragraph("WRITTEN", styles["meta_label"]), Paragraph("BLOCKED ADDRESSES", styles["meta_label"])],
            [Paragraph(escape(host), styles["meta_value"]), Paragraph(escape(interface or "default"), styles["meta_value"]),
             Paragraph(escape(written), styles["meta_value"]), Paragraph(escape(blocked_text), styles["meta_value"])],
        ],
        colWidths=[CONTENT_W * 0.22, CONTENT_W * 0.32, CONTENT_W * 0.22, CONTENT_W * 0.24],
    )
    meta.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.6, LINE),
        ("LINEBELOW", (0, 0), (-1, 0), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 1),
        ("TOPPADDING", (0, 1), (-1, 1), 1),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
    ]))
    story.append(meta)

    # Traffic breakdown
    class_counts = Counter(
        str(r.get("attack_type") or "unlabelled") for r in rows
        if str(r.get("prediction", "attack")) == "attack"
    )
    severity_counts = Counter(str(r.get("severity") or "info") for r in rows)
    story.append(Paragraph("Traffic summary", styles["section"]))
    half = (CONTENT_W - 14) / 2
    left = _summary_table("Attack class (attack flows)", class_counts, styles, "#0f172a", half)
    right = _summary_table("Severity (all flows)", severity_counts, styles, "#0f172a", half)
    summary = Table([[left, "", right]], colWidths=[half, 14, half])
    summary.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(summary)

    # All flows in the window
    shown = rows[:300]
    story.append(Paragraph(f"Flows in this window ({len(rows)})", styles["section"]))
    headers = ["TIME", "SOURCE", "TARGET", "SERVICE", "FLAG", "PRED", "CLASS", "MALWARE",
               "SEVERITY", "SCORE"]
    widths = [100, 120, 120, 78, 40, 56, 62, 74, 60, 51.89]
    data = [[Paragraph(h, styles["th"]) for h in headers]]
    for r in shown:
        sev = str(r.get("severity") or "info").lower()
        pred = str(r.get("prediction", "attack")).lower()
        pred_color = "#047857" if pred == "normal" else "#b91c1c"
        sev_color = SEV_TEXT.get(sev, "#475569")
        sport = r.get("sport")
        dport = r.get("dport")
        data.append([
            cell(r.get("ts")),
            cell(f"{r.get('src', '')}:{sport}" if sport not in (None, "") else r.get("src")),
            cell(f"{r.get('dst', '')}:{dport}" if dport not in (None, "") else r.get("dst")),
            cell(r.get("service")),
            cell(r.get("flag")),
            cell(pred, pred_color, True),
            cell(r.get("attack_type")),
            cell(r.get("malware")),
            cell(sev, sev_color, True),
            cell(r.get("score")),
        ])
    empty = len(data) == 1
    if empty:
        data.append([Paragraph("No flows in this window.", styles["td"])])
    flows_table = Table(data, colWidths=widths, repeatRows=1)
    flow_style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA]),
        ("LINEBELOW", (0, 0), (-1, -1), 0.35, LINE),
        ("BOX", (0, 0), (-1, -1), 0.6, LINE),
    ]
    if empty:
        flow_style.append(("SPAN", (0, 1), (-1, 1)))
    flows_table.setStyle(TableStyle(flow_style))
    story.append(flows_table)

    # Attack flows list
    attack_rows = [r for r in rows if str(r.get("prediction", "attack")) == "attack"]
    story.append(Paragraph(f"Attack flows ({len(attack_rows)})", styles["section"]))
    if attack_rows:
        a_headers = ["TIME", "SOURCE", "TARGET", "SERVICE", "FLAG", "SEVERITY", "SCORE",
                     "CLASS", "MALWARE"]
        a_widths = [102, 134, 134, 84, 42, 62, 50, 72, 81.89]
        a_data = [[Paragraph(h, styles["th"]) for h in a_headers]]
        for r in attack_rows[:200]:
            sev = str(r.get("severity") or "info").lower()
            sev_color = SEV_TEXT.get(sev, "#475569")
            sport = r.get("sport")
            dport = r.get("dport")
            a_data.append([
                cell(r.get("ts")),
                cell(f"{r.get('src', '')}:{sport}" if sport not in (None, "") else r.get("src")),
                cell(f"{r.get('dst', '')}:{dport}" if dport not in (None, "") else r.get("dst")),
                cell(r.get("service")),
                cell(r.get("flag")),
                cell(sev, sev_color, True),
                cell(r.get("score")),
                cell(r.get("attack_type")),
                cell(r.get("malware")),
            ])
        attack_table = Table(a_data, colWidths=a_widths, repeatRows=1)
        attack_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fef2f2")]),
            ("LINEBELOW", (0, 0), (-1, -1), 0.35, LINE),
            ("BOX", (0, 0), (-1, -1), 0.6, LINE),
        ]))
        story.append(attack_table)
        if len(attack_rows) > 200:
            story.append(Spacer(1, 3))
            story.append(Paragraph(
                f"Only the first 200 of {len(attack_rows)} attack flows are listed.",
                styles["note"],
            ))
    else:
        story.append(Paragraph("No attack flows in this window.", styles["note"]))

    # Notes
    story.append(Paragraph("What the numbers mean", styles["section"]))
    for line in (
        "Score is the binary random forest model's chance that the flow is an attack (0 to 1).",
        "Severity is low under 0.40, medium from 0.40, high from 0.70 and critical from 0.90.",
        "Class is the five-class model's label: DoS, Probe, R2L, U2R or normal.",
        "Malware is a hint from the TUANDROMD model. It looks for Android app markers in the "
        "visible payload bytes, so encrypted traffic stays at the model's low base chance "
        "and does not prove the flow is safe.",
        "Packets seen, flows scored, attack flows and normal flows count the current capture "
        "session in this window. Saved attacks count every attack flow in output/live_alerts.db.",
    ):
        story.append(Paragraph("•  " + escape(line), styles["note"]))

    doc = SimpleDocTemplate(
        str(path),
        pagesize=(PAGE_W, PAGE_H),
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=52,
        bottomMargin=40,
        title="Live capture report",
        author="IDS Console",
        subject="Live network intrusion detection report",
    )
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return path
