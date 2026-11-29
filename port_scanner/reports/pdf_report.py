"""The PDF security report.

Plain-language, one report per scan: who/what was scanned, the overall rating,
the open ports, every problem found with how to fix it, and the limits of the scan.
"""
from __future__ import annotations

from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (HRFlowable, KeepTogether, Paragraph,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

from analysis.risk_rules import GENERAL_ADVICE, overall_summary, sorted_findings
from core.models import ScanResult, Severity
from reports.export import NOTES, TOOL_NAME

NAVY = colors.HexColor("#1F3A5F")
GREY = colors.HexColor("#555555")
LIGHT = colors.HexColor("#EEF2F7")
LINE = colors.HexColor("#C9D1DB")

# (background for table cells, stronger colour for text) per severity
PALETTE = {
    Severity.CRITICAL: ("#F1AEB5", "#A4222F"),
    Severity.HIGH: ("#FFD8A8", "#B8500B"),
    Severity.MEDIUM: ("#FFF3BF", "#7A5F00"),
    Severity.LOW: ("#D3F0D8", "#25703A"),
    Severity.NONE: ("#E9ECEF", "#495057"),
}
PAGE_WIDTH = A4[0] - 36 * mm


def _styles() -> dict:
    base = dict(fontName="Helvetica", fontSize=10, leading=14, textColor=colors.black)
    return {
        "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=NAVY),
        "subtitle": ParagraphStyle("subtitle", **{**base, "fontSize": 12, "textColor": GREY, "spaceAfter": 6}),
        "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=NAVY,
                             spaceBefore=14, spaceAfter=5),
        "body": ParagraphStyle("body", **{**base, "spaceAfter": 3}),
        "cell": ParagraphStyle("cell", **{**base, "fontSize": 9, "leading": 11}),
        "cellbold": ParagraphStyle("cellbold", **{**base, "fontName": "Helvetica-Bold", "fontSize": 9, "leading": 11}),
        "head": ParagraphStyle("head", **{**base, "fontName": "Helvetica-Bold", "fontSize": 9, "leading": 11,
                                          "textColor": colors.white}),
        "finding": ParagraphStyle("finding", **{**base, "fontName": "Helvetica-Bold", "spaceBefore": 8, "spaceAfter": 2}),
        "detail": ParagraphStyle("detail", **{**base, "leftIndent": 10, "spaceAfter": 1}),
        "bullet": ParagraphStyle("bullet", **{**base, "leftIndent": 14, "bulletIndent": 3, "spaceAfter": 2}),
        "big": ParagraphStyle("big", fontName="Helvetica-Bold", fontSize=15, leading=18, alignment=1),
        "bigsub": ParagraphStyle("bigsub", **{**base, "alignment": 1, "fontSize": 9}),
    }


def _duration(seconds) -> str:
    if seconds is None:
        return "unknown"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes, rest = divmod(int(round(seconds)), 60)
    return f"{minutes} min {rest} s"


def _p(text, style) -> Paragraph:
    """A paragraph whose text is shown exactly as given (no markup is interpreted)."""
    return Paragraph(escape(str(text)), style)


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GREY)
    canvas.drawString(18 * mm, 10 * mm, TOOL_NAME)
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def export_pdf(result: ScanResult, path, stopped: bool = False, compress: bool = True) -> None:
    """Write the report for `result` to `path`."""
    s = _styles()
    story = []

    # ---- title and basic facts -------------------------------------------
    story += [Paragraph("Security Assessment Report", s["title"]),
              _p(f"Network port scan of {result.target}", s["subtitle"]),
              HRFlowable(width="100%", thickness=1.2, color=NAVY, spaceAfter=8)]

    same = result.target.lower() == str(result.resolved_ip or "").lower()
    target_line = result.target if (same or not result.resolved_ip) else f"{result.target} ({result.resolved_ip})"
    facts = [
        ("Target", target_line),
        ("Ports scanned", f"{result.start_port} to {result.end_port} ({result.total_scanned:,} ports checked)"),
        ("Scan started", f"{result.started_at:%Y-%m-%d %H:%M}"),
        ("Duration", _duration(result.duration_seconds)),
        ("Status", "Stopped early - partial results" if stopped else "Complete"),
    ]
    table = Table([[_p(k, s["cellbold"]), _p(v, s["cell"])] for k, v in facts],
                  colWidths=[32 * mm, PAGE_WIDTH - 32 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT), ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    story.append(table)

    # ---- summary ---------------------------------------------------------
    story.append(Paragraph("Summary", s["h2"]))
    counts = (f"Ports checked: {result.total_scanned:,} ({len(result.open_ports)} open, "
              f"{result.closed_count:,} closed, {result.no_response_count:,} no response).")
    if stopped:
        n = len(result.open_ports)
        rating = [Paragraph("Not rated", s["big"]), Paragraph("scan was stopped", s["bigsub"])]
        bg, text = PALETTE[Severity.NONE]
        sentence = (f"The scan was stopped before the checks ran, so these results are partial. "
                    f"{n} open port{'s were' if n != 1 else ' was'} found but not assessed. {counts}")
    else:
        risk = result.overall_risk
        bg, text = PALETTE[risk]
        shown = risk.label if risk != Severity.NONE else "No findings"
        rating = [Paragraph(f'<font color="{text}">{escape(shown)}</font>', s["big"]),
                  Paragraph(f"score {result.score} / 10", s["bigsub"])]
        sentence = f"{overall_summary(result)} {counts}"
    box = Table([[rating, _p(sentence, s["body"])]], colWidths=[40 * mm, PAGE_WIDTH - 40 * mm])
    box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor(bg)), ("BOX", (0, 0), (-1, -1), 0.8, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    story.append(box)

    # ---- open ports ------------------------------------------------------
    story.append(Paragraph("Open ports", s["h2"]))
    if not result.open_ports:
        story.append(Paragraph("No open ports were found in the scanned range.", s["body"]))
    else:
        widths = [18 * mm, 34 * mm, 78 * mm, 24 * mm, PAGE_WIDTH - 154 * mm]
        rows = [[_p(h, s["head"]) for h in ("Port", "Service", "Software / version", "Risk", "Findings")]]
        style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.5, LINE),
                 ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        for i, p in enumerate(result.open_ports, start=1):
            if stopped:
                risk_text, count, bg = "Not checked", "-", PALETTE[Severity.NONE][0]
            else:
                risk_text, count, bg = p.risk.label, str(len(p.findings)), PALETTE[p.risk][0]
            rows.append([_p(p.port, s["cell"]), _p(p.service, s["cell"]), _p(p.version or "-", s["cell"]),
                         _p(risk_text, s["cellbold"]), _p(count, s["cell"])])
            style.append(("BACKGROUND", (3, i), (3, i), colors.HexColor(bg)))
        ports = Table(rows, colWidths=widths, repeatRows=1)
        ports.setStyle(TableStyle(style))
        story.append(ports)

    # ---- findings --------------------------------------------------------
    story.append(Paragraph("Findings and how to fix them", s["h2"]))
    if stopped:
        story.append(Paragraph("The scan was stopped before the checks ran, so there are no findings. "
                               "Run the scan again to completion for a full assessment.", s["body"]))
    elif not result.all_findings:
        story.append(Paragraph("No problems were found on the open ports.", s["body"]))
    for port, finding in ([] if stopped else sorted_findings(result)):
        text = PALETTE[finding.severity][1]
        title = (f'<font color="{text}">[{escape(finding.severity.label)}]</font> '
                 f'Port {port.port} ({escape(port.service)}): {escape(finding.title)}')
        block = [Paragraph(title, s["finding"])]
        if port.version:
            block.append(_p(f"Software: {port.version}", s["detail"]))
        block.append(_p(f"What it means: {finding.description}", s["detail"]))
        block.append(_p(f"How to fix it: {finding.recommendation}", s["detail"]))
        if finding.cve_id:
            block.append(_p(f"Reference: https://nvd.nist.gov/vuln/detail/{finding.cve_id}", s["detail"]))
        story.append(KeepTogether(block))

    # ---- advice and limits -----------------------------------------------
    story.append(Paragraph("General advice", s["h2"]))
    story += [Paragraph(escape(tip), s["bullet"], bulletText="\u2022") for tip in GENERAL_ADVICE]
    story.append(Paragraph("Notes and limits of this scan", s["h2"]))
    story += [Paragraph(escape(note), s["bullet"], bulletText="\u2022") for note in NOTES]

    SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
        bottomMargin=18 * mm, title=f"Security assessment - {result.target}", author=TOOL_NAME,
        pageCompression=1 if compress else 0,
    ).build(story, onFirstPage=_footer, onLaterPages=_footer)