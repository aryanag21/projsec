"""Offline PDF renderer built with ReportLab (BSD, zero external network/DLL deps)."""

from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def render_report_pdf(report_data: dict[str, Any], output_path: Path) -> Path:
    """Render an assessment report dictionary into a formatted offline PDF file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    story: list[Any] = []

    env = report_data["environment"]
    summary = report_data["summary"]

    story.append(Paragraph("Security Assessment Report", styles["Title"]))
    scope_text = escape(", ".join(report_data["scope_summary"]) or "None registered")
    env_label = f"{escape(str(env['name']))} ({escape(str(env['os_platform']))})"
    title_note = str(report_data.get("title_note") or "").strip()
    note_line = f"<br/><b>Assessment Note:</b> {escape(title_note)}" if title_note else ""
    story.append(
        Paragraph(
            f"<b>Environment:</b> {env_label}<br/>"
            f"<b>Generated At:</b> {escape(str(report_data['generated_at']))}<br/>"
            f"<b>Scope Targets:</b> {scope_text}{note_line}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 12))

    # Executive Summary Table
    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    sum_rows = [
        ["Metric", "Value"],
        ["Assessed Assets", str(summary["total_assets"])],
        ["Scans Executed", str(summary["total_scans"])],
        ["Total Findings", str(summary["total_findings"])],
        ["Unresolved Critical / High", f"{summary['critical_open']} / {summary['high_open']}"],
        ["Correlated Risk Groups", str(summary["correlation_groups"])],
    ]
    sum_table = Table(sum_rows, colWidths=[220, 260])
    sum_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sum_table)
    story.append(Spacer(1, 14))

    # Findings Section
    story.append(Paragraph("Prioritised Findings", styles["Heading2"]))
    findings: list[dict[str, Any]] = report_data.get("findings", [])
    if not findings:
        story.append(Paragraph("No findings recorded within the selected scope.", styles["Normal"]))
    else:
        for idx, f in enumerate(findings[:100], start=1):
            sev_lbl = escape(str(f["severity"]).upper())
            story.append(
                Paragraph(
                    f"<b>{idx}. [{sev_lbl} | Risk {f['risk_score']:.1f}] "
                    f"{escape(str(f['title']))}</b>",
                    styles["Heading3"],
                )
            )
            story.append(
                Paragraph(
                    f"<b>Status:</b> {escape(str(f['status']))} | "
                    f"<b>Confidence:</b> {escape(str(f['confidence_tier']))} | "
                    f"<b>Source:</b> {escape(str(f['source_scanner']))} | "
                    f"<b>Asset:</b> {escape(str(f['asset_name']))}<br/>"
                    f"<b>Description:</b> {escape(str(f['description'])[:600])}<br/>"
                    f"<b>Remediation:</b> {escape(str(f['remediation'])[:600])}",
                    styles["Normal"],
                )
            )
            story.append(Spacer(1, 8))

    # Coverage & Honest Limitations Section (FR-56, SRS §10)
    story.append(Paragraph("Scan Coverage & Limitations", styles["Heading2"]))
    limitations: list[str] = report_data.get("coverage_limitations", [])
    for note in limitations:
        story.append(Paragraph(f"• {escape(str(note))}", styles["Normal"]))

    doc = SimpleDocTemplate(str(output_path), pagesize=A4)
    doc.build(story)
    return output_path
