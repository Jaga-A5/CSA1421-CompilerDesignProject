"""
Phase 12: Professional PDF & JSON Report Generation Service.
Generates downloadable PDF (via ReportLab) and structured JSON reports
persisted in the database and stored under generated_reports/.
"""

import json
import os
from datetime import datetime, timezone
from typing import Dict, Any, Tuple
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

from ..extensions import db
from ..models.scan import Scan
from ..models.report import Report


LIMITATIONS_LIST = [
    "Static analysis inspects Python source without executing it; dynamic runtime eval/exec or reflection cannot be fully resolved.",
    "Intra-procedural and route-level taint tracking is performed; cross-module dynamic dispatch may require manual review.",
    "AI-generated explanations and code fixes should be reviewed and tested before production deployment.",
]


def build_json_report_payload(scan: Scan) -> Dict[str, Any]:
    project_name = scan.project.name if scan.project else "Standalone Workspace"
    vulns = [v.to_dict() for v in scan.vulnerabilities]
    return {
        "report_version": "2.0",
        "project_name": project_name,
        "scan_id": scan.id,
        "scan_date": scan.created_at.isoformat() if scan.created_at else datetime.now(timezone.utc).isoformat(),
        "programming_language": scan.language,
        "files_scanned": scan.files_scanned,
        "file_name": scan.file_name,
        "scan_duration_ms": round(scan.duration_ms, 2),
        "security_score": scan.security_score,
        "risk_level": scan.risk_level,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "severity_distribution": {
            "critical": scan.critical_count,
            "high": scan.high_count,
            "medium": scan.medium_count,
            "low": scan.low_count,
            "info": scan.info_count,
        },
        "compiler_summary": {
            "lexer": scan.lexer_stats or {},
            "syntax": scan.syntax_stats or {},
            "semantic": scan.semantic_stats or {},
            "taint_flows_count": len(scan.taint_flows or []),
        },
        "vulnerabilities": vulns,
        "limitations": LIMITATIONS_LIST,
    }


def generate_pdf_report_file(scan: Scan, output_dir: str) -> Tuple[str, Dict[str, Any]]:
    payload = build_json_report_payload(scan)
    os.makedirs(output_dir, exist_ok=True)
    pdf_path = os.path.join(output_dir, f"vulnx_report_scan_{scan.id}.pdf")

    doc = SimpleDocTemplate(pdf_path, pagesize=letter, title=f"VulnX Security Report - Scan #{scan.id}")
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("VulnXTitle", parent=styles["Title"], textColor=colors.HexColor("#0f172a"))
    h2_style = ParagraphStyle("VulnXH2", parent=styles["Heading2"], textColor=colors.HexColor("#0284c7"))

    elements = [
        Paragraph("VulnX 2.0 Security & Compiler Analysis Report", title_style),
        Spacer(1, 10),
        Paragraph(f"<b>Project:</b> {payload['project_name']}", styles["Normal"]),
        Paragraph(f"<b>Scan ID:</b> #{payload['scan_id']} &nbsp;|&nbsp; <b>Date:</b> {payload['scan_date']}", styles["Normal"]),
        Paragraph(f"<b>Language:</b> Python &nbsp;|&nbsp; <b>Files Scanned:</b> {payload['files_scanned']} &nbsp;|&nbsp; <b>Duration:</b> {payload['scan_duration_ms']} ms", styles["Normal"]),
        Paragraph(f"<b>Security Score:</b> {payload['security_score']}/100 &nbsp;|&nbsp; <b>Risk Level:</b> {payload['risk_level']}", styles["Normal"]),
        Spacer(1, 14),
        Paragraph("Severity Distribution", h2_style),
    ]

    sev = payload["severity_distribution"]
    sev_table = Table(
        [
            ["Critical", "High", "Medium", "Low", "Info", "Total"],
            [sev["critical"], sev["high"], sev["medium"], sev["low"], sev["info"], payload["total_vulnerabilities"]],
        ],
        colWidths=[80, 80, 80, 80, 80, 80],
    )
    sev_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
        ])
    )
    elements.extend([sev_table, Spacer(1, 16), Paragraph("Vulnerability Findings & Remediations", h2_style)])

    if not payload["vulnerabilities"]:
        elements.append(Paragraph("No vulnerabilities were detected in this scan.", styles["Normal"]))
    else:
        for v in payload["vulnerabilities"][:40]:
            elements.append(
                Paragraph(
                    f"<b>[{v['finding_id']}] {v['type']}</b> ({v['severity']} | {v['cwe_id']} | Line {v['line']} in {v['file_name']})",
                    styles["Heading4"],
                )
            )
            elements.append(Paragraph(f"<b>Description:</b> {v['description']}", styles["Normal"]))
            elements.append(Paragraph(f"<b>Recommended Fix:</b> {v['recommendation']}", styles["Normal"]))
            elements.append(Spacer(1, 6))

    elements.extend([Spacer(1, 12), Paragraph("Analysis Limitations", h2_style)])
    for lim in LIMITATIONS_LIST:
        elements.append(Paragraph(f"• {lim}", styles["Normal"]))

    doc.build(elements)
    return pdf_path, payload


def create_or_get_report(scan: Scan, fmt: str, output_dir: str) -> Report:
    fmt = fmt.lower()
    if fmt not in {"json", "pdf"}:
        raise ValueError("Unsupported report format. Use 'json' or 'pdf'.")

    existing = Report.query.filter_by(scan_id=scan.id, report_format=fmt).first()
    if existing and (fmt == "json" or (existing.file_path and os.path.exists(existing.file_path))):
        return existing

    os.makedirs(output_dir, exist_ok=True)
    if fmt == "json":
        payload = build_json_report_payload(scan)
        json_path = os.path.join(output_dir, f"vulnx_report_scan_{scan.id}.json")
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        file_path = json_path
    else:
        file_path, payload = generate_pdf_report_file(scan, output_dir)

    report = Report(
        scan_id=scan.id,
        user_id=scan.user_id,
        title=f"VulnX Report - {scan.file_name} (Scan #{scan.id})",
        report_format=fmt,
        file_path=file_path,
        summary={
            "security_score": payload["security_score"],
            "risk_level": payload["risk_level"],
            "total_vulnerabilities": payload["total_vulnerabilities"],
        },
    )
    db.session.add(report)
    db.session.commit()
    return report
