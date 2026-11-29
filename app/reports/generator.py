"""Incident Report Generator producing JSON, CSV, HTML, and PDF reports."""
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from jinja2 import Template
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.models import IncidentRecord, ThreatLevel
from app.database.models import FileEventModel, IncidentModel


RECOMMENDATIONS = [
    "Isolate infected network endpoints immediately to prevent lateral traversal.",
    "Preserve forensic evidence in the quarantine directory for malware analysis.",
    "Verify integrity of local shadow copies and offline backup repositories.",
    "Revoke compromised credential sessions and cycle service account tokens.",
    "Deploy perimeter firewall rules blocking suspect outbound C2 communication.",
]


class ReportGenerator:
    """Generates forensic incident reports across multiple formats."""

    def __init__(self, output_dir: str = "data/reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_json_report(
        self,
        incident: IncidentModel,
        events: Optional[List[FileEventModel]] = None,
    ) -> Path:
        """Generate full structured incident report in JSON format."""
        affected = json.loads(incident.affected_files_json) if incident.affected_files_json else []
        timeline = []
        if events:
            for ev in events:
                timeline.append({
                    "timestamp": ev.timestamp.isoformat(),
                    "event_type": ev.event_type,
                    "file_path": ev.file_path,
                    "entropy": ev.entropy,
                })

        report_data = {
            "report_metadata": {
                "system": "RDRS - Ransomware Detection & Response System",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "report_format": "JSON",
            },
            "incident": {
                "id": incident.id,
                "incident_uuid": incident.incident_uuid,
                "timestamp": incident.timestamp.isoformat(),
                "threat_score": incident.threat_score,
                "threat_level": incident.threat_level,
                "summary": incident.summary,
                "remediation_action": incident.remediation_action,
                "resolved": incident.resolved,
            },
            "suspect_process": {
                "pid": incident.suspect_pid,
                "name": incident.suspect_name,
                "executable_path": incident.suspect_exe,
            },
            "forensics": {
                "affected_files_count": incident.affected_files_count,
                "quarantine_files_count": incident.quarantine_files_count,
                "affected_files": affected,
            },
            "timeline": timeline,
            "recommendations": RECOMMENDATIONS,
        }

        filename = f"incident_{incident.incident_uuid}.json"
        dest = self.output_dir / filename
        dest.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
        return dest

    def generate_csv_report(
        self,
        incident: IncidentModel,
        events: Optional[List[FileEventModel]] = None,
    ) -> Path:
        """Generate timeline of affected files and events in CSV format."""
        filename = f"incident_{incident.incident_uuid}.csv"
        dest = self.output_dir / filename

        affected = json.loads(incident.affected_files_json) if incident.affected_files_json else []

        with open(dest, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["=== INCIDENT SUMMARY ==="])
            writer.writerow(["Incident UUID", incident.incident_uuid])
            writer.writerow(["Timestamp", incident.timestamp.isoformat()])
            writer.writerow(["Threat Score", incident.threat_score])
            writer.writerow(["Threat Level", incident.threat_level])
            writer.writerow(["Suspect PID", incident.suspect_pid or "N/A"])
            writer.writerow(["Suspect Name", incident.suspect_name or "N/A"])
            writer.writerow(["Summary", incident.summary])
            writer.writerow([])
            writer.writerow(["=== TIMELINE & AFFECTED FILES ==="])
            writer.writerow(["Timestamp", "Event Type", "File Path", "Entropy"])

            if events:
                for ev in events:
                    writer.writerow([
                        ev.timestamp.isoformat(),
                        ev.event_type,
                        ev.file_path,
                        ev.entropy if ev.entropy is not None else "",
                    ])
            else:
                for af in affected:
                    writer.writerow([incident.timestamp.isoformat(), "MODIFIED", af, ""])

            writer.writerow([])
            writer.writerow(["=== REMEDIATION RECOMMENDATIONS ==="])
            for rec in RECOMMENDATIONS:
                writer.writerow([rec])

        return dest

    def generate_html_report(
        self,
        incident: IncidentModel,
        events: Optional[List[FileEventModel]] = None,
    ) -> Path:
        """Generate stylized HTML incident report."""
        affected = json.loads(incident.affected_files_json) if incident.affected_files_json else []
        template_str = """
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>Incident Report - {{ incident.incident_uuid }}</title>
            <style>
                body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; }
                .container { max-width: 900px; margin: 0 auto; background: #1e293b; border-radius: 8px; padding: 2rem; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.3); }
                h1 { color: #ef4444; margin-top: 0; }
                .badge { padding: 4px 10px; border-radius: 4px; font-weight: bold; background: #dc2626; color: white; }
                table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
                th, td { padding: 8px 12px; border: 1px solid #334155; text-align: left; }
                th { background: #334155; }
                .recs { background: #1e1e2f; border-left: 4px solid #ef4444; padding: 1rem; margin-top: 1.5rem; }
            </style>
        </head>
        <body>
            <div class="container">
                <h1>RDRS Security Incident Report</h1>
                <p><strong>Incident UUID:</strong> {{ incident.incident_uuid }} | <span class="badge">{{ incident.threat_level }} (Score: {{ incident.threat_score }}/100)</span></p>
                <p><strong>Timestamp:</strong> {{ incident.timestamp }}</p>
                <p><strong>Summary:</strong> {{ incident.summary }}</p>
                <p><strong>Suspect Process:</strong> {{ incident.suspect_name }} (PID: {{ incident.suspect_pid or 'N/A' }})</p>
                <p><strong>Remediation:</strong> {{ incident.remediation_action }}</p>

                <h3>Affected Files ({{ affected|length }})</h3>
                <ul>
                    {% for f in affected[:25] %}
                    <li><code>{{ f }}</code></li>
                    {% endfor %}
                </ul>

                <div class="recs">
                    <h3>Incident Response Recommendations</h3>
                    <ol>
                        {% for r in recommendations %}
                        <li>{{ r }}</li>
                        {% endfor %}
                    </ol>
                </div>
            </div>
        </body>
        </html>
        """
        template = Template(template_str)
        rendered = template.render(
            incident=incident,
            affected=affected,
            events=events or [],
            recommendations=RECOMMENDATIONS,
        )
        dest = self.output_dir / f"incident_{incident.incident_uuid}.html"
        dest.write_text(rendered, encoding="utf-8")
        return dest

    def generate_pdf_report(
        self,
        incident: IncidentModel,
        events: Optional[List[FileEventModel]] = None,
    ) -> Path:
        """Generate PDF incident report using ReportLab."""
        filename = f"incident_{incident.incident_uuid}.pdf"
        dest = self.output_dir / filename

        doc = SimpleDocTemplate(str(dest), pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Heading1"],
            fontSize=18,
            leading=22,
            textColor=colors.HexColor("#b91c1c"),
        )
        sub_style = ParagraphStyle(
            "ReportSub",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#4b5563"),
        )
        body_style = ParagraphStyle(
            "ReportBody",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
        )

        elements = []
        elements.append(Paragraph("RDRS Security Incident Report", title_style))
        elements.append(Paragraph(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}", sub_style))
        elements.append(Spacer(1, 15))

        # Summary Table
        affected = json.loads(incident.affected_files_json) if incident.affected_files_json else []
        summary_data = [
            ["Incident UUID", incident.incident_uuid],
            ["Threat Level", f"{incident.threat_level} (Score: {incident.threat_score}/100)"],
            ["Timestamp", incident.timestamp.strftime("%Y-%m-%d %H:%M:%S")],
            ["Summary", incident.summary],
            ["Suspect Process", f"{incident.suspect_name or 'Unknown'} (PID: {incident.suspect_pid or 'N/A'})"],
            ["Affected Files Count", str(incident.affected_files_count)],
            ["Quarantined Files", str(incident.quarantine_files_count)],
            ["Remediation Action", incident.remediation_action],
        ]

        summary_table = Table(summary_data, colWidths=[140, 380])
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f4f6")),
            ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#111827")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 15))

        # Recommendations Section
        elements.append(Paragraph("Recommended Mitigation Actions:", ParagraphStyle("RecTitle", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#1f2937"))))
        for i, rec in enumerate(RECOMMENDATIONS, 1):
            elements.append(Paragraph(f"{i}. {rec}", body_style))
            elements.append(Spacer(1, 3))

        doc.build(elements)
        return dest
