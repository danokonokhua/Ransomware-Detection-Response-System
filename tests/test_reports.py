"""Unit tests for report generator."""
from datetime import datetime, timezone
from pathlib import Path
from app.database.models import IncidentModel
from app.reports.generator import ReportGenerator


def test_generate_all_reports(tmp_path: Path):
    incident = IncidentModel(
        id=1,
        incident_uuid="INC-TEST-REPORT-001",
        timestamp=datetime.now(timezone.utc),
        threat_score=90,
        threat_level="Critical",
        summary="Rapid encryption burst; mass rename to .locked",
        affected_files_count=5,
        affected_files_json='["data/sandbox/a.locked", "data/sandbox/b.locked"]',
        suspect_pid=4444,
        suspect_name="ransom_sim.exe",
        suspect_exe="C:\\sim\\ransom_sim.exe",
        quarantine_files_count=5,
        remediation_action="Simulated process termination",
        resolved=False,
    )

    gen = ReportGenerator(output_dir=str(tmp_path))

    p_json = gen.generate_json_report(incident)
    assert p_json.exists()
    assert "INC-TEST-REPORT-001" in p_json.read_text(encoding="utf-8")

    p_csv = gen.generate_csv_report(incident)
    assert p_csv.exists()
    assert "INC-TEST-REPORT-001" in p_csv.read_text(encoding="utf-8")

    p_html = gen.generate_html_report(incident)
    assert p_html.exists()
    assert "INC-TEST-REPORT-001" in p_html.read_text(encoding="utf-8")

    p_pdf = gen.generate_pdf_report(incident)
    assert p_pdf.exists()
    assert p_pdf.stat().st_size > 500
