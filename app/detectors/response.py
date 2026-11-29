"""Incident response coordinator: creates alerts, preserves quarantine evidence, and handles mitigation."""
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.core.config import AppConfig
from app.core.logger import alerts_log, audit_log, system_log
from app.core.models import (
    AlertRecord,
    IncidentRecord,
    ThreatEvaluation,
    ThreatLevel,
)
from app.database.connection import get_session_factory
from app.database.repository import DatabaseRepository


class IncidentResponder:
    """Orchestrates responses according to threat evaluations."""

    def __init__(self, config: AppConfig):
        self.config = config
        self.quarantine_dir = Path(config.monitoring.quarantine_directory)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.session_factory = get_session_factory(config.monitoring.database_url)
        self._last_incident_time: Optional[datetime] = None

    def respond(self, evaluation: ThreatEvaluation) -> Optional[IncidentRecord]:
        """Execute response plan based on threat level."""
        session = self.session_factory()
        repo = DatabaseRepository(session)

        try:
            # Always record the current threat score in database
            repo.add_threat_score(evaluation)

            if evaluation.threat_level == ThreatLevel.NORMAL:
                return None

            # For Warning level: generate and log alert
            if evaluation.threat_level == ThreatLevel.WARNING:
                alert = AlertRecord(
                    timestamp=datetime.now(timezone.utc),
                    level=ThreatLevel.WARNING,
                    score=evaluation.threat_score,
                    title="Suspicious Activity Warning",
                    message="; ".join(evaluation.reasons) or "Elevated suspicious file activity",
                    details=f"Files/min: {evaluation.files_per_minute}, Renames: {evaluation.rename_count}",
                )
                repo.add_alert(alert)
                alerts_log.warning(
                    f"[WARNING ALERT] Score {alert.score} - {alert.title}: {alert.message}"
                )
                return None

            # For Critical level: generate Critical Alert, Incident Record, and Quarantine Evidence
            if evaluation.threat_level == ThreatLevel.CRITICAL:
                incident_uuid = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"

                alert = AlertRecord(
                    timestamp=datetime.now(timezone.utc),
                    level=ThreatLevel.CRITICAL,
                    score=evaluation.threat_score,
                    title="CRITICAL RANSOMWARE ACTIVITY DETECTED",
                    message=f"Threat Score {evaluation.threat_score}/100: " + "; ".join(evaluation.reasons),
                    details=f"Affected files: {len(evaluation.affected_files)}, Suspect: {evaluation.suspect_process.name if evaluation.suspect_process else 'Unknown'}",
                )
                repo.add_alert(alert)
                alerts_log.error(
                    f"[CRITICAL ALERT] Score {alert.score} - {alert.title}: {alert.message}"
                )

                # Preserve evidence: COPY affected files into quarantine (never modify/delete originals)
                quarantine_target_dir = self.quarantine_dir / incident_uuid
                quarantine_target_dir.mkdir(parents=True, exist_ok=True)
                quarantine_count = 0

                for file_path_str in evaluation.affected_files:
                    fp = Path(file_path_str)
                    if fp.exists() and fp.is_file():
                        try:
                            dest = quarantine_target_dir / fp.name
                            shutil.copy2(fp, dest)
                            quarantine_count += 1
                        except Exception as e:
                            audit_log.error(f"Failed to copy evidence file {fp} to quarantine: {e}")

                audit_log.info(
                    f"Evidence preservation: {quarantine_count} files safely copied to {quarantine_target_dir} (Original files untouched)"
                )

                suspect_pid = evaluation.suspect_process.pid if evaluation.suspect_process else None
                suspect_name = evaluation.suspect_process.name if evaluation.suspect_process else None
                suspect_exe = evaluation.suspect_process.exe_path if evaluation.suspect_process else None

                # Process mitigation check (strictly simulation mode default)
                if self.config.system.simulation_mode:
                    mitigation_msg = (
                        f"[SIMULATION MODE] Suspect process PID={suspect_pid} ({suspect_name}) identified. "
                        "Process termination SIMULATED only (No actual process killed)."
                    )
                else:
                    mitigation_msg = f"Live mode: process PID={suspect_pid} noted."

                audit_log.info(mitigation_msg)

                incident = IncidentRecord(
                    incident_uuid=incident_uuid,
                    timestamp=datetime.now(timezone.utc),
                    threat_score=evaluation.threat_score,
                    threat_level=ThreatLevel.CRITICAL,
                    summary="; ".join(evaluation.reasons),
                    affected_files_count=len(evaluation.affected_files),
                    affected_files=evaluation.affected_files,
                    suspect_pid=suspect_pid,
                    suspect_name=suspect_name,
                    suspect_exe=suspect_exe,
                    quarantine_files_count=quarantine_count,
                    remediation_action=mitigation_msg,
                    resolved=False,
                )

                repo.add_incident(incident)
                self._last_incident_time = datetime.now(timezone.utc)
                system_log.warning(
                    f"Incident {incident_uuid} recorded with score {evaluation.threat_score}. Evidence preserved."
                )
                return incident

        finally:
            session.close()

        return None
