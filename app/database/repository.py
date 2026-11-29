"""Database repository operations for storing and querying security artifacts."""
import json
from datetime import datetime, timezone, timedelta
from typing import List, Optional
from sqlalchemy.orm import Session

from app.database.models import (
    AlertModel,
    FileEventModel,
    IncidentModel,
    ProcessSnapshotModel,
    ThreatScoreModel,
)
from app.core.models import (
    AlertRecord,
    FileEvent,
    IncidentRecord,
    ProcessSnapshot,
    ThreatEvaluation,
    ThreatLevel,
)


class DatabaseRepository:
    def __init__(self, session: Session):
        self.session = session

    # File Events
    def add_file_event(self, event: FileEvent) -> FileEventModel:
        model = FileEventModel(
            event_type=event.event_type.value,
            file_path=event.file_path,
            old_file_path=event.old_file_path,
            file_extension=event.file_extension,
            timestamp=event.timestamp,
            entropy=event.entropy,
            file_size_bytes=event.file_size_bytes,
        )
        self.session.add(model)
        self.session.commit()
        self.session.refresh(model)
        return model

    def get_recent_file_events(self, limit: int = 100) -> List[FileEventModel]:
        return (
            self.session.query(FileEventModel)
            .order_by(FileEventModel.timestamp.desc())
            .limit(limit)
            .all()
        )

    def get_file_events_in_window(self, window_seconds: int) -> List[FileEventModel]:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
        return (
            self.session.query(FileEventModel)
            .filter(FileEventModel.timestamp >= cutoff)
            .order_by(FileEventModel.timestamp.asc())
            .all()
        )

    # Process Snapshots
    def add_process_snapshot(self, proc: ProcessSnapshot) -> ProcessSnapshotModel:
        model = ProcessSnapshotModel(
            pid=proc.pid,
            name=proc.name,
            cpu_percent=proc.cpu_percent,
            memory_mb=proc.memory_mb,
            disk_write_bytes=proc.disk_write_bytes,
            exe_path=proc.exe_path,
            parent_pid=proc.parent_pid,
            username=proc.username,
            timestamp=proc.timestamp,
        )
        self.session.add(model)
        self.session.commit()
        self.session.refresh(model)
        return model

    def add_process_snapshots_bulk(self, procs: List[ProcessSnapshot]) -> None:
        models = [
            ProcessSnapshotModel(
                pid=p.pid,
                name=p.name,
                cpu_percent=p.cpu_percent,
                memory_mb=p.memory_mb,
                disk_write_bytes=p.disk_write_bytes,
                exe_path=p.exe_path,
                parent_pid=p.parent_pid,
                username=p.username,
                timestamp=p.timestamp,
            )
            for p in procs
        ]
        self.session.bulk_save_objects(models)
        self.session.commit()

    def get_recent_processes(self, limit: int = 50) -> List[ProcessSnapshotModel]:
        return (
            self.session.query(ProcessSnapshotModel)
            .order_by(ProcessSnapshotModel.timestamp.desc())
            .limit(limit)
            .all()
        )

    # Threat Scores
    def add_threat_score(self, evaluation: ThreatEvaluation) -> ThreatScoreModel:
        model = ThreatScoreModel(
            timestamp=evaluation.timestamp,
            threat_score=evaluation.threat_score,
            threat_level=evaluation.threat_level.value,
            rapid_encryption=evaluation.rapid_encryption_detected,
            mass_rename=evaluation.mass_rename_detected,
            high_entropy=evaluation.high_entropy_detected,
            cpu_spike=evaluation.cpu_spike_detected,
            unknown_program=evaluation.unknown_program_detected,
            reasons="; ".join(evaluation.reasons),
            average_entropy=evaluation.average_entropy,
            files_per_minute=evaluation.files_per_minute,
            rename_count=evaluation.rename_count,
        )
        self.session.add(model)
        self.session.commit()
        self.session.refresh(model)
        return model

    def get_latest_threat_score(self) -> Optional[ThreatScoreModel]:
        return (
            self.session.query(ThreatScoreModel)
            .order_by(ThreatScoreModel.timestamp.desc())
            .first()
        )

    # Alerts
    def add_alert(self, alert: AlertRecord) -> AlertModel:
        model = AlertModel(
            timestamp=alert.timestamp,
            level=alert.level.value,
            score=alert.score,
            title=alert.title,
            message=alert.message,
            details=alert.details,
        )
        self.session.add(model)
        self.session.commit()
        self.session.refresh(model)
        return model

    def get_alerts(self, limit: int = 50) -> List[AlertModel]:
        return (
            self.session.query(AlertModel)
            .order_by(AlertModel.timestamp.desc())
            .limit(limit)
            .all()
        )

    # Incidents
    def add_incident(self, incident: IncidentRecord) -> IncidentModel:
        model = IncidentModel(
            incident_uuid=incident.incident_uuid,
            timestamp=incident.timestamp,
            threat_score=incident.threat_score,
            threat_level=incident.threat_level.value,
            summary=incident.summary,
            affected_files_count=incident.affected_files_count,
            affected_files_json=json.dumps(incident.affected_files),
            suspect_pid=incident.suspect_pid,
            suspect_name=incident.suspect_name,
            suspect_exe=incident.suspect_exe,
            quarantine_files_count=incident.quarantine_files_count,
            remediation_action=incident.remediation_action,
            resolved=incident.resolved,
        )
        self.session.add(model)
        self.session.commit()
        self.session.refresh(model)
        return model

    def get_incidents(self, limit: int = 20) -> List[IncidentModel]:
        return (
            self.session.query(IncidentModel)
            .order_by(IncidentModel.timestamp.desc())
            .limit(limit)
            .all()
        )

    def get_incident_by_id(self, incident_id: int) -> Optional[IncidentModel]:
        return self.session.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
