"""Unit tests for SQLite database repository."""
from datetime import datetime
from pathlib import Path
from app.core.models import (
    AlertRecord,
    EventType,
    FileEvent,
    IncidentRecord,
    ProcessSnapshot,
    ThreatLevel,
)
from app.database.connection import get_session_factory, init_db
from app.database.repository import DatabaseRepository


def test_database_crud(tmp_path: Path):
    db_file = tmp_path / "test.db"
    db_url = f"sqlite:///{db_file}"
    init_db(db_url)

    session_factory = get_session_factory(db_url)
    session = session_factory()
    repo = DatabaseRepository(session)

    # 1. File Event
    fe = FileEvent.create(
        event_type=EventType.MODIFY,
        file_path=str(tmp_path / "doc.txt"),
        entropy=4.12,
    )
    saved_fe = repo.add_file_event(fe)
    assert saved_fe.id is not None
    assert saved_fe.event_type == "modify"

    # 2. Process Snapshot
    ps = ProcessSnapshot(
        pid=1234,
        name="test_proc.exe",
        cpu_percent=12.5,
        memory_mb=128.0,
        disk_write_bytes=50000,
        exe_path="C:\\test\\test_proc.exe",
        parent_pid=500,
        username="test_user",
    )
    saved_ps = repo.add_process_snapshot(ps)
    assert saved_ps.pid == 1234

    # 3. Alert Record
    alert = AlertRecord(
        level=ThreatLevel.WARNING,
        score=55,
        title="Test Alert",
        message="Suspicious activity noticed",
        details="Detail info",
    )
    saved_alert = repo.add_alert(alert)
    assert saved_alert.id is not None
    assert saved_alert.level == "Warning"

    # 4. Incident Record
    import uuid
    inc_uuid = f"INC-TEST-{uuid.uuid4().hex[:6]}"
    incident = IncidentRecord(
        incident_uuid=inc_uuid,
        threat_score=85,
        threat_level=ThreatLevel.CRITICAL,
        summary="Rapid encryption burst",
        affected_files_count=10,
        affected_files=["f1.locked", "f2.locked"],
        suspect_pid=1234,
        suspect_name="bad.exe",
        quarantine_files_count=10,
    )
    saved_incident = repo.add_incident(incident)
    assert saved_incident.id is not None
    assert saved_incident.incident_uuid == inc_uuid

    # Verify queries
    recent_events = repo.get_recent_file_events(10)
    assert len(recent_events) >= 1

    recent_procs = repo.get_recent_processes(10)
    assert len(recent_procs) >= 1

    alerts = repo.get_alerts(10)
    assert len(alerts) >= 1

    incidents = repo.get_incidents(10)
    assert len(incidents) >= 1

    session.close()
