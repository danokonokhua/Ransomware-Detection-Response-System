"""Unit tests for unified RDRSSystem coordinator and process monitor."""
import time
from pathlib import Path
from app.core.config import AppConfig
from app.core.models import EventType, FileEvent, ProcessSnapshot, ThreatLevel
from app.core.system import RDRSSystem
from app.detectors.process_monitor import ProcessMonitor
from app.detectors.response import IncidentResponder


def test_process_monitor_snapshot_and_suspect():
    snapshots = ProcessMonitor.capture_snapshot()
    assert len(snapshots) > 0
    first = snapshots[0]
    assert first.pid >= 0

    suspect = ProcessMonitor.find_suspect_process()
    if suspect:
        assert suspect.pid >= 0


def test_process_monitor_background_loop():
    captured = []
    pm = ProcessMonitor(poll_interval=0.2, snapshot_callback=lambda s: captured.append(s))
    pm.start()
    time.sleep(0.5)
    pm.stop()
    assert len(captured) >= 1


def test_system_coordinator_event_and_process_handling(tmp_path: Path):
    cfg = AppConfig()
    cfg.monitoring.watched_directories = [str(tmp_path / "sandbox")]
    cfg.monitoring.quarantine_directory = str(tmp_path / "quarantine")
    cfg.monitoring.database_url = f"sqlite:///{tmp_path}/sys_test.db"

    system = RDRSSystem(cfg)

    # 1. Test process snapshot handling
    sample_snapshot = ProcessSnapshot(
        pid=9999,
        name="test_agent.exe",
        cpu_percent=1.0,
        memory_mb=50.0,
        disk_write_bytes=1000,
    )
    system._handle_process_snapshots([sample_snapshot])

    # 2. Test file event handling
    ev = FileEvent.create(
        event_type=EventType.MODIFY,
        file_path=str(tmp_path / "file.txt"),
        entropy=3.2,
    )
    system._handle_file_event(ev)

    status = system.get_status()
    assert status["threat_score"] == 0
    assert status["threat_level"] == "Normal"


def test_incident_responder_warning_level(tmp_path: Path):
    cfg = AppConfig()
    cfg.monitoring.database_url = f"sqlite:///{tmp_path}/warn_test.db"
    cfg.monitoring.quarantine_directory = str(tmp_path / "warn_quarantine")

    from app.database.connection import init_db, get_session_factory
    from app.database.repository import DatabaseRepository
    from app.core.models import ThreatEvaluation

    init_db(cfg.monitoring.database_url)
    responder = IncidentResponder(cfg)

    warn_eval = ThreatEvaluation(
        threat_score=55,
        threat_level=ThreatLevel.WARNING,
        mass_rename_detected=True,
        reasons=["Elevated rename rate"],
        files_per_minute=10,
        rename_count=10,
    )

    inc = responder.respond(warn_eval)
    assert inc is None  # Warning does not create an Incident, only Alert

    session = get_session_factory(cfg.monitoring.database_url)()
    repo = DatabaseRepository(session)
    alerts = repo.get_alerts()
    session.close()

    assert len(alerts) == 1
    assert alerts[0].level == "Warning"
    assert alerts[0].score == 55
