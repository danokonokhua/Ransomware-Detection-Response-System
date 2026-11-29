"""End-to-end integration test executing the Section 15 simulated attack scenario."""
import os
import shutil
from pathlib import Path
from app.core.config import AppConfig
from app.core.entropy import calculate_file_entropy
from app.core.models import EventType, FileEvent, ThreatLevel
from app.database.connection import get_session_factory, init_db
from app.database.repository import DatabaseRepository
from app.detectors.engine import DetectionEngine
from app.detectors.response import IncidentResponder


def test_section_15_simulated_attack_pipeline(tmp_path: Path):
    # Setup test sandbox, quarantine, and database
    sandbox_dir = tmp_path / "sandbox"
    quarantine_dir = tmp_path / "quarantine"
    db_file = tmp_path / "test_sim.db"

    sandbox_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    config = AppConfig()
    config.monitoring.watched_directories = [str(sandbox_dir)]
    config.monitoring.quarantine_directory = str(quarantine_dir)
    config.monitoring.database_url = f"sqlite:///{db_file}"

    init_db(config.monitoring.database_url)
    session_factory = get_session_factory(config.monitoring.database_url)
    engine = DetectionEngine(config)
    responder = IncidentResponder(config)

    # 1. Step 1: Create 50 normal files
    normal_files = []
    for i in range(50):
        f = sandbox_dir / f"file_{i}.txt"
        f.write_text(f"This is normal document {i} with ordinary predictable human readable content.")
        normal_files.append(f)

    # Initial normal activity check (low entropy, normal score)
    sample_entropy = calculate_file_entropy(normal_files[0])
    normal_ev = FileEvent.create(
        event_type=EventType.MODIFY,
        file_path=str(normal_files[0]),
        entropy=sample_entropy,
    )
    initial_eval = engine.add_event(normal_ev)
    assert initial_eval.threat_level == ThreatLevel.NORMAL
    assert initial_eval.threat_score == 0

    # 2. Step 2: Simulate attack - overwrite with 20000 random bytes + rename to .locked
    last_eval = None
    for f in list(sandbox_dir.glob("*.txt")):
        f.write_bytes(os.urandom(20000))
        entropy = calculate_file_entropy(f)
        locked_path = f.with_suffix(".locked")
        f.rename(locked_path)

        # Emit rename event
        rename_ev = FileEvent.create(
            event_type=EventType.RENAME,
            file_path=str(locked_path),
            old_file_path=str(f),
            entropy=entropy,
        )
        last_eval = engine.add_event(rename_ev)

    # Assert Detection Engine results
    assert last_eval is not None
    assert last_eval.threat_score >= 70, f"Expected threat score >= 70, got {last_eval.threat_score}"
    assert last_eval.threat_level == ThreatLevel.CRITICAL
    assert last_eval.rapid_encryption_detected is True
    assert last_eval.mass_rename_detected is True
    assert last_eval.high_entropy_detected is True
    assert last_eval.average_entropy >= 7.8

    # 3. Step 3: Trigger Incident Response
    incident = responder.respond(last_eval)
    assert incident is not None, "Incident record was not generated"
    assert incident.threat_level == ThreatLevel.CRITICAL
    assert incident.threat_score == last_eval.threat_score
    assert incident.quarantine_files_count > 0

    # 4. Step 4: Verify Quarantine & Evidence Preservation
    incident_quarantine_dir = quarantine_dir / incident.incident_uuid
    assert incident_quarantine_dir.exists(), "Quarantine directory not created"
    quarantined_files = list(incident_quarantine_dir.glob("*"))
    assert len(quarantined_files) == incident.quarantine_files_count

    # 5. Step 5: Verify Original Files are completely untouched
    for i in range(50):
        locked_f = sandbox_dir / f"file_{i}.locked"
        assert locked_f.exists(), f"Original file {locked_f} was removed or modified by responder!"

    # 6. Step 6: Verify Database Records
    session = session_factory()
    repo = DatabaseRepository(session)
    db_incidents = repo.get_incidents(10)
    db_alerts = repo.get_alerts(10)
    session.close()

    assert len(db_incidents) >= 1
    assert db_incidents[0].incident_uuid == incident.incident_uuid
    assert len(db_alerts) >= 1
    assert db_alerts[0].level == "Critical"
