"""Unit tests for DetectionEngine and threat evaluation."""
from datetime import datetime, timezone, timedelta
from app.core.config import AppConfig
from app.core.models import EventType, FileEvent, ThreatLevel
from app.detectors.engine import DetectionEngine


def test_normal_activity_remains_normal():
    cfg = AppConfig()
    engine = DetectionEngine(cfg)

    # 3 normal edits
    for i in range(3):
        ev = FileEvent.create(
            event_type=EventType.MODIFY,
            file_path=f"data/sandbox/file_{i}.txt",
            entropy=4.0,
        )
        res = engine.add_event(ev)

    assert res.threat_level == ThreatLevel.NORMAL
    assert res.threat_score == 0
    assert not res.rapid_encryption_detected
    assert not res.mass_rename_detected


def test_rapid_encryption_detection():
    cfg = AppConfig()
    engine = DetectionEngine(cfg)

    # 16 files modified with high entropy
    res = None
    for i in range(16):
        ev = FileEvent.create(
            event_type=EventType.MODIFY,
            file_path=f"data/sandbox/file_{i}.txt",
            entropy=7.8,
        )
        res = engine.add_event(ev)

    assert res.rapid_encryption_detected is True
    assert res.high_entropy_detected is True
    # 40 (rapid_encryption) + 25 (high_entropy) = 65 -> Warning level
    assert res.threat_score >= 65
    assert res.threat_level in (ThreatLevel.WARNING, ThreatLevel.CRITICAL)


def test_mass_rename_detection():
    cfg = AppConfig()
    engine = DetectionEngine(cfg)

    # 12 renames to .locked
    res = None
    for i in range(12):
        ev = FileEvent.create(
            event_type=EventType.RENAME,
            file_path=f"data/sandbox/file_{i}.locked",
            old_file_path=f"data/sandbox/file_{i}.docx",
            entropy=4.2,
        )
        res = engine.add_event(ev)

    assert res.mass_rename_detected is True
    assert res.threat_score >= 30


def test_sliding_window_prunes_expired_events():
    cfg = AppConfig()
    cfg.monitoring.sliding_window_seconds = 10
    engine = DetectionEngine(cfg)

    old_time = datetime.now(timezone.utc) - timedelta(seconds=20)
    for i in range(10):
        ev = FileEvent.create(
            event_type=EventType.MODIFY,
            file_path=f"data/sandbox/old_{i}.txt",
            entropy=7.9,
            timestamp=old_time,
        )
        engine.add_event(ev)

    # Now add one fresh event
    fresh_ev = FileEvent.create(
        event_type=EventType.MODIFY,
        file_path="data/sandbox/fresh.txt",
        entropy=3.5,
    )
    res = engine.add_event(fresh_ev)

    # The 10 old events should have pruned out, leaving 1 event
    assert res.files_per_minute == 1
    assert res.threat_score == 0
