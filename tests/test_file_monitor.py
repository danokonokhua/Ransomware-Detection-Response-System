"""Unit tests for FileMonitor and watchdog event handling."""
import time
from pathlib import Path
from watchdog.events import FileCreatedEvent, FileDeletedEvent, FileModifiedEvent, FileMovedEvent
from app.detectors.file_monitor import FileMonitor, RDRSEventHandler
from app.core.models import EventType, FileEvent


def test_event_handler_dispatches_events(tmp_path: Path):
    events = []
    handler = RDRSEventHandler(callback=lambda ev: events.append(ev))

    test_file = tmp_path / "test_doc.txt"
    test_file.write_text("Hello world")
    moved_file = tmp_path / "test_doc.locked"

    # Test on_created
    handler.on_created(FileCreatedEvent(str(test_file)))
    # Test on_modified
    handler.on_modified(FileModifiedEvent(str(test_file)))
    # Test on_moved
    handler.on_moved(FileMovedEvent(str(test_file), str(moved_file)))
    # Test on_deleted
    handler.on_deleted(FileDeletedEvent(str(moved_file)))

    assert len(events) == 4
    types = [e.event_type for e in events]
    assert types == [EventType.CREATE, EventType.MODIFY, EventType.RENAME, EventType.DELETE]
    assert handler.event_count == 4


def test_event_handler_ignores_temp_and_db_files(tmp_path: Path):
    events = []
    handler = RDRSEventHandler(callback=lambda ev: events.append(ev))

    handler.on_created(FileCreatedEvent(str(tmp_path / "test.tmp")))
    handler.on_modified(FileModifiedEvent(str(tmp_path / "rdrs.db")))
    handler.on_deleted(FileDeletedEvent(str(tmp_path / "~backup.doc")))

    assert len(events) == 0
    assert handler.event_count == 0


def test_file_monitor_lifecycle(tmp_path: Path):
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    monitor = FileMonitor(watched_directories=[str(watch_dir)])

    assert not monitor._is_running
    monitor.start()
    assert monitor._is_running

    # Second start is idempotent
    monitor.start()

    time.sleep(0.5)
    monitor.stop()
    assert not monitor._is_running

    # Second stop is idempotent
    monitor.stop()
