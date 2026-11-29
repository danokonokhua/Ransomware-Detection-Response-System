"""Unified RDRS system coordinator integrating monitoring, detection, database, and response."""
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
import psutil

from app.core.config import AppConfig, load_config
from app.core.logger import setup_logging, system_log
from app.core.models import FileEvent, ProcessSnapshot, ThreatEvaluation, ThreatLevel
from app.database.connection import get_session_factory, init_db
from app.database.repository import DatabaseRepository
from app.detectors.engine import DetectionEngine
from app.detectors.file_monitor import FileMonitor
from app.detectors.process_monitor import ProcessMonitor
from app.detectors.response import IncidentResponder


class RDRSSystem:
    _instance: Optional["RDRSSystem"] = None

    def __init__(self, config: Optional[AppConfig] = None):
        self.config = config or load_config()
        self.start_time = datetime.now(timezone.utc)
        setup_logging(self.config.logging)
        init_db(self.config.monitoring.database_url)

        self.session_factory = get_session_factory(self.config.monitoring.database_url)
        self.engine = DetectionEngine(self.config)
        self.responder = IncidentResponder(self.config)

        self.file_monitor = FileMonitor(
            watched_directories=self.config.monitoring.watched_directories,
            callback=self._handle_file_event,
            entropy_sample_size=self.config.monitoring.entropy_sample_size_bytes,
        )

        self.process_monitor = ProcessMonitor(
            poll_interval=self.config.monitoring.process_poll_interval_seconds,
            snapshot_callback=self._handle_process_snapshots,
        )

        self.latest_evaluation: Optional[ThreatEvaluation] = None
        self._lock = threading.Lock()

    @classmethod
    def get_instance(cls, config: Optional[AppConfig] = None) -> "RDRSSystem":
        if cls._instance is None:
            cls._instance = RDRSSystem(config)
        return cls._instance

    def _handle_file_event(self, event: FileEvent) -> None:
        """Process incoming file event: store in DB, evaluate threat, trigger response."""
        session = self.session_factory()
        repo = DatabaseRepository(session)
        try:
            repo.add_file_event(event)
        finally:
            session.close()

        evaluation = self.engine.add_event(event)
        with self._lock:
            self.latest_evaluation = evaluation

        # If threat level is warning or critical, trigger response
        if evaluation.threat_level != ThreatLevel.NORMAL:
            self.responder.respond(evaluation)

    def _handle_process_snapshots(self, snapshots: List[ProcessSnapshot]) -> None:
        """Store periodic process snapshots into database."""
        if not snapshots:
            return
        session = self.session_factory()
        repo = DatabaseRepository(session)
        try:
            # Store top active snapshots
            repo.add_process_snapshots_bulk(snapshots[:15])
        finally:
            session.close()

    def get_status(self) -> dict:
        """Return the current threat score, active window metrics, suspect process, and monitored paths."""
        with self._lock:
            eval_data = self.latest_evaluation or self.engine.evaluate_current_window()

        cpu_now = psutil.cpu_percent(interval=None)

        return {
            "threat_score": eval_data.threat_score,
            "threat_level": eval_data.threat_level.value,
            "files_per_minute": eval_data.files_per_minute,
            "rename_count": eval_data.rename_count,
            "extension_change_count": eval_data.extension_change_count,
            "average_entropy": eval_data.average_entropy,
            "reasons": eval_data.reasons,
            "suspect_process": eval_data.suspect_process.model_dump() if eval_data.suspect_process else None,
            "watched_directories": self.config.monitoring.watched_directories,
            "cpu_percent": cpu_now,
            "total_events": self.file_monitor.event_count,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def start(self) -> None:
        """Start all subsystem background monitors."""
        system_log.info("Starting RDRS System services...")
        self.file_monitor.start()
        self.process_monitor.start()

    def stop(self) -> None:
        """Stop all subsystem background monitors."""
        system_log.info("Stopping RDRS System services...")
        self.file_monitor.stop()
        self.process_monitor.stop()
