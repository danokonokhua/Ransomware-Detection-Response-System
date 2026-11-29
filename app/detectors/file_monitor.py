"""Real-time file monitoring using watchdog."""
import threading
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional
from watchdog.events import (
    FileSystemEvent,
    FileSystemEventHandler,
    FileCreatedEvent,
    FileModifiedEvent,
    FileDeletedEvent,
    FileMovedEvent,
)
from watchdog.observers import Observer

from app.core.entropy import calculate_file_entropy
from app.core.logger import events_log, system_log
from app.core.models import EventType, FileEvent


class RDRSEventHandler(FileSystemEventHandler):
    """Handles raw watchdog file events and converts them into RDRS FileEvent objects."""

    def __init__(
        self,
        callback: Optional[Callable[[FileEvent], None]] = None,
        entropy_sample_size: int = 65536,
        ignore_extensions: Optional[List[str]] = None,
    ):
        super().__init__()
        self.callback = callback
        self.entropy_sample_size = entropy_sample_size
        self.ignore_extensions = set(
            ext.lower()
            for ext in (
                ignore_extensions
                or [
                    ".tmp",
                    ".temp",
                    ".crswap",
                    ".swp",
                    ".db",
                    ".db-journal",
                    ".log",
                ]
            )
        )
        self._event_count = 0
        self._lock = threading.Lock()

    @property
    def event_count(self) -> int:
        with self._lock:
            return self._event_count

    def _should_ignore(self, path_str: str) -> bool:
        p = Path(path_str)
        name = p.name.lower()
        suffix = p.suffix.lower()

        if suffix in self.ignore_extensions or name.endswith("-journal"):
            return True
        if name.startswith("~") or (name.startswith(".") and not name.startswith(".locked")):
            return True
        return False

    def _dispatch_event(self, event: FileEvent) -> None:
        with self._lock:
            self._event_count += 1
            current_count = self._event_count

        events_log.info(
            f"[{event.event_type.value.upper()}] {event.file_path} "
            f"(Ext: {event.file_extension}, Entropy: {event.entropy if event.entropy is not None else 'N/A'}) "
            f"- Total: {current_count}"
        )

        if self.callback:
            try:
                self.callback(event)
            except Exception as e:
                events_log.error(f"Error in event callback: {e}")

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        entropy = calculate_file_entropy(event.src_path, self.entropy_sample_size)
        file_event = FileEvent.create(
            event_type=EventType.CREATE,
            file_path=event.src_path,
            entropy=entropy,
        )
        self._dispatch_event(file_event)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        entropy = calculate_file_entropy(event.src_path, self.entropy_sample_size)
        file_event = FileEvent.create(
            event_type=EventType.MODIFY,
            file_path=event.src_path,
            entropy=entropy,
        )
        self._dispatch_event(file_event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        file_event = FileEvent.create(
            event_type=EventType.DELETE,
            file_path=event.src_path,
            entropy=0.0,
        )
        self._dispatch_event(file_event)

    def on_moved(self, event: FileMovedEvent) -> None:
        if event.is_directory or self._should_ignore(event.dest_path):
            return
        entropy = calculate_file_entropy(event.dest_path, self.entropy_sample_size)
        file_event = FileEvent.create(
            event_type=EventType.RENAME,
            file_path=event.dest_path,
            old_file_path=event.src_path,
            entropy=entropy,
        )
        self._dispatch_event(file_event)


class FileMonitor:
    """Manages the watchdog observer across watched directories."""

    def __init__(
        self,
        watched_directories: List[str],
        callback: Optional[Callable[[FileEvent], None]] = None,
        entropy_sample_size: int = 65536,
    ):
        self.watched_directories = watched_directories
        self.handler = RDRSEventHandler(
            callback=callback,
            entropy_sample_size=entropy_sample_size,
        )
        self.observer = Observer()
        self.observer.daemon = True
        self._is_running = False

    @property
    def event_count(self) -> int:
        return self.handler.event_count

    def start(self) -> None:
        """Start monitoring configured directories."""
        if self._is_running:
            return

        for directory in self.watched_directories:
            p = Path(directory)
            p.mkdir(parents=True, exist_ok=True)
            self.observer.schedule(self.handler, path=str(p.resolve()), recursive=True)
            system_log.info(f"FileMonitor started watching: {p.resolve()}")

        self.observer.start()
        self._is_running = True

    def stop(self) -> None:
        """Stop file monitoring."""
        if not self._is_running:
            return
        self.observer.stop()
        self.observer.join(timeout=3.0)
        self._is_running = False
        system_log.info("FileMonitor stopped.")
