"""Detection engine maintaining sliding event window and computing ransomware behavior metrics."""
import threading
from collections import deque
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Deque, List, Optional
import psutil

from app.core.config import AppConfig
from app.core.models import EventType, FileEvent, ProcessSnapshot, ThreatEvaluation, ThreatLevel
from app.detectors.process_monitor import ProcessMonitor


class DetectionEngine:
    """Analyzes a sliding window of filesystem and process events to detect ransomware behavioral patterns."""

    def __init__(self, config: AppConfig):
        self.config = config
        self.window_seconds = config.monitoring.sliding_window_seconds
        self.thresholds = config.thresholds
        self.weights = config.threat_weights
        self.bands = config.threat_bands
        self._events: Deque[FileEvent] = deque()
        self._lock = threading.Lock()

    def add_event(self, event: FileEvent) -> ThreatEvaluation:
        """Add an event to the sliding window, prune expired events, and evaluate threat status."""
        with self._lock:
            self._events.append(event)
            self._prune_expired()
            return self._evaluate()

    def _prune_expired(self) -> None:
        """Remove events older than the sliding window threshold."""
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.window_seconds)
        while self._events and self._events[0].timestamp < cutoff:
            self._events.popleft()

    def evaluate_current_window(self) -> ThreatEvaluation:
        """Evaluate the current sliding window without adding a new event."""
        with self._lock:
            self._prune_expired()
            return self._evaluate()

    def _evaluate(self) -> ThreatEvaluation:
        """Compute signals, weighted score, and determine threat level."""
        events_list: List[FileEvent] = list(self._events)
        total_events = len(events_list)

        # 1. Metric: active file operations in window (create, modify, rename)
        active_change_events = [
            e for e in events_list
            if e.event_type in (EventType.CREATE, EventType.MODIFY, EventType.RENAME, EventType.MOVE)
        ]
        files_per_minute = len(active_change_events)

        # 2. Metric: renames and extension changes
        rename_events = [e for e in events_list if e.event_type in (EventType.RENAME, EventType.MOVE)]
        rename_count = len(rename_events)

        extension_change_count = 0
        known_ransomware_exts = {
            ".locked",
            ".crypto",
            ".enc",
            ".crypted",
            ".ransom",
            ".wncry",
            ".locky",
            ".cerber",
            ".stop",
        }

        affected_files_set = set()
        for e in events_list:
            if e.file_path:
                affected_files_set.add(e.file_path)
            if e.old_file_path:
                affected_files_set.add(e.old_file_path)

        for e in rename_events:
            old_ext = Path(e.old_file_path).suffix.lower() if e.old_file_path else ""
            new_ext = Path(e.file_path).suffix.lower()
            if (old_ext and old_ext != new_ext) or (new_ext in known_ransomware_exts):
                extension_change_count += 1

        for e in events_list:
            if e.event_type in (EventType.CREATE, EventType.MODIFY):
                ext = Path(e.file_path).suffix.lower()
                if ext in known_ransomware_exts:
                    extension_change_count += 1

        # 3. Metric: average entropy and count of high-entropy files
        entropies = [
            e.entropy for e in events_list
            if e.entropy is not None and e.event_type != EventType.DELETE
        ]
        avg_entropy = round(sum(entropies) / len(entropies), 4) if entropies else 0.0
        high_entropy_count = sum(1 for ent in entropies if ent >= self.thresholds.entropy_threshold)

        # 4. Metric: CPU spike
        cpu_spike = False
        current_cpu = psutil.cpu_percent(interval=None)
        if current_cpu >= self.thresholds.cpu_spike_threshold:
            cpu_spike = True

        # Suspect process check
        suspect = ProcessMonitor.find_suspect_process()
        unknown_program = False
        if suspect:
            exe_low = (suspect.exe_path or "").lower()
            if "appdata" in exe_low or "temp" in exe_low or "sandbox" in exe_low:
                unknown_program = True

        # Signal triggers based on PRD thresholds
        rapid_encryption = (
            files_per_minute >= self.thresholds.rapid_modifications_threshold
            and (avg_entropy >= self.thresholds.entropy_threshold or high_entropy_count >= 5)
        )
        mass_rename = (
            rename_count >= self.thresholds.mass_renames_threshold
            or extension_change_count >= self.thresholds.extension_changes_threshold
        )
        high_entropy = (
            avg_entropy >= self.thresholds.entropy_threshold
            or high_entropy_count >= 5
        )

        # Compute weighted score: rapid encryption 40, mass rename 30, high entropy 25, CPU spike 15, unknown program 10
        score = 0
        reasons: List[str] = []

        if rapid_encryption:
            score += self.weights.rapid_encryption
            reasons.append(f"Rapid encryption burst ({files_per_minute} mods/min, avg entropy {avg_entropy})")
        if mass_rename:
            score += self.weights.mass_rename
            reasons.append(f"Mass rename/extension change burst ({rename_count} renames, {extension_change_count} ext changes)")
        if high_entropy:
            score += self.weights.high_entropy
            reasons.append(f"High entropy content detected (avg: {avg_entropy}, count >= {self.thresholds.entropy_threshold}: {high_entropy_count})")
        if cpu_spike:
            score += self.weights.cpu_spike
            reasons.append(f"Abnormal CPU spike ({current_cpu}% >= {self.thresholds.cpu_spike_threshold}%)")
        if unknown_program:
            score += self.weights.unknown_program
            reasons.append(f"Suspect process ({suspect.name} PID={suspect.pid}) running from non-standard directory")

        score = min(score, 100)

        # Map to threat level: Normal (0-39), Warning (40-69), Critical (70-100)
        if score >= self.bands.critical_min:
            level = ThreatLevel.CRITICAL
        elif score >= self.bands.warning_min:
            level = ThreatLevel.WARNING
        else:
            level = ThreatLevel.NORMAL

        return ThreatEvaluation(
            threat_score=score,
            threat_level=level,
            rapid_encryption_detected=rapid_encryption,
            mass_rename_detected=mass_rename,
            high_entropy_detected=high_entropy,
            cpu_spike_detected=cpu_spike,
            unknown_program_detected=unknown_program,
            reasons=reasons,
            average_entropy=avg_entropy,
            files_per_minute=files_per_minute,
            rename_count=rename_count,
            extension_change_count=extension_change_count,
            affected_files=list(affected_files_set),
            suspect_process=suspect,
            timestamp=datetime.now(timezone.utc),
        )
