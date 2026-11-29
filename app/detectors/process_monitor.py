"""Process monitoring and suspicious process identification using psutil."""
import threading
import time
from datetime import datetime, timezone
from typing import Callable, List, Optional
import psutil

from app.core.logger import system_log, events_log
from app.core.models import ProcessSnapshot


class ProcessMonitor:
    """Collects system process snapshots and identifies suspect processes."""

    def __init__(
        self,
        poll_interval: float = 2.0,
        snapshot_callback: Optional[Callable[[List[ProcessSnapshot]], None]] = None,
    ):
        self.poll_interval = poll_interval
        self.snapshot_callback = snapshot_callback
        self._running = False
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def capture_snapshot() -> List[ProcessSnapshot]:
        """Take a snapshot of running processes, handling access denied gracefully."""
        snapshots = []
        now = datetime.now(timezone.utc)

        for proc in psutil.process_iter(
            attrs=["pid", "name", "cpu_percent", "memory_info", "io_counters", "exe", "ppid", "username"]
        ):
            try:
                info = proc.info
                mem_mb = 0.0
                if info.get("memory_info"):
                    mem_mb = round(info["memory_info"].rss / (1024 * 1024), 2)

                disk_writes = 0
                if info.get("io_counters"):
                    disk_writes = info["io_counters"].write_bytes

                snapshot = ProcessSnapshot(
                    pid=info["pid"],
                    name=info["name"] or "unknown",
                    cpu_percent=info["cpu_percent"] or 0.0,
                    memory_mb=mem_mb,
                    disk_write_bytes=disk_writes,
                    exe_path=info["exe"],
                    parent_pid=info["ppid"],
                    username=info["username"],
                    timestamp=now,
                )
                snapshots.append(snapshot)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                continue

        return snapshots

    @staticmethod
    def find_suspect_process() -> Optional[ProcessSnapshot]:
        """
        Identify the most likely suspect process by ranking processes with high disk write activity
        and CPU usage, excluding system background processes.
        """
        system_whitelist = {
            "system",
            "system idle process",
            "registry",
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "svchost.exe",
            "explorer.exe",
        }

        candidates: List[ProcessSnapshot] = []
        snapshots = ProcessMonitor.capture_snapshot()

        for s in snapshots:
            name_lower = s.name.lower()
            if name_lower in system_whitelist:
                continue
            candidates.append(s)

        if not candidates:
            return None

        # Sort primarily by disk_write_bytes, then CPU usage
        candidates.sort(key=lambda p: (p.disk_write_bytes, p.cpu_percent), reverse=True)
        return candidates[0] if candidates else None

    def _run_loop(self) -> None:
        while self._running:
            try:
                snapshots = self.capture_snapshot()
                if self.snapshot_callback:
                    self.snapshot_callback(snapshots)
            except Exception as e:
                system_log.error(f"Error in process monitor loop: {e}")
            time.sleep(self.poll_interval)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        system_log.info("ProcessMonitor background thread started.")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        if self._thread:
            self._thread.join(timeout=3.0)
        system_log.info("ProcessMonitor background thread stopped.")
