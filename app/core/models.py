"""Domain data models and enums used across RDRS."""
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import List, Optional
from pydantic import BaseModel, Field


class EventType(str, Enum):
    CREATE = "create"
    MODIFY = "modify"
    DELETE = "delete"
    RENAME = "rename"
    MOVE = "move"


class ThreatLevel(str, Enum):
    NORMAL = "Normal"
    WARNING = "Warning"
    CRITICAL = "Critical"


class FileEvent(BaseModel):
    id: Optional[int] = None
    event_type: EventType
    file_path: str
    old_file_path: Optional[str] = None
    file_extension: str = ""
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    entropy: Optional[float] = None
    file_size_bytes: Optional[int] = None

    @classmethod
    def create(
        cls,
        event_type: EventType,
        file_path: str,
        old_file_path: Optional[str] = None,
        entropy: Optional[float] = None,
        timestamp: Optional[datetime] = None,
    ) -> "FileEvent":
        p = Path(file_path)
        ext = p.suffix.lower()
        size = None
        if p.exists() and p.is_file():
            try:
                size = p.stat().st_size
            except OSError:
                pass

        return cls(
            event_type=event_type,
            file_path=str(p.resolve() if p.is_absolute() else p),
            old_file_path=old_file_path,
            file_extension=ext,
            timestamp=timestamp or datetime.now(timezone.utc),
            entropy=entropy,
            file_size_bytes=size,
        )


class ProcessSnapshot(BaseModel):
    id: Optional[int] = None
    pid: int
    name: str
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    disk_write_bytes: int = 0
    exe_path: Optional[str] = None
    parent_pid: Optional[int] = None
    username: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ThreatEvaluation(BaseModel):
    threat_score: int  # 0 to 100
    threat_level: ThreatLevel
    rapid_encryption_detected: bool = False
    mass_rename_detected: bool = False
    high_entropy_detected: bool = False
    cpu_spike_detected: bool = False
    unknown_program_detected: bool = False
    reasons: List[str] = Field(default_factory=list)
    average_entropy: float = 0.0
    files_per_minute: int = 0
    rename_count: int = 0
    extension_change_count: int = 0
    affected_files: List[str] = Field(default_factory=list)
    suspect_process: Optional[ProcessSnapshot] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class AlertRecord(BaseModel):
    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    level: ThreatLevel
    score: int
    title: str
    message: str
    details: Optional[str] = None


class IncidentRecord(BaseModel):
    id: Optional[int] = None
    incident_uuid: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    threat_score: int
    threat_level: ThreatLevel
    summary: str
    affected_files_count: int
    affected_files: List[str] = Field(default_factory=list)
    suspect_pid: Optional[int] = None
    suspect_name: Optional[str] = None
    suspect_exe: Optional[str] = None
    quarantine_files_count: int = 0
    remediation_action: str = "Simulated Quarantine & Evidence Preservation"
    resolved: bool = False
