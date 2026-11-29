"""SQLAlchemy database tables for RDRS."""
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class FileEventModel(Base):
    __tablename__ = "file_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_type = Column(String(32), nullable=False, index=True)
    file_path = Column(Text, nullable=False)
    old_file_path = Column(Text, nullable=True)
    file_extension = Column(String(32), nullable=True, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    entropy = Column(Float, nullable=True)
    file_size_bytes = Column(Integer, nullable=True)


class ProcessSnapshotModel(Base):
    __tablename__ = "process_snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    pid = Column(Integer, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    cpu_percent = Column(Float, default=0.0)
    memory_mb = Column(Float, default=0.0)
    disk_write_bytes = Column(Integer, default=0)
    exe_path = Column(Text, nullable=True)
    parent_pid = Column(Integer, nullable=True)
    username = Column(String(128), nullable=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)


class ThreatScoreModel(Base):
    __tablename__ = "threat_scores"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    threat_score = Column(Integer, nullable=False)
    threat_level = Column(String(32), nullable=False)
    rapid_encryption = Column(Boolean, default=False)
    mass_rename = Column(Boolean, default=False)
    high_entropy = Column(Boolean, default=False)
    cpu_spike = Column(Boolean, default=False)
    unknown_program = Column(Boolean, default=False)
    reasons = Column(Text, nullable=True)
    average_entropy = Column(Float, default=0.0)
    files_per_minute = Column(Integer, default=0)
    rename_count = Column(Integer, default=0)


class AlertModel(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    level = Column(String(32), nullable=False, index=True)
    score = Column(Integer, nullable=False)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    details = Column(Text, nullable=True)


class IncidentModel(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_uuid = Column(String(64), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    threat_score = Column(Integer, nullable=False)
    threat_level = Column(String(32), nullable=False)
    summary = Column(Text, nullable=False)
    affected_files_count = Column(Integer, default=0)
    affected_files_json = Column(Text, nullable=False)
    suspect_pid = Column(Integer, nullable=True)
    suspect_name = Column(String(255), nullable=True)
    suspect_exe = Column(Text, nullable=True)
    quarantine_files_count = Column(Integer, default=0)
    remediation_action = Column(String(255), default="Simulated Quarantine")
    resolved = Column(Boolean, default=False)
