"""Configuration loader for RDRS using PyYAML and Pydantic."""
from pathlib import Path
from typing import List, Optional
import yaml
from pydantic import BaseModel, Field


class SystemConfig(BaseModel):
    name: str = "RDRS"
    version: str = "1.0.0"
    simulation_mode: bool = True
    environment: str = "development"


class MonitoringConfig(BaseModel):
    watched_directories: List[str] = Field(default_factory=lambda: ["data/sandbox"])
    quarantine_directory: str = "data/quarantine"
    database_url: str = "sqlite:///data/rdrs.db"
    entropy_sample_size_bytes: int = 65536
    sliding_window_seconds: int = 60
    process_poll_interval_seconds: float = 2.0


class ThresholdsConfig(BaseModel):
    entropy_threshold: float = 7.0
    rapid_modifications_threshold: int = 15
    mass_renames_threshold: int = 10
    extension_changes_threshold: int = 10
    cpu_spike_threshold: float = 70.0


class ThreatWeightsConfig(BaseModel):
    rapid_encryption: int = 40
    mass_rename: int = 30
    high_entropy: int = 25
    cpu_spike: int = 15
    unknown_program: int = 10


class ThreatBandsConfig(BaseModel):
    normal_max: int = 39
    warning_min: int = 40
    warning_max: int = 69
    critical_min: int = 70


class LoggingConfig(BaseModel):
    directory: str = "logs"
    rotation: str = "10 MB"
    retention: str = "14 days"
    level: str = "INFO"


class ApiConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8000


class AppConfig(BaseModel):
    system: SystemConfig = Field(default_factory=SystemConfig)
    monitoring: MonitoringConfig = Field(default_factory=MonitoringConfig)
    thresholds: ThresholdsConfig = Field(default_factory=ThresholdsConfig)
    threat_weights: ThreatWeightsConfig = Field(default_factory=ThreatWeightsConfig)
    threat_bands: ThreatBandsConfig = Field(default_factory=ThreatBandsConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)


def load_config(config_path: Optional[str | Path] = None) -> AppConfig:
    """Load configuration from a YAML file, falling back to default values."""
    if config_path is None:
        candidates = [
            Path("config.yaml"),
            Path(__file__).resolve().parent.parent.parent / "config.yaml",
        ]
        for candidate in candidates:
            if candidate.exists():
                config_path = candidate
                break

    if config_path and Path(config_path).exists():
        with open(config_path, "r", encoding="utf-8") as f:
            raw_data = yaml.safe_load(f) or {}
            return AppConfig(**raw_data)

    return AppConfig()
