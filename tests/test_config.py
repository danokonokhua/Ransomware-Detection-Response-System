"""Unit tests for configuration loading."""
from pathlib import Path
from app.core.config import AppConfig, load_config


def test_default_config():
    cfg = AppConfig()
    assert cfg.system.name == "RDRS"
    assert cfg.system.simulation_mode is True
    assert cfg.thresholds.entropy_threshold == 7.0
    assert cfg.threat_weights.rapid_encryption == 40
    assert cfg.threat_weights.mass_rename == 30
    assert cfg.threat_weights.high_entropy == 25


def test_load_config_from_yaml(tmp_path: Path):
    yaml_file = tmp_path / "custom_config.yaml"
    yaml_file.write_text(
        """
system:
  name: "CustomDetector"
  simulation_mode: false
thresholds:
  entropy_threshold: 6.8
  rapid_modifications_threshold: 25
threat_weights:
  rapid_encryption: 50
"""
    )
    loaded = load_config(yaml_file)
    assert loaded.system.name == "CustomDetector"
    assert loaded.system.simulation_mode is False
    assert loaded.thresholds.entropy_threshold == 6.8
    assert loaded.thresholds.rapid_modifications_threshold == 25
    assert loaded.threat_weights.rapid_encryption == 50
