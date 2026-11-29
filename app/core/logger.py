"""Logging setup using Loguru with rotating log files for system, events, alerts, errors, and audit."""
import sys
from pathlib import Path
from loguru import logger
from app.core.config import LoggingConfig


_INITIALIZED = False


def setup_logging(config: LoggingConfig) -> None:
    """Configure loguru with separate rotating sinks for system, events, alerts, errors, and audit logs."""
    global _INITIALIZED
    if _INITIALIZED:
        return

    log_dir = Path(config.directory)
    log_dir.mkdir(parents=True, exist_ok=True)

    # Remove default handlers
    logger.remove()

    log_format = (
        "<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | "
        "<level>{level: <8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - "
        "<level>{message}</level>"
    )

    # Console sink (System and General info)
    logger.add(
        sys.stdout,
        level=config.level,
        format=log_format,
        colorize=True,
    )

    # 1. System log
    logger.add(
        log_dir / "system.log",
        rotation=config.rotation,
        retention=config.retention,
        level=config.level,
        filter=lambda record: record["extra"].get("channel") in (None, "system"),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {name}:{function}:{line} - {message}",
        enqueue=True,
    )

    # 2. Events log (File system and process events)
    logger.add(
        log_dir / "events.log",
        rotation=config.rotation,
        retention=config.retention,
        level="INFO",
        filter=lambda record: record["extra"].get("channel") == "events",
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {message}",
        enqueue=True,
    )

    # 3. Alerts log (Threat alerts & warnings)
    logger.add(
        log_dir / "alerts.log",
        rotation=config.rotation,
        retention=config.retention,
        level="WARNING",
        filter=lambda record: record["extra"].get("channel") == "alerts",
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {message}",
        enqueue=True,
    )

    # 4. Errors log (System errors & exceptions)
    logger.add(
        log_dir / "errors.log",
        rotation=config.rotation,
        retention=config.retention,
        level="ERROR",
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {name}:{function}:{line} - {message}\n{exception}",
        enqueue=True,
    )

    # 5. Audit log (Security actions, incident creation, quarantine actions)
    logger.add(
        log_dir / "audit.log",
        rotation=config.rotation,
        retention=config.retention,
        level="INFO",
        filter=lambda record: record["extra"].get("channel") == "audit",
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | [AUDIT] {message}",
        enqueue=True,
    )

    _INITIALIZED = True


# Specialized loggers with preset channels
system_log = logger.bind(channel="system")
events_log = logger.bind(channel="events")
alerts_log = logger.bind(channel="alerts")
audit_log = logger.bind(channel="audit")
