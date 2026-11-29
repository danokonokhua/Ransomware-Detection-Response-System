"""FastAPI REST API endpoints and dashboard server for RDRS."""
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from app.core.config import load_config
from app.core.entropy import calculate_file_entropy
from app.core.system import RDRSSystem
from app.database.connection import get_session_factory
from app.database.repository import DatabaseRepository


class ScanRequest(BaseModel):
    path: str
    sample_size_bytes: Optional[int] = 65536


class SettingsUpdateRequest(BaseModel):
    entropy_threshold: Optional[float] = None
    rapid_modifications_threshold: Optional[int] = None
    mass_renames_threshold: Optional[int] = None
    extension_changes_threshold: Optional[int] = None
    cpu_spike_threshold: Optional[float] = None
    simulation_mode: Optional[bool] = None
    watched_directories: Optional[List[str]] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Only launch background daemons in full server mode
    if os.environ.get("RDRS_ENV") == "server":
        system = RDRSSystem.get_instance()
        system.start()
        try:
            yield
        finally:
            system.stop()
    else:
        yield


app = FastAPI(
    title="RDRS - Ransomware Detection & Response System API",
    version="1.0.0",
    description="Defensive cybersecurity system for real-time ransomware behavior detection and response",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_class=JSONResponse)
def get_health() -> Dict[str, Any]:
    """System health check and runtime status."""
    system = RDRSSystem.get_instance()
    uptime = (datetime.now(timezone.utc) - system.start_time).total_seconds()
    return {
        "status": "healthy",
        "system": system.config.system.name,
        "version": system.config.system.version,
        "simulation_mode": system.config.system.simulation_mode,
        "environment": system.config.system.environment,
        "uptime_seconds": round(uptime, 2),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/status", response_class=JSONResponse)
def get_status() -> Dict[str, Any]:
    """Current threat score, sliding window metrics, suspect process, and monitored directories."""
    system = RDRSSystem.get_instance()
    return system.get_status()


@app.get("/alerts", response_class=JSONResponse)
def get_alerts(limit: int = Query(50, ge=1, le=200)) -> List[Dict[str, Any]]:
    """Retrieve recent alerts."""
    system = RDRSSystem.get_instance()
    session = system.session_factory()
    repo = DatabaseRepository(session)
    try:
        alerts = repo.get_alerts(limit=limit)
        return [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat(),
                "level": a.level,
                "score": a.score,
                "title": a.title,
                "message": a.message,
                "details": a.details,
            }
            for a in alerts
        ]
    finally:
        session.close()


@app.get("/events", response_class=JSONResponse)
def get_events(limit: int = Query(100, ge=1, le=500)) -> List[Dict[str, Any]]:
    """Retrieve recent file system events."""
    system = RDRSSystem.get_instance()
    session = system.session_factory()
    repo = DatabaseRepository(session)
    try:
        events = repo.get_recent_file_events(limit=limit)
        return [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type,
                "file_path": e.file_path,
                "old_file_path": e.old_file_path,
                "file_extension": e.file_extension,
                "entropy": e.entropy,
                "file_size_bytes": e.file_size_bytes,
            }
            for e in events
        ]
    finally:
        session.close()


@app.get("/reports", response_class=JSONResponse)
def get_reports() -> Dict[str, Any]:
    """List recorded incident records and available reports."""
    system = RDRSSystem.get_instance()
    session = system.session_factory()
    repo = DatabaseRepository(session)
    try:
        incidents = repo.get_incidents(limit=50)
        reports_dir = Path("data/reports")
        file_reports = []
        if reports_dir.exists():
            for f in reports_dir.glob("*.*"):
                file_reports.append({
                    "filename": f.name,
                    "size_bytes": f.stat().st_size,
                    "created_at": datetime.fromtimestamp(f.stat().st_ctime).isoformat(),
                })

        return {
            "incidents_count": len(incidents),
            "incidents": [
                {
                    "id": inc.id,
                    "incident_uuid": inc.incident_uuid,
                    "timestamp": inc.timestamp.isoformat(),
                    "threat_score": inc.threat_score,
                    "threat_level": inc.threat_level,
                    "summary": inc.summary,
                    "affected_files_count": inc.affected_files_count,
                    "suspect_name": inc.suspect_name,
                    "suspect_pid": inc.suspect_pid,
                    "quarantine_files_count": inc.quarantine_files_count,
                    "remediation_action": inc.remediation_action,
                }
                for inc in incidents
            ],
            "exported_reports": file_reports,
        }
    finally:
        session.close()


@app.post("/scan", response_class=JSONResponse)
def scan_path(req: ScanRequest) -> Dict[str, Any]:
    """Manually scan a directory or file and compute Shannon entropy."""
    target_path = Path(req.path)
    if not target_path.exists():
        raise HTTPException(status_code=404, detail=f"Target path does not exist: {req.path}")

    results = []
    sample_size = req.sample_size_bytes or 65536

    if target_path.is_file():
        ent = calculate_file_entropy(target_path, sample_size)
        results.append({
            "path": str(target_path.resolve()),
            "entropy": ent,
            "suspicious": ent >= 7.0,
            "size_bytes": target_path.stat().st_size,
        })
    else:
        for f in list(target_path.rglob("*"))[:200]:
            if f.is_file():
                ent = calculate_file_entropy(f, sample_size)
                results.append({
                    "path": str(f.resolve()),
                    "entropy": ent,
                    "suspicious": ent >= 7.0,
                    "size_bytes": f.stat().st_size,
                })

    avg_entropy = round(sum(r["entropy"] for r in results) / len(results), 4) if results else 0.0
    suspicious_count = sum(1 for r in results if r["suspicious"])

    return {
        "scanned_path": str(target_path.resolve()),
        "total_files": len(results),
        "average_entropy": avg_entropy,
        "suspicious_files_count": suspicious_count,
        "files": results,
    }


@app.post("/settings", response_class=JSONResponse)
def update_settings(req: SettingsUpdateRequest) -> Dict[str, Any]:
    """Dynamically update system detection thresholds and monitoring settings."""
    system = RDRSSystem.get_instance()

    if req.entropy_threshold is not None:
        system.config.thresholds.entropy_threshold = req.entropy_threshold
    if req.rapid_modifications_threshold is not None:
        system.config.thresholds.rapid_modifications_threshold = req.rapid_modifications_threshold
    if req.mass_renames_threshold is not None:
        system.config.thresholds.mass_renames_threshold = req.mass_renames_threshold
    if req.extension_changes_threshold is not None:
        system.config.thresholds.extension_changes_threshold = req.extension_changes_threshold
    if req.cpu_spike_threshold is not None:
        system.config.thresholds.cpu_spike_threshold = req.cpu_spike_threshold
    if req.simulation_mode is not None:
        system.config.system.simulation_mode = req.simulation_mode
    if req.watched_directories is not None:
        system.config.monitoring.watched_directories = req.watched_directories

    return {
        "status": "updated",
        "thresholds": system.config.thresholds.model_dump(),
        "simulation_mode": system.config.system.simulation_mode,
        "watched_directories": system.config.monitoring.watched_directories,
    }


@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
def get_dashboard() -> HTMLResponse:
    """Serve the dark-theme SOC Web Dashboard."""
    dashboard_file = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
    if not dashboard_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard index.html not found")
    return HTMLResponse(content=dashboard_file.read_text(encoding="utf-8"))
