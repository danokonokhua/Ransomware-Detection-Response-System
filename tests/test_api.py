"""Unit tests for REST API endpoints and SOC Dashboard."""
from starlette.testclient import TestClient
from app.api.main import app


def test_api_health_endpoint():
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "healthy"
        assert data["system"] == "RDRS"
        assert data["simulation_mode"] is True


def test_api_status_endpoint():
    with TestClient(app) as client:
        r = client.get("/status")
        assert r.status_code == 200
        data = r.json()
        assert "threat_score" in data
        assert "threat_level" in data
        assert "watched_directories" in data


def test_api_alerts_and_events():
    with TestClient(app) as client:
        r_alerts = client.get("/alerts")
        assert r_alerts.status_code == 200
        assert isinstance(r_alerts.json(), list)

        r_events = client.get("/events")
        assert r_events.status_code == 200
        assert isinstance(r_events.json(), list)


def test_api_reports_and_scan():
    with TestClient(app) as client:
        r_rep = client.get("/reports")
        assert r_rep.status_code == 200
        assert "incidents" in r_rep.json()

        r_scan = client.post("/scan", json={"path": "config.yaml"})
        assert r_scan.status_code == 200
        assert r_scan.json()["total_files"] == 1


def test_api_settings_update():
    with TestClient(app) as client:
        r = client.post("/settings", json={"entropy_threshold": 7.3, "simulation_mode": True})
        assert r.status_code == 200
        assert r.json()["thresholds"]["entropy_threshold"] == 7.3
        assert r.json()["simulation_mode"] is True


def test_dashboard_endpoint():
    with TestClient(app) as client:
        r = client.get("/dashboard")
        assert r.status_code == 200
        assert "RDRS | Ransomware Detection & Response" in r.text
