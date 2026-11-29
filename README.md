# Ransomware Detection & Response System (RDRS)

[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![Test Coverage](https://img.shields.io/badge/coverage-90%25-brightgreen.svg)](https://github.com/)
[![License](https://img.shields.io/badge/classification-Defensive%20Security-red.svg)](https://github.com/)
[![Mode](https://img.shields.io/badge/simulation%20mode-ENABLED-orange.svg)](https://github.com/)

A real-time defensive cybersecurity application that monitors file-system and process activity to detect ransomware-like behavior, computes a transparent 0–100 threat score, alerts security teams, and preserves forensic evidence in quarantine.

---

## 1. System Architecture & Component Diagram

```
+--------------------------------------------------------------------------+
|                               RDRS Engine                                |
+--------------------------------------------------------------------------+
                                     |
    +--------------------------------+-------------------------------+
    |                                                                |
    v                                                                v
[ Real-Time File Monitor ]                                [ Process Monitor ]
(watchdog observer on Win32)                              (psutil telemetry)
    |                                                                |
    | (CREATE, MODIFY, RENAME, DELETE)                               | (CPU, Memory, Disk I/O)
    +--------------------------------+-------------------------------+
                                     |
                                     v
                        [ Event Normalizer & Entropy ]
                        (Shannon Entropy: 0.0 - 8.0)
                                     |
                                     v
                          [ Sliding Time Window ]
                         (Default: 60s ring buffer)
                                     |
                                     v
                           [ Detection Engine ]
             +-----------------------+-----------------------+
             | Rapid Encryption (40) | Mass Rename (30)      |
             | High Entropy (25)     | CPU Spike (15)        |
             | Unknown Program (10)  | Capped at 100         |
             +-----------------------+-----------------------+
                                     |
                                     v
                         [ Threat Scoring Bands ]
         Normal: 0-39    |    Warning: 40-69    |    Critical: 70-100
                                     |
                 +-------------------+-------------------+
                 |                                       |
                 v                                       v
         [ Alert Dispatch ]                    [ Incident Response ]
   (Rotating logs: alerts, audit)       (Evidence copied to quarantine,
                                         suspect process logged in SIMULATION)
                 |                                       |
                 +-------------------+-------------------+
                                     |
                                     v
                      [ SQLite Database Storage ]
                 (Events, Snapshots, Scores, Incidents)
                                     |
            +------------------------+------------------------+
            |                                                 |
            v                                                 v
    [ REST API (FastAPI) ]                       [ SOC Dashboard (Dark Theme) ]
    GET /health, /status, /alerts,               Live gauges, event stream,
    /events, /reports, POST /scan                entropy vs CPU Chart.js telemetry
```

---

## 2. Directory Structure

```
rdrs/
  app/
    core/             # Configuration, rotating loggers, Shannon entropy, domain models, coordinator
      config.py       # Pydantic v2 YAML configuration loader
      logger.py       # Loguru multi-sink rotating logs (system, events, alerts, errors, audit)
      entropy.py      # Shannon entropy [0.0 - 8.0] and 64KB sampled file analyzer
      models.py       # Domain schemas (FileEvent, ProcessSnapshot, ThreatEvaluation, Incidents)
      system.py       # Unified system runner integrating monitoring, engine, responder, and DB
    detectors/        # Behavioral detection logic
      file_monitor.py # Watchdog filesystem observer dispatching normalized file events
      process_monitor.py # psutil telemetry and suspect process attribution
      engine.py       # 60s sliding window, behavioral rule engine, and 0-100 threat scoring
      response.py     # Incident responder, safe quarantine copy, and simulation mode mitigation
    database/         # Persistence layer
      models.py       # SQLAlchemy ORM schemas
      connection.py   # Connection pooling and WAL pragma configuration
      repository.py   # Data access queries for events, alerts, scores, and incidents
    api/              # REST API
      main.py         # FastAPI endpoints and dashboard routing
    dashboard/        # Security Operations Center Web UI
      index.html      # Responsive dark-theme dashboard with Chart.js and Bootstrap 5
    reports/          # Forensic Incident Reporting
      generator.py    # Multi-format report builder (JSON, CSV, HTML, PDF via ReportLab)
    main.py           # CLI entry point supporting --watch and --api
  data/
    sandbox/          # Dedicated safe testing folder for simulated burst attacks
    quarantine/       # Preserved evidence repository (original files untouched)
    reports/          # Exported incident reports
    rdrs.db           # SQLite persistent storage
  logs/               # Rotating log sinks
    system.log        # Core service messages
    events.log        # Normalized filesystem event telemetry
    alerts.log        # Warning and Critical alert records
    errors.log        # Exception tracking
    audit.log         # Security actions and simulated mitigations
  tests/              # Test suite (29 tests, 90% code coverage)
  config.yaml         # Central configurable thresholds, weights, and bands
  requirements.txt    # Frozen dependency specifications
  Dockerfile          # Container image definition
  docker-compose.yml  # Multi-volume Docker orchestration
  simulate_attack.py  # Section 15 safe harmless attack trigger script
  README.md           # Documentation and architectural write-up
```

---

## 3. Quick Start & Setup

### Prerequisites
- Python 3.12+
- Git

### Installation
```bash
# 1. Clone repository and navigate to folder
git clone https://github.com/your-username/rdrs.git
cd rdrs

# 2. Create isolated virtual environment
python -m venv .venv

# 3. Activate virtual environment
# Windows (PowerShell):
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt
```

---

## 4. Running the System

### Option A: Launch Full System with Web Dashboard and REST API
```bash
python -m app.main --api
```
- Web Dashboard: Open [http://127.0.0.1:8000/dashboard](http://127.0.0.1:8000/dashboard) in your browser.
- Interactive API Docs (Swagger): Open [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

### Option B: Run Headless Terminal Monitor
```bash
python -m app.main --watch data/sandbox
```

---

## 5. Safe Testing with Simulated Attack (Section 15)

> [!IMPORTANT]
> **Defensive Security Notice**: RDRS is designed strictly for defensive and educational use. It must never be tested with real malware. The included simulator operates exclusively within `data/sandbox/` and uses benign throwaway files.

1. Ensure RDRS is running (either via `python -m app.main --api` or in another terminal).
2. Run the harmless simulated attack script:
```bash
python simulate_attack.py
```
What happens during the test:
- 50 harmless baseline `.txt` files are written to `data/sandbox/`.
- The simulator overwrites them with 20 KB of high-entropy random bytes and renames them to `.locked`.
- The **RDRS File Monitor** captures the burst and calculates the entropy (7.98+).
- The **Detection Engine** computes the signals: Rapid Encryption (40) + Mass Rename (30) + High Entropy (25) = **95 / 100 (Critical)**.
- The **Incident Responder**:
  - Creates a critical alert in `logs/alerts.log`.
  - Preserves evidence by copying the `.locked` files into `data/quarantine/INC-...`.
  - Leaves the original files completely untouched in `data/sandbox/`.
  - Logs simulated process mitigation in `logs/audit.log` (Simulation Mode: no process is terminated).
  - Updates the live dashboard in real time.

---

## 6. REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | System health, uptime, version, and simulation status. |
| `GET` | `/status` | Current threat score (0-100), level, metrics, and suspect process. |
| `GET` | `/alerts` | Historical alert records with severity and reasons. |
| `GET` | `/events` | Real-time file system events (type, path, entropy, timestamp). |
| `GET` | `/reports` | List of incidents and exported JSON/CSV/HTML/PDF reports. |
| `POST` | `/scan` | On-demand directory or file entropy scan. |
| `POST` | `/settings` | Update thresholds or toggle simulation mode at runtime. |
| `GET` | `/dashboard` | Interactive SOC operations dark-theme web interface. |

---

## 7. Automated Testing & Verification

Run the test suite with code coverage:
```bash
pytest --cov=app --cov-report=term-missing
```

Test suite results:
- **29 passing tests** spanning unit, database, engine, file monitor, report generation, and end-to-end integration.
- **90% code coverage** across all modules.

---

## 8. Docker Deployment (Phase 10)

RDRS can be launched in a containerized environment with zero manual setup:

```bash
# Build and start container with Docker Compose
docker compose up -d

# Inspect running container
docker ps

# Stream logs
docker compose logs -f

# Access dashboard at http://localhost:8000/dashboard
```

---

## 9. Architectural Write-Up & Engineering Reflection

### 9.1 Design Choices: Rules-Based Scoring vs. Machine Learning
Modern ransomware executes rapid, automated mass encryption that exhibits distinct behavioral invariants:
1. **Entropy Spike**: Encryption turns structured file formats into uniform, high-entropy distributions (typically $\ge 7.5$ bits/byte).
2. **High Temporal Frequency**: Mass file modification within seconds.
3. **Mass Renaming / Extension Switching**: Appending arbitrary extensions (`.locked`, `.crypto`) to signify ransom demands.

A transparent, deterministic rule-based weighted model was chosen over opaque machine learning classifiers for three foundational reasons:
- **Zero Training Latency & No Dataset Drift**: ML models require massive labeled corpora and often fail against novel, zero-day ransomware families that alter feature representations.
- **100% Explainability**: In incident response and forensic audits, security teams must understand the exact rationale for an alert. Every point in the 0–100 score corresponds to a transparent, verified metric.
- **Immediate Response Time**: Calculating Shannon entropy over a 64 KB sampled header and updating a deque-based sliding window executes in sub-millisecond time.

### 9.2 False-Positive Analysis: Archiving and Backups
A critical challenge in ransomware detection is differentiating legitimate user activities from malicious encryption. For instance:
- **File Archiving / Compression (`.zip`, `.tar.gz`, `.7z`)**: Compressed archives inherently produce high Shannon entropy ($\approx 7.8$).
- **Video Rendering / Transcoding**: Exporting large media files results in bursts of high-entropy disk writes.

**How RDRS handles and prevents False Positives**:
1. **Multi-Signal Correlation**: High entropy alone contributes only **25 points**, remaining safely inside the **Normal (0–39)** band. An alert is only elevated to **Critical (70–100)** if high entropy is accompanied by **Rapid Modifications (40 pts)** *and* **Mass Rename / Extension Changes (30 pts)**.
2. **Extension Whitelisting & Preservation**: Archiving tools create new archive files rather than overwriting existing documents and renaming them in place. RDRS specifically monitors for extension transition patterns and known ransomware markers.

### 9.3 Safety and Simulation Mode
In accordance with strict security standards:
- RDRS operates in **Simulation Mode by Default**.
- When a suspect process is correlated with a Critical incident, RDRS records an audit entry detailing what action *would* be taken (e.g. `[SIMULATION MODE] Suspect process PID=... would be terminated`).
- Forensic evidence is safely **copied** into the quarantine folder; original files are never altered or destroyed by the detector.

### 9.4 Future Improvements
1. **Kernel-Level Minifilter Driver**: Transition from user-space `watchdog` to a Windows Filesystem Minifilter driver (`fltMgr`) to intercept file I/O before it reaches the disk, enabling pre-execution blocking.
2. **Decoy / Canary Files**: Deploy hidden canary files across monitored shares to trip alarm thresholds immediately upon modification before user documents are targeted.
3. **Automated VSS Snapshot Lock**: Automatically lock or duplicate Volume Shadow Copies (VSS) upon detecting elevated Warning thresholds to facilitate instant recovery.
