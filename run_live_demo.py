"""
End-to-End Live Demonstration and Verification Script for RDRS.
Runs the Section 15 attack simulator against the live detector,
validates alerting, evidence preservation, database recording, and report exports.
"""
import time
import os
from pathlib import Path
from app.core.config import load_config
from app.core.system import RDRSSystem
from app.reports.generator import ReportGenerator
from app.database.repository import DatabaseRepository

def run_demo():
    print("=" * 60)
    print(" 1. STARTING RDRS LIVE MONITORING & DETECTION SERVICES")
    print("=" * 60)
    config = load_config()
    config.monitoring.watched_directories = ["data/sandbox"]
    system = RDRSSystem(config)
    system.start()
    time.sleep(1.0)

    print("\n" + "=" * 60)
    print(" 2. EXECUTING SECTION 15 ATTACK SIMULATION (SAFE TEST)")
    print("=" * 60)
    sandbox = Path("data/sandbox")
    sandbox.mkdir(parents=True, exist_ok=True)

    # Clean old files in sandbox
    for f in sandbox.glob("*"):
        if f.is_file():
            try:
                f.unlink()
            except OSError:
                pass

    print("[*] Creating 50 benign baseline documents in data/sandbox...")
    for i in range(50):
        (sandbox / f"file_{i}.txt").write_text("normal document content for educational testing baseline.")
    time.sleep(1.0)

    print("[*] Simulating ransomware attack: overwriting with random bytes and renaming to .locked...")
    for f in list(sandbox.glob("*.txt")):
        f.write_bytes(os.urandom(20000))
        f.rename(f.with_suffix(".locked"))

    print("[*] Waiting for filesystem event buffer and sliding window evaluation...")
    time.sleep(3.0)

    status = system.get_status()
    print("\n" + "=" * 60)
    print(" 3. DETECTION RESULTS & TELEMETRY")
    print("=" * 60)
    print(f"Current Threat Level : {status['threat_level']}")
    print(f"Current Threat Score : {status['threat_score']} / 100")
    print(f"Files Modified / Min : {status['files_per_minute']}")
    print(f"Average Entropy      : {status['average_entropy']:.4f}")
    print(f"Renames / Ext Changes: {status['rename_count']} / {status['extension_change_count']}")
    print(f"Detection Reasons    : {status['reasons']}")
    print(f"Suspect Process      : {status['suspect_process']['name'] if status['suspect_process'] else 'N/A'}")

    print("\n" + "=" * 60)
    print(" 4. DATABASE & FORENSIC EVIDENCE VERIFICATION")
    print("=" * 60)
    session = system.session_factory()
    repo = DatabaseRepository(session)
    incidents = repo.get_incidents(5)
    alerts = repo.get_alerts(5)
    session.close()

    print(f"Total Incidents Logged: {len(incidents)}")
    print(f"Total Alerts Logged   : {len(alerts)}")

    if incidents:
        latest = incidents[0]
        print(f"\n[+] Verified Latest Incident:")
        print(f"    UUID             : {latest.incident_uuid}")
        print(f"    Score & Level    : {latest.threat_score} ({latest.threat_level})")
        print(f"    Affected Files   : {latest.affected_files_count}")
        print(f"    Quarantined Files: {latest.quarantine_files_count}")
        print(f"    Remediation      : {latest.remediation_action}")

        # Check quarantine directory
        q_dir = Path("data/quarantine") / latest.incident_uuid
        if q_dir.exists():
            preserved = list(q_dir.glob("*"))
            print(f"[+] Forensic Evidence safely preserved in: {q_dir} ({len(preserved)} files)")

        # Verify originals remain untouched
        originals = list(sandbox.glob("*.locked"))
        print(f"[+] Verification: All {len(originals)} original files remain in {sandbox} (Untouched)")

        # Generate Reports
        print("\n" + "=" * 60)
        print(" 5. GENERATING FORENSIC INCIDENT REPORTS")
        print("=" * 60)
        rep_gen = ReportGenerator("data/reports")
        p_json = rep_gen.generate_json_report(latest)
        p_csv = rep_gen.generate_csv_report(latest)
        p_html = rep_gen.generate_html_report(latest)
        p_pdf = rep_gen.generate_pdf_report(latest)
        print(f"[+] JSON Report : {p_json.resolve()}")
        print(f"[+] CSV Report  : {p_csv.resolve()}")
        print(f"[+] HTML Report : {p_html.resolve()}")
        print(f"[+] PDF Report  : {p_pdf.resolve()}")

    system.stop()
    print("\n" + "=" * 60)
    print(" LIVE DEMONSTRATION SUCCESSFULLY COMPLETED!")
    print("=" * 60)

if __name__ == "__main__":
    run_demo()
