"""Entry point for RDRS CLI and system runner."""
import argparse
import os
import sys
import time
from pathlib import Path
import uvicorn

from app.core.config import load_config
from app.core.logger import setup_logging, system_log
from app.core.system import RDRSSystem


def main() -> None:
    parser = argparse.ArgumentParser(description="Ransomware Detection and Response System (RDRS)")
    parser.add_argument("--watch", nargs="*", help="Directories to watch (overrides config)")
    parser.add_argument("--config", help="Path to config.yaml", default=None)
    parser.add_argument("--api", action="store_true", help="Launch REST API and Dashboard (via uvicorn)")
    parser.add_argument("--host", default=None, help="Host to bind API server")
    parser.add_argument("--port", type=int, default=None, help="Port to bind API server")
    args = parser.parse_args()

    config = load_config(args.config)
    setup_logging(config.logging)

    if args.watch:
        config.monitoring.watched_directories = args.watch

    host = args.host or config.api.host
    port = args.port or config.api.port

    system_log.info(
        f"Starting RDRS v{config.system.version} [Simulation Mode: {config.system.simulation_mode}]"
    )
    system_log.info(f"Watched Directories: {config.monitoring.watched_directories}")

    if args.api:
        os.environ["RDRS_ENV"] = "server"
        system_log.info(f"Launching REST API and SOC Dashboard at http://{host}:{port}")
        uvicorn.run("app.api.main:app", host=host, port=port, reload=False)
    else:
        system = RDRSSystem(config)
        system.start()
        print(f"\n[+] RDRS Active and Monitoring: {config.monitoring.watched_directories}")
        print("[+] Press Ctrl+C to terminate cleanly.\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[-] Shutting down RDRS...")
        finally:
            system.stop()


if __name__ == "__main__":
    main()
