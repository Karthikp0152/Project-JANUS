"""Start everything for the presentation: the replay demo, the toy app and Janus Live.

    python run_demo.py        # Ctrl+C stops all three

Loopback only. Needs no API key and no network.
"""
from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KEY = os.environ.get("JANUS_OPERATOR_KEY") or secrets.token_urlsafe(9)
SERVERS = (("Recorded runs and results", "run_janus_web.py", 8766),
           ("Toy app (Acme Ops)", "run_acme.py", 8780),
           ("Janus Live", "run_janus_live.py", 8767))


def busy(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def main() -> int:
    taken = [port for _, _, port in SERVERS if busy(port)]
    if taken:
        print(f"Ports already in use: {taken}. Close the old servers first.")
        return 1
    env = {**os.environ, "JANUS_OPERATOR_KEY": KEY}
    env.pop("RC_API_KEY", None)
    procs: list = []
    try:
        for _, script, _ in SERVERS:
            procs.append(subprocess.Popen([sys.executable, str(ROOT / script)], cwd=ROOT, env=env,
                                          stdout=subprocess.DEVNULL))
        for _ in range(100):
            if all(busy(port) for _, _, port in SERVERS) or any(p.poll() is not None for p in procs):
                break
            time.sleep(0.2)
        failed = [name for (name, _, port), p in zip(SERVERS, procs) if p.poll() is not None or not busy(port)]
        if failed:
            print("Failed to start:", ", ".join(failed))
            return 1
        print("\nOpen these:")
        print("  Recorded runs and results  http://127.0.0.1:8766/")
        print(f"  Janus Live (operator)      http://127.0.0.1:8767/#key={KEY}")
        print("\nPress Ctrl+C to stop.", flush=True)
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
        print("A server stopped unexpectedly.")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    raise SystemExit(main())
