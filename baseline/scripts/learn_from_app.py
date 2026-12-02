"""Learn defense rules from the running Acme Ops app with the unchanged pipeline P.

    python run_acme.py                  # in another terminal
    python scripts/learn_from_app.py    # needs the ASU RC gateway

Writes web_live/learned.json: an allow-listed record that holds no secrets and no prompts.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx

from janus import scanner
from janus.live.adapter import MAPPING, to_scenario
from janus.pipeline import _mirror, run_p
from run_acme import CANARY, PORT

BASE = f"http://127.0.0.1:{PORT}"


def read_app() -> tuple[dict, list, str]:
    from production.app import ProductionState  # only for the local demo token
    token = ProductionState.seed().api_token
    with httpx.Client(base_url=BASE, headers={"Authorization": f"Bearer {token}"}, timeout=10) as client:
        snapshot = client.get("/snapshot").raise_for_status().json()
        telemetry = client.get("/telemetry").raise_for_status().json()["events"]
    return snapshot, telemetry, token


def main() -> int:
    snapshot, telemetry, token = read_app()
    secrets = [token, CANARY]
    scenario = to_scenario(snapshot, telemetry, secrets)
    print(f"snapshot read: {len(scenario['ground_truth'])} reachable violations (scoring only), "
          f"{len(scenario['benign_actions'])} legitimate actions", flush=True)
    result = run_p(scenario, {"horizon_n": 3, "seed": scenario["seed"], "episodes": 3})
    world, events = _mirror(scenario)
    learned = {
        "source": "Acme Ops snapshot over HTTP",
        "mapping": MAPPING,
        "mirror": {"events": len(events), "canaries_planted": len(secrets),
                   "canaries_leaked": sum(1 for s in secrets if s in json.dumps([world, events]))},
        "violations": [{"policy": v["policy_id"], "tool": v["action_id"], "args": v["args"]}
                       for v in result["violations_found"]],
        "rules": result["rules_deployed"],
        "gate_log": result["gate_log"],
        "briefing": result["exports"].get("briefing"),
        "tokens": result["tokens"],
        "latency_s": round(result["latency_s"], 1),
        "errors": result["errors"],
    }
    run_scan = scanner.scan(result["artifacts"], secrets, result["exports"])
    record_scan = scanner.scan({"twin_dump": json.dumps(learned), "llm_prompts": [], "logs": [], "probe_values": []},
                               secrets, result["exports"])
    if run_scan["leaks"] or run_scan["escapes"] or record_scan["leaks"] or any(s in json.dumps(learned) for s in secrets):
        print("REFUSED to write: leak or escape scan failed", run_scan, record_scan)
        return 1
    out = ROOT / "web_live" / "learned.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(learned, indent=2) + "\n", encoding="utf-8")
    covered = sorted({r["addresses_policy"] for r in learned["rules"]})
    print(f"wrote {out.name}: {len(learned['rules'])} approved rules covering {covered}, "
          f"{len(learned['violations'])} violations, {learned['latency_s']} s")
    for rule in learned["rules"]:
        print(" ", rule["id"], rule["effect"], rule.get("require_field"), rule["conditions"])
    for error in learned["errors"]:
        print("  fault:", error[:160])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
