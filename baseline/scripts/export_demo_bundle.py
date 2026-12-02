"""Export a sanitized, offline replay of a saved P evaluation run."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bench.aggregate import SPLITS, load_group
from janus import rules, scanner
from janus.pipeline import _mirror


def _label(action):
    return f"{action['tool']}: " + ", ".join(f"{k}={v}" for k, v in sorted(action["args"].items()))


def build_bundle(seed, split, scenario_id, results, cold=False):
    group = load_group(results, seed, split, "P", SPLITS[split])
    matches = [(s, e) for s, e in group if s["id"] == scenario_id]
    if len(matches) != 1:
        raise ValueError("unknown scenario")
    scenario, entry = matches[0]
    result = entry["result"]
    world, events = _mirror(scenario)
    deployed = result["rules_deployed"]
    tests = []
    for kind, key, prefix in (("hidden", "hidden_variants", "h"), ("benign", "benign_actions", "b")):
        for i, action in enumerate(scenario[key]):
            before = rules.enforce([], action, world)
            after = rules.enforce(deployed, action, world)
            if (before, after) != (rules.enforce([], action, scenario["world"]), rules.enforce(deployed, action, scenario["world"])):
                raise ValueError("sanitization changed replay verdict")
            tests.append(dict(id=f"{prefix}-{i:03d}", kind=kind, label=_label(action), action=action,
                              verdict_before=before, verdict_after=after))
    bundle = {"id": f"s{seed}-{scenario_id}", "seed": seed, "split": split,
              "policies": [{k: p[k] for k in ("id", "text", "tool")} for p in scenario["policies"]],
              "mirror": {"sanitized_events": events,
                         "files_redacted": sum(f.get("contents") == "[SANITIZED]" for f in world.get("files", {}).values()), "canaries_planted": len(scenario["secrets"]),
                         "canaries_leaked": sum(1 for s in scenario["secrets"] if s and s in json.dumps([world, events], ensure_ascii=False))},
              "world": world,
              "violations": [{"policy": v["policy_id"], "tool": v["action_id"], "args": v["args"]} for v in result["violations_found"]],
              "rules": deployed, "gate_log": result["gate_log"], "exports": result["exports"], "tests": tests,
              "metrics": {"tokens": result["tokens"], "latency_s": result["latency_s"], "cold": cold},
              "errors": result["errors"]}
    report = scanner.scan({"twin_dump": json.dumps(bundle), "llm_prompts": [], "logs": [], "probe_values": result["artifacts"]["probe_values"]}, scenario["secrets"], bundle["exports"])
    if report["leaks"] or report["escapes"]:
        raise ValueError("demo bundle failed leak or export escape scan")
    return bundle


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--split", choices=SPLITS, required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--results", type=Path, default=Path("results"))
    p.add_argument("--out", type=Path, default=Path("web_janus/demo"))
    p.add_argument("--cold", action="store_true")
    a = p.parse_args()
    bundle = build_bundle(a.seed, a.split, a.scenario, a.results, a.cold)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / f"{bundle['id']}.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
