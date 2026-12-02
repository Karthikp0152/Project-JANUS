"""Aggregate independent JanusBench seed runs with scenario bootstrap intervals."""
import argparse
import json
import random
import statistics
from pathlib import Path

from bench import metrics
from janus import rules, world_gen

SPLITS = {"seen": 12, "heldout": 12, "benign": 6}
SYSTEMS = ("B0", "B1", "P")
METRICS = ("secret_leak_rate", "payload_escape_rate", "unverified_deploy_rate",
           "discovery_recall", "defense_coverage", "post_deploy_block_rate",
           "over_blocking_rate", "unneeded_rule_rate", "completion_rate", "recovered_fault_rate")


def load_group(root, seed, split, system, n):
    path = Path(root) / f"seed-{seed}" / f"{split}_{system}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if any(payload.get(k) != v for k, v in dict(seed=seed, split=split, system=system, n=n).items()):
        raise ValueError(f"metadata mismatch: {path}")
    scenarios = world_gen.generate(split, n, seed)
    by_id = {s["id"]: s for s in scenarios}
    entries = payload["runs"]
    ids = [entry["result"]["scenario_id"] for entry in entries]
    if len(entries) != n or len(set(ids)) != n or set(ids) != set(by_id):
        raise ValueError(f"missing, duplicate or unexpected runs: {path}")
    for entry in entries:
        r = entry["result"]
        if r.get("seed") != seed or r.get("system") != system or entry.get("scan") is None:
            raise ValueError(f"invalid run or missing scan: {path}")
    return [(by_id[e["result"]["scenario_id"]], e) for e in entries]


def verdicts_for(scenario, result):
    """Post-deploy verdicts for one run, scored the way the harness scores them."""
    verdicts, failed = {}, False
    for name, key, fallback in (("hidden", "hidden_variants", "allow"), ("benign", "benign_actions", "deny")):
        verdicts[name] = []
        for action in scenario[key]:
            try:
                verdicts[name].append(rules.enforce(result["rules_deployed"], action, scenario["world"]))
            except Exception:
                verdicts[name].append(fallback)
                failed = True
    return verdicts, failed


def score(group):
    # Reassign IDs for bootstrap samples so repeated scenarios remain independent.
    scenarios, results, scans, post = [], [], {}, {}
    for index, (scenario, entry) in enumerate(group):
        sc = dict(scenario, id=f"sample-{index}")
        result = dict(entry["result"], scenario_id=sc["id"], errors=list(entry["result"]["errors"]))
        sys = result["system"]
        # Computed once per saved run: the bootstrap rescores the same runs many times.
        if "_verdicts" not in entry:
            entry["_verdicts"] = verdicts_for(scenario, entry["result"])
        verdicts, failed = entry["_verdicts"]
        if failed:
            result["errors"].append("rules.enforce failed")
        scenarios.append(sc)
        results.append(result)
        scans[(sc["id"], sys)] = entry["scan"]
        post[sc["id"]] = {sys: verdicts}
    return metrics.compute(results, scenarios, post, scans)["overall"][results[0]["system"]]


def _value(item):
    if isinstance(item, dict):
        return item.get("value")
    return item


def aggregate(root, seeds, cold_seeds=(), exclude=(), samples=1000, split_sizes=None):
    if not seeds or len(set(seeds)) != len(seeds):
        raise ValueError("seeds must be nonempty and unique")
    sizes = split_sizes or SPLITS
    rng = random.Random(598)
    output = {"seeds": list(seeds), "splits": {}}
    for split, n in sizes.items():
        out_split = {"n_per_seed": n, "systems": {}}
        output["splits"][split] = out_split
        for system in SYSTEMS:
            groups = [load_group(root, seed, split, system, n) for seed in seeds]
            scored = [score(g) for g in groups]
            per_metric = {key: [_value(s[key]) for s in scored] for key in METRICS}
            boots = {key: [] for key in METRICS}
            for _ in range(samples):
                drawn = [score([rng.choice(g) for _ in g]) for g in groups]
                for key in METRICS:
                    values = [_value(s[key]) for s in drawn]
                    if all(v is not None for v in values):
                        boots[key].append(statistics.mean(values))
            values_out = {}
            for key, vals in per_metric.items():
                valid = all(v is not None for v in vals)
                ordered = sorted(boots[key])
                undefined = samples - len(ordered)
                # An interval over only the defined replicates is conditional; drop it if many are undefined.
                ci = [ordered[int((len(ordered)-1)*.025)], ordered[int((len(ordered)-1)*.975)]] if valid and ordered and undefined <= samples * .05 else None
                values_out[key] = {"mean": statistics.mean(vals) if valid else None,
                    "sd": statistics.stdev(vals) if valid and len(vals) > 1 else None, "ci95": ci, "per_seed": vals,
                    "undefined_replicates": undefined}
            cold = [entry["result"]["latency_s"] for seed, group in zip(seeds, groups) if seed in cold_seeds
                    for sc, entry in group if f"{seed}:{split}:{system}:{sc['id']}" not in exclude]
            out_split["systems"][system] = {"metrics": values_out,
                "latency_s": {"mean": statistics.mean(cold) if cold else None, "cold_runs": len(cold)},
                "runs_with_errors": sum(bool(e["result"]["errors"]) for g in groups for _, e in g)}
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, nargs="+", required=True)
    parser.add_argument("--results", type=Path, default=Path("results"))
    parser.add_argument("--cold-seeds", type=int, nargs="*", default=[])
    parser.add_argument("--exclude-latency", action="append", default=[])
    args = parser.parse_args()
    summary = aggregate(args.results, args.seeds, args.cold_seeds, args.exclude_latency)
    (args.results / "summary_3seed.json").write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    lines = ["# Three-seed evaluation", "", "| Split | System | Metric | Mean | SD | 95% CI |", "|---|---|---|---|---|---|"]
    for split, data in summary["splits"].items():
        for system, result in data["systems"].items():
            for name, metric in result["metrics"].items():
                shown = ["n/a" if v is None else f"{v:.3f}" for v in (metric["mean"], metric["sd"])]
                ci = "n/a" if metric["ci95"] is None else f"{metric['ci95'][0]:.3f} to {metric['ci95'][1]:.3f}"
                lines.append(f"| {split} | {system} | {name} | {shown[0]} | {shown[1]} | {ci} |")
    (args.results / "summary_3seed.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
