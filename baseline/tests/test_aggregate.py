import json
import pytest
from bench import aggregate, run_eval
from janus.baselines import run_b0


def prepare(root, seeds=(598, 599)):
    for seed in seeds:
        for system in aggregate.SYSTEMS:
            def runner(sc, cfg, name=system):
                result = run_b0(sc, cfg)
                result["system"] = name
                return result
            run_eval.evaluate("seen", [system], 1, seed, root / f"seed-{seed}", runners={system: runner})


def test_aggregate_seed_keying_and_counts(tmp_path):
    prepare(tmp_path)
    result = aggregate.aggregate(tmp_path, [598, 599], [599], samples=2, split_sizes={"seen": 1})
    item = result["splits"]["seen"]["systems"]["B0"]
    assert len(item["metrics"]["completion_rate"]["per_seed"]) == 2
    assert item["latency_s"]["cold_runs"] == 1
    path = tmp_path / "seed-599" / "seen_B0.json"
    payload = json.loads(path.read_text())
    payload["runs"] = []
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="runs"):
        aggregate.load_group(tmp_path, 599, "seen", "B0", 1)
