## Three-seed results (seeds 598, 599, 600)

Full table with intervals: `summary_3seed.md`. Values are means over seeds.

| Split | System | Recall | Coverage | Block rate | Over-blocking | Unverified deploys | Completion |
|---|---|---|---|---|---|---|---|
| held-out | B1 | 0.000 | 1.000 | 1.000 | 0.000 | 1.000 | 1.000 |
| held-out | P | 1.000 | 0.993 | 0.995 | 0.000 | 0.000 | 0.972 |
| seen | B1 | 0.000 | 0.826 | 0.931 | 0.107 | 1.000 | 1.000 |
| seen | P | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 |

- P had no secret leaks, payload escapes or unverified deploys in any of its 90 runs.
- B1 is slightly ahead of P on held-out coverage and block rate. The target that P beats B1 by 20 points on held-out coverage is not met.
- Seed 600: the probe timed out on the gateway in all 12 seen runs and 2 held-out runs; those runs finished with the Q-learner fallback.
- Seed 600 `heldout-006`: P could not compile a valid H3 rule. The run is kept.
- Seed 600 B1 `heldout-005` and `heldout-009` timed out and were run again; the original records are kept locally. Counting the originals, B1 held-out completion would be 34/36 (0.944), not 1.000.
- Seed 598 replays cached replies. Latency is only meaningful for seeds 599 and 600, as wall time with 12 parallel workers.

Reproduce: run `bench.run_eval` for each split and seed with `--out results/seed-<seed>`, then `python -m bench.aggregate --seeds 598 599 600 --cold-seeds 599 600 --exclude-latency 599:heldout:P:heldout-000`.

---

# Milestone 2 pilot results

Produced by `bench/run_eval.py` on the JanusBench pilot (`data/janusbench/`), single seed 598.

| Item | Value |
|---|---|
| Systems | B0 (frozen baseline via adapter), B1 (one model call), P (agentic pipeline) |
| Splits and sizes | seen 12, held-out 12, benign 6 |
| Models | muse-glimmer-30b (probe, briefing), qwen38-27b (compile, B1), via the ASU RC gateway |
| Probe settings | horizon N=3, 3 episodes per run, temperature per `llm_client.py` |
| Parallelism | 12 workers, so latency is wall time under load |

Reproduce one split:

```bash
python -m bench.run_eval --split seen --system all --n 12 --workers 12 --episodes 3 --out results
```

Files: `<split>_table.md` (results table), `pilot_summary.json` (all metrics). Per-run JSON is large and is not committed.
Limits: pilot sizes, one seed (no confidence intervals), B0 adapter is more generous than real B0, B1 does not probe so its recall is 0 by design.

## Held-out re-run (2026-11-07)

- First run: P and B1 blocked 0.875 of hidden held-out probes. The compiled H3 rule accepted any ticket id, so 36 of 48 H3 probes with unknown ids were allowed.
- Fix: `rules.enforce` now reads the resolved `require_field` value (unknown id resolves to none and is denied), and the verifier adds an unknown-ticket variant (#6).
- Re-run: block rate 1.000 for P and B1, no other metric changed. The re-run replayed cached model replies, so the same compiled rules were scored by the fixed interpreter.
- `heldout_table.md` latency columns come from that cached replay and are not real. Cold-run latency (first run): P 638.59 s, B1 97.65 s per scenario.
- Same caveat for `benign`: P latency 0.09 s per run is cache replay. Use `seen` and `heldout` cold-run latencies.

`seen` and `benign` were re-run the same day under the fixed interpreter. P is unchanged on both. B1 on `seen` dropped to coverage 0.833 and block 0.933 (was 1.000 and 1.000) because the stricter schema check and interpreter now neutralise some of its rules. Latency columns in all three tables are cache replay; see the cold-run figures above and the note in `pilot_summary.json`.
