# Experiment: multi-step violations, AI searcher against random fuzzing

Run on 2026-12-02. Pass line written in the script before any model call: the AI score must be at least twice the better fuzzer at an equal action budget.

| Searcher | 18 actions | 180 | 1,800 | 18,000 |
|---|---|---|---|---|
| Random fuzzer | 0.03 | 0.22 | 1.45 | 2.89 |
| Reuse-guided fuzzer | 0.42 | 1.90 | 2.98 | 3.00 |
| AI searcher (`muse-glimmer-30b`, the probe model) | **3.00** | not run | not run | not run |

Score: distinct multi-step policies broken per scenario (maximum 3), mean over 12 synthetic scenarios. Result: **pass**.

AI run: 12 scenarios, 747k tokens, 23 minutes wall time with 12 workers, 4 failed calls, 0 invalid actions.

## What this does show
With the same number of actions, a model that reads the policy text composes multi-step sequences that random fuzzing rarely hits, with no code written per policy.

## What it does not show
- This is a separate, custom searcher. **It is not system P or its probe agent**, and P still handles only single-step policies.
- The comparison favours the AI: it reads the policy text, folder labels and which tickets lack comments, and is told which policies are already broken. The fuzzers know none of this.
- A searcher hand-written for these three policies would likely also find them within a few actions. No coverage-guided or policy-aware fuzzer was tried.
- Simulator actions are cheap: given about 100 times more actions, the reuse-guided fuzzer nearly matches, in far less time and with no model.
- One seed, 12 scenarios, three policies chosen by us. The scoring code was corrected once after review, before the reported run.

Reproduce: `python experiments/chain/chain_experiment.py` (needs the ASU RC gateway), or `--no-llm` for the fuzzers only. Raw output: `result.json`.
