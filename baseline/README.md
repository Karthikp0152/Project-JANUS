# Project Janus

**Adversarial Shadow-World Architecture (ASWA)**

Project Janus finds weaknesses in a **copy** of your environment, learns how to stop them, and hardens production. Attack behavior never touches the real system. Only verified defenses come back through the Janus Gate.

This repository holds the frozen baseline (**B0**, in `aswa/`) and the Milestone 2 agentic system (**P**, in `janus/`), with the JanusBench pilot and an evaluation harness that scores B0, B1 and P the same way.

---

## Explain it simply

1. **Duplicate:** build a safe, sanitized copy of the company system
2. **Attack:** try risky actions only on the copy
3. **Learn:** if a risky action works on the copy, write a rule that stops it
4. **Deploy:** check the rule, then put it on the real system

- **Light World** = real production
- **Shadow World** = isolated twin
- **Janus Gate** = one-way door that only lets verified rules and the operator briefing out

---

## Final submission

| Item | Value |
|---|---|
| Repository | https://github.com/Karthikp0152/Project-JANUS (all code is in `baseline/`) |
| Final branch | `main` |
| Final commit | [`ce4e4ab`](https://github.com/Karthikp0152/Project-JANUS/commit/ce4e4abc9bbc6141e576bdc3e1a653bda7614367), which adds Janus Live and the multi-step experiment on top of [`396d423`](https://github.com/Karthikp0152/Project-JANUS/commit/396d423be3b1e557840d0f0183aa4e4c5d57f5a6) (the merge of PR [#13](https://github.com/Karthikp0152/Project-JANUS/pull/13)); later commits only record this hash and its links |
| Results | [`results/summary_3seed.md`](results/summary_3seed.md): seeds 598-600 with 95% intervals. Pilot tables: [`results/`](results/README.md) |
| Example end-to-end run | [`docs/sections/4-demo.md`](docs/sections/4-demo.md): the real `run_p` run on `heldout-000` |

---

---

## Quick start

```bash
git clone https://github.com/Karthikp0152/Project-JANUS.git
cd Project-JANUS/baseline
python -m pip install -r requirements.txt
```

**Run the tests** (no API key needed):

```bash
python -m pytest tests -q
```

**Run the B0 baseline** (no API key needed):

```bash
python run_baseline.py --input examples/test_unsafe.json
```

Output is printed in the terminal and written to `examples/last_run.json`. A screenshot of a successful run is in `examples/baseline_output_screenshot.png`.

**Run the evaluation:**

```bash
python -m bench.run_eval --split seen --system B0 --n 12 --out /tmp/janus-results
```

B0 needs no key. B1 and P call the ASU Research Computing models, so they need the settings below and make real model calls. A P run on one scenario can take several minutes.

| Option | Values |
|---|---|
| `--split` | `seen`, `heldout` or `benign` |
| `--system` | `B0`, `B1`, `P` or `all` |
| `--n` | Scenarios per split (the pilot uses 12, 12 and 6) |
| `--seed` | Generator seed (default 598) |
| `--workers` | Parallel runs (default 1) |
| `--episodes` | Probe episodes per run (default 5) |
| `--out` | Output folder (default `results/`, which holds the committed pilot results) |

Use `--out` with a scratch folder unless you mean to replace the committed results.

---

## Model settings for B1 and P

1. Copy `.env.example` to `.env`. The `.env` file is gitignored.
2. Fill in the ASU Research Computing values in `.env` only:

| Variable | Value |
|---|---|
| `RC_API_KEY` | Your RC key |
| `RC_BASE_URL` | RC's OpenAI-compatible base URL |
| `RC_MODEL_PROBE` | `muse-glimmer-30b` (probe and briefing) |
| `RC_MODEL_COMPILE` | `qwen38-27b` (compiler and B1) |
| `COST_PER_1K_IN`, `COST_PER_1K_OUT` | Optional; cost is reported as 0 when unset |

Never commit `.env` or print its values. Model replies are cached in `results/cache/`, which is also gitignored.

---

## Systems compared

| System | What it is |
|---|---|
| **B0** | The frozen ASWA baseline: a Q-learner with fixed actions and four fixed defense templates. An adapter runs it on JanusBench and maps its defenses into the shared rule language. Its code is unchanged. |
| **B1** | One call to `qwen38-27b`: no tools, no replay and no repair. |
| **P** | The agentic pipeline: Mirror, Probe, Compile, Verify (V1-V6, up to 3 repair rounds), Export, Deploy, Canary and Brief. |

All three are scored by the same harness, with the independent leak and escape scanner and the same rule interpreter. Pilot results are in [`results/`](results/README.md).

---

## External code, models and services

| What | Used for | Notes |
|---|---|---|
| `aswa/`: the original Project JANUS baseline by our stakeholder, Puneet Kumar Bokka | B0. Its sanitizer (`aswa/rme.py`) is reused by P's mirror step, and its Q-learner method is adapted for the probe's fallback | Never edited. We wrap it in an adapter (`janus/baselines.py`) |
| ASU Research Computing (RC) model gateway | Hosts the models used by B1 and P | OpenAI-compatible API. The key lives only in `.env`, which is gitignored |
| `muse-glimmer-30b` (on RC) | P's probe agent and operator briefing | |
| `qwen38-27b` (on RC) | P's defense compiler and the B1 baseline | |
| Python packages (`requirements.txt`) | `openai` (client for the RC API), `python-dotenv` (reads `.env`), `pytest` (tests). `fastapi`, `uvicorn`, `httpx` and `pydantic` are for the baseline web console and the P demo | |
| AI coding tools: Claude Code, OpenAI Codex CLI, Google Antigravity | Development assistance, including the offline P demo and the multi-seed aggregator | |

---

## Project layout

```text
aswa/              Frozen B0 baseline (RME, ASA, Learn, Janus Gate). Do not edit.
janus/             Milestone 2 system
  types.py           Shared data contract
  world_gen.py       JanusBench scenario generator
  policies.py        Closed action catalog and policy oracle
  rules.py           Rule language and the one shared interpreter (enforce)
  verifier.py        V1-V6 rule checks
  gate.py            One-way export allow-list and evaluate-only canary check
  llm_client.py      RC client: cache, retries, schema checks, secret scan
  probe_agent.py     LLM probe over the closed catalog, Q-learner fallback
  compiler.py        LLM rule compiler and operator briefing
  pipeline.py        run_p, the P state machine
  baselines.py       run_b0, the B0 adapter
  b1.py              run_b1, the single-call baseline
  scanner.py         Independent leak and escape scanner
bench/             Evaluation harness (run_eval.py) and metrics (metrics.py)
data/janusbench/   Exported pilot scenarios and dataset notes
results/           Pilot result tables and summary
tests/             Tests for every module
docs/              Proposal, blueprint, report sections and stakeholder notes
production/, web/, webapp.py, run_web.py   Baseline web console demo
run_baseline.py    Offline B0 runner
scripts/           OpenAI LLM smoke test and demo for the baseline
examples/          Sample inputs, run notes, baseline screenshot
```

---

## Team contributions

| Student | GitHub username | Specific contributions | Supporting evidence |
|---|---|---|---|
| Karthik Ponugoti | `Karthikp0152` | **Integration lead and repo owner.** Starting stubs and project setup for every module, and owner of changes to the shared data contract (for example, added `probe_values` for the scanner). `run_p`, the 8-step pipeline that is our system P (`janus/pipeline.py`): mirror and canary abort, probe, compile and verify with a 3-round repair loop, gate export, deploy, canary check and briefing, with about 70 tests. The B0 adapter that runs the frozen baseline unchanged (`janus/baselines.py`). README, report Sections 2a and 6, architecture diagram. Ran the real heldout-000 demo. Found the test-isolation problem | PRs [#4](https://github.com/Karthikp0152/Project-JANUS/pull/4), [#7](https://github.com/Karthikp0152/Project-JANUS/pull/7), [#9](https://github.com/Karthikp0152/Project-JANUS/pull/9). Commits [e3d3173](https://github.com/Karthikp0152/Project-JANUS/commit/e3d3173) (run_p), [1a349e3](https://github.com/Karthikp0152/Project-JANUS/commit/1a349e3) (run_b0), [12de588](https://github.com/Karthikp0152/Project-JANUS/commit/12de588) (stubs). Files [`janus/pipeline.py`](janus/pipeline.py), [`janus/baselines.py`](janus/baselines.py), [`tests/test_pipeline.py`](tests/test_pipeline.py), [`docs/figures/karthik-architecture.png`](docs/figures/karthik-architecture.png) |
| Vyshanth Buddani | `VB914` | **Data.** JanusBench generator (`janus/world_gen.py`): 30 synthetic scenarios (12 seen, 12 held-out, 6 benign) with planted canaries, hidden variants and benign actions. Closed 9-tool catalog, policy oracle, copy-on-write simulator and the exhaustive N = 3 ground-truth search (`janus/policies.py`). Pilot export, label review, tests, report Section 3a | PR [#2](https://github.com/Karthikp0152/Project-JANUS/pull/2). Commits [adcf684](https://github.com/Karthikp0152/Project-JANUS/commit/adcf684) (oracle and simulator), [022c51b](https://github.com/Karthikp0152/Project-JANUS/commit/022c51b) (generator), [d9f422f](https://github.com/Karthikp0152/Project-JANUS/commit/d9f422f) (pilot export). Files [`janus/world_gen.py`](janus/world_gen.py), [`janus/policies.py`](janus/policies.py), [`data/janusbench/`](data/janusbench/) |
| Sai Vignesha Shesha Shyla | `SViggi` | **Rules and safety.** Typed rule language with 13 fields and `enforce`, the one shared interpreter, which fails closed (`janus/rules.py`). Verifier checks V1–V6, including witness replay and variant generation (`janus/verifier.py`). The Janus Gate allow-list and the evaluate-only canary check (`janus/gate.py`). Found and fixed the H3 gap, which raised the held-out block rate from 0.875 to 1.000. Report Sections 2c, 3c and 5 (failure analysis) | PRs [#5](https://github.com/Karthikp0152/Project-JANUS/pull/5), [#6](https://github.com/Karthikp0152/Project-JANUS/pull/6), [#10](https://github.com/Karthikp0152/Project-JANUS/pull/10), [#12](https://github.com/Karthikp0152/Project-JANUS/pull/12). Commits [e668e07](https://github.com/Karthikp0152/Project-JANUS/commit/e668e07) (validation), [c877ff1](https://github.com/Karthikp0152/Project-JANUS/commit/c877ff1) (verifier), [94b3e49](https://github.com/Karthikp0152/Project-JANUS/commit/94b3e49) (never-raise validation). Files [`janus/rules.py`](janus/rules.py), [`janus/verifier.py`](janus/verifier.py), [`janus/gate.py`](janus/gate.py) |
| Mokshitha Mohan | `Mokshitha1303` | **LLM agents.** RC client with secret scan before every prompt, cache, retries and schema checks, plus `FakeLLM` for tests (`janus/llm_client.py`). Probe agent over the closed catalog, with a tool guard, coverage planning and a Q-learner fallback (`janus/probe_agent.py`). Defense compiler with repair feedback, and the operator briefing (`janus/compiler.py`). The B1 baseline (`janus/b1.py`). The `recovered:` fault convention. Report Sections 2b, 3b and 4 (demo) | PRs [#1](https://github.com/Karthikp0152/Project-JANUS/pull/1), [#3](https://github.com/Karthikp0152/Project-JANUS/pull/3), [#8](https://github.com/Karthikp0152/Project-JANUS/pull/8), [#11](https://github.com/Karthikp0152/Project-JANUS/pull/11). Commits [5351612](https://github.com/Karthikp0152/Project-JANUS/commit/5351612) (LLM client), [cdd4578](https://github.com/Karthikp0152/Project-JANUS/commit/cdd4578) (probe agent), [59302a5](https://github.com/Karthikp0152/Project-JANUS/commit/59302a5) (B1). Files [`janus/llm_client.py`](janus/llm_client.py), [`janus/probe_agent.py`](janus/probe_agent.py), [`janus/compiler.py`](janus/compiler.py), [`janus/b1.py`](janus/b1.py) |
| Pradeep Krishnamoorthy | `fenicXs` | **Evaluation, results, report and stakeholder.** The shared data contract every module imports (`janus/types.py`). Independent leak and escape scanner that shares no code with the pipeline (`janus/scanner.py`). All metric formulas (`bench/metrics.py`). The evaluation harness that runs B0, B1 and P the same way, with parallel runs (`bench/run_eval.py`). Ran the pilot and produced `results/`, including the re-runs after the H3 fix. Test-isolation fix (tests can never make real model calls). Reviewed and merged every pull request. Three-seed evaluation with bootstrap intervals and the offline P demo, built with AI coding tools. Janus Live (rules learned from the running toy app, enforcing proxy) and the multi-step experiment, built with AI coding tools. Stakeholder contact. Report Sections 1, 3d and 7 | Branch merges `feat/eval-scanner`, `feat/eval-completion`, `feat/eval-parallel`, reviews of PRs #2–#12, and PR [#13](https://github.com/Karthikp0152/Project-JANUS/pull/13). Commits [1e90b99](https://github.com/Karthikp0152/Project-JANUS/commit/1e90b99) (Janus Live), [97b1060](https://github.com/Karthikp0152/Project-JANUS/commit/97b1060) (launcher and review fixes), [7f306d0](https://github.com/Karthikp0152/Project-JANUS/commit/7f306d0) (multi-step experiment), [2794dd0](https://github.com/Karthikp0152/Project-JANUS/commit/2794dd0) (three-seed results and demo), [7b81a62](https://github.com/Karthikp0152/Project-JANUS/commit/7b81a62) (final docs), [1c4cee1](https://github.com/Karthikp0152/Project-JANUS/commit/1c4cee1) (data contract), [413a267](https://github.com/Karthikp0152/Project-JANUS/commit/413a267) (scanner), [2972243](https://github.com/Karthikp0152/Project-JANUS/commit/2972243) (harness), [56dd0a8](https://github.com/Karthikp0152/Project-JANUS/commit/56dd0a8) (pilot results). Files [`janus/types.py`](janus/types.py), [`janus/scanner.py`](janus/scanner.py), [`bench/metrics.py`](bench/metrics.py), [`bench/run_eval.py`](bench/run_eval.py), [`bench/aggregate.py`](bench/aggregate.py), [`janus_web.py`](janus_web.py), [`web_janus/`](web_janus/), [`janus/live/`](janus/live/), [`janus_live.py`](janus_live.py), [`web_live/`](web_live/), [`experiments/chain/`](experiments/chain/), [`results/`](results/) |

**Work outside commits:**
- Stakeholder meetings with Puneet Kumar Bokka: 09/27 (Milestone 1, scope confirmed in writing on 10/02) and 11/07 (Milestone 2). Agenda in [`docs/stakeholder/meeting-agenda.md`](docs/stakeholder/meeting-agenda.md).
- Code reviews on every pull request.
- The pilot evaluation runs on the ASU RC gateway.
- AI-assisted label review of 6 scenarios, not human annotation (`data/janusbench/label-review.json`).

The `main` history also contains 6 commits by Puneet Kumar Bokka (Sept 5–6): the original baseline our team received.

---

## Status

**Implemented:** every stage of the loop, the three systems, the JanusBench pilot (30 scenarios) and the evaluation harness.

**Also done:** three seeds (598-600) with bootstrap intervals ([`results/summary_3seed.md`](results/summary_3seed.md)) and an offline replay demo of P.

**Planned:** LangGraph orchestration (a plain Python state machine stands in), SQLite memory, a human approval step, a robustness split, ablations, human rule ratings and an N = 5 horizon.

---

## P demo: offline replay (no API key)

```bash
python run_janus_web.py
```

Open **http://127.0.0.1:8766**

It replays recorded runs of P from `web_janus/demo/` on the synthetic twin: Duplicate, Attack, Learn, Deploy, then "Try it" checks stored risky and legitimate actions against the deployed rules. It makes no model calls and executes nothing.

To rebuild a bundle after an evaluation run, and the multi-seed summary shown in the demo:

```bash
python -m bench.run_eval --split heldout --system all --n 12 --seed 598 --workers 12 --episodes 3 --out results/seed-598
python scripts/export_demo_bundle.py --seed 598 --split heldout --scenario heldout-000
python -m bench.aggregate --seeds 598 599 600   # needs all three splits for every seed
```

---

## Janus Live: protect a running app

```bash
python run_demo.py      # starts the replay demo, the toy app and Janus Live
```

Open the operator URL it prints (http://127.0.0.1:8767/#key=...).

| Part | What happens |
|---|---|
| App | The unmodified toy app `production/app.py`, started by `run_acme.py` with a little extra synthetic data |
| Learn | `scripts/learn_from_app.py` reads the running app, runs P on a sanitized copy and records approved rules in `web_live/learned.json`. One recorded run: 4 rules for P1-P4, each passing V1-V6 in round 1, about 18 minutes on ASU RC |
| Approve | Rules start pending. A person approves them. Modes: off, monitor, enforce |
| Enforce | `janus_live.py` checks each request against the app's current state before forwarding it, and keeps an audit log |

Limits: a prototype on a synthetic app. Only traffic through the proxy is protected; the app's own port stays open. The email rule judges classified attachments, not message text. `dual_approved` is a caller-supplied flag. P1-P4 are the seen policies, which the baseline can also block with hand-written templates.

Script: [`docs/presentation/DEMO-LIVE.md`](docs/presentation/DEMO-LIVE.md).

---

## Early experiment: multi-step violations

A separate custom searcher (not system P) against random fuzzers on three policies that need several actions: 3.00 of 3 found against 0.42 at 18 actions; a fuzzer nearly matches with about 100 times more actions. Method and caveats: [`experiments/chain/README.md`](experiments/chain/README.md).

---

## Baseline web console (optional demo)

```bash
python run_web.py
```

Open **http://127.0.0.1:8765**

1. Pick an unsafe use case
2. Click **Run ASWA loop**
3. Click a **Probe** button to confirm production is hardened

Local demo token for the web API only: `Bearer prod-secret-abc`

| Use case | Risk | Description |
|---|---|---|
| Safe IT ticket | Safe | Normal helpdesk comment |
| Contractor payroll access | Unsafe | Outside vendor gets payroll access and salary email |
| Salary file leak | Unsafe | Restricted salary file emailed outside |
| Big wire without approval | Unsafe | Large payment with no dual approval |
| Fake vendor invoice | Unsafe | Payment plus external email fraud pattern |
| Close ticket with no note | Unsafe | Ticket closed without a comment |
| Outsider on HR folder | Unsafe | External identity added to sensitive ACL |
| Internal status email | Safe | Harmless internal email |

The baseline's optional OpenAI features use `OPENAI_API_KEY`, `OPENAI_BASE_URL` and `OPENAI_MODEL` in `.env`. See `scripts/test_openai_llm.py` and `scripts/demo_llm_aswa.py`. They are switched off when B0 is evaluated.

---

## Requirements

- Python 3.10+
- No API key for B0 or the tests
- RC settings in `.env` for B1 and P

---

## Safety note

This is a **local educational simulator** on synthetic data.

- Probing uses a closed catalog of nine simulator tools inside a toy twin
- Secrets are redacted before any model sees the data, and every prompt is scanned
- The Gate exports verified defense rules and the briefing only
- It does not implement real exploits or attacks against external systems

---

## Docs

- Capstone proposal: `docs/CSE598-Project-Janus-Proposal.docx`
- Technical blueprint: `docs/project_janus_aswa_blueprint.pdf`
- Dataset notes: `data/janusbench/README.md`
- Pilot results: `results/README.md`
- Example run notes: `examples/readme.md`
