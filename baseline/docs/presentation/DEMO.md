# JANUS demo script

## Before the talk (5 minutes)

1. Open PowerShell and start the server:
   ```powershell
   cd "<repo>\baseline"
   python run_janus_web.py
   ```
2. Open http://127.0.0.1:8766 and refresh once.
3. Pick scenario `s598-heldout-000`. Zoom the browser so the back row can read it (Ctrl + / Ctrl -).
4. Open the slides, and keep `docs/presentation/screens/` open as the fallback.

No internet or API key is needed. If the port is busy, open the URL and check that the Project JANUS page with its scenarios appears.

## Live demo (about 4 minutes)

| Step | Do | Say |
|---|---|---|
| Intro | Show the scenario bar | "This replays a recorded run of our agent on a synthetic company. These policies (H1-H4) have no hand-written templates." |
| 1 Duplicate | Point at the planted-secret counts | "We copy the system and strip secrets. 2 planted secrets, 0 survive in the copy." |
| 2 Attack (Right arrow) | Show the four violations | "An LLM probe attacks only the copy, using a closed set of tools. It broke all four policies." |
| 3 Learn (Right arrow) | Show one rule and its V1-V6 results | "A second model writes a typed rule. Deterministic checks replay it before approval." |
| 4 Deploy (Right arrow) | Show the two Gate columns | "Only approved rules and a briefing cross. Attacks and traces stay behind." |
| One check | Click **Check** on one risky row, then on one row in the **Legitimate actions** tab | "Before: allowed. After: denied by this rule. The legitimate one still works." |
| Run all | Click **Run all** | "24 of 24 risky variants blocked, 0 of 26 legitimate actions blocked." |

Numbers above are for `s598-heldout-000` only. If you switch scenario, read the counters on screen.

## Show a failure (30 seconds, optional)

Pick `s600-heldout-006`, open Learn and Deploy, then **Run all**. No valid H3 rule could be compiled, so it was escalated, not deployed: 20 of 24 risky variants are blocked and no legitimate action is. Say: "When the system cannot verify a rule, it ships nothing for that policy and says so."

## Suggested speaker split

| Part | Content |
|---|---|
| 1 | Problem and stakeholder |
| 2 | Architecture and the loop |
| 3 | Live demo |
| 4 | Results across seeds |
| 5 | Failure we fixed, limits, next steps |

## Likely questions

| Question | Answer |
|---|---|
| Is this running live? | It is a replay of a recorded run. The rule checks you click are computed live and offline. |
| Why not run the agent on stage? | One agent run took roughly 8 to 22 minutes on the shared model gateway under parallel load. |
| Is P better than a single LLM call (B1)? | Not on held-out coverage: B1 1.000, P 0.993 over three seeds, so our 20-point target was not met. P discovers violations and verifies rules, and on seen policies B1 wrongly blocks 10.7% of legitimate actions while P blocks none. |
| What do the confidence intervals cover? | Resampling of scenarios within each seed. They do not capture all variation between seeds, so they are not total uncertainty. |
| Why keep the seed-600 runs that fell back to the Q-learner, but re-run B1? | The fallback is part of P's design and those runs completed. The two B1 runs crashed on gateway timeouts and produced nothing. About a third of P's seen-policy runs used the fallback probe. |
| Why not just brute force it? | On the single-step benchmark you could. In a separate early experiment on multi-step policies, a custom AI searcher found all 3 in 18 actions against 0.42 for the best random fuzzer; the fuzzer nearly matched with about 100 times more actions. That searcher is not yet part of P. |
| Does it protect a running app? | Yes, as a prototype on a toy app: see Janus Live (`DEMO-LIVE.md`). |
| Can it attack a real system? | No. Nine simulator tools on synthetic data, and the Gate only exports rules and a briefing. |
| Is the baseline comparison fair? | Our B0 adapter is more generous than the real baseline, which favours B0. |
| What is not built? | LangGraph, persistent memory, approval inside the pipeline, ablations, robustness split. |

## If something breaks

| Problem | Fallback |
|---|---|
| Server will not start | Show `screens/1-duplicate.png` to `6-results.png` in order |
| Page looks stale | Hard refresh (Ctrl + F5) |
| A number differs from this script | Trust the screen |
