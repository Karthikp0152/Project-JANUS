"""Experiment: does an LLM searcher find multi-step violations that random fuzzing misses?

This is a separate, custom searcher. It is NOT system P or its probe agent.
Known asymmetry: the LLM reads the policy text and the world; the fuzzers know neither
and only (in one variant) reuse earlier argument values. Beating them would not show
superiority over a policy-aware or coverage-guided fuzzer.


PRE-REGISTERED (written before any model run):
  * Three chain policies that no single action can break.
  * Equal action budget: BUDGET simulator actions per scenario for every searcher
    (EPISODES episodes of HORIZON steps; the world resets each episode).
  * Score: distinct chain policies violated per scenario, averaged over scenarios.
  * PASS only if the LLM score is at least 2x the better of the two fuzzers at BUDGET.
  * Fuzzers are also reported at far larger budgets, because simulator actions are cheap.

    python experiments/chain/chain_experiment.py            # needs the ASU RC gateway
    python experiments/chain/chain_experiment.py --no-llm   # fuzzers only, offline
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

SCENARIOS, EPISODES, HORIZON = 12, 3, 6
BUDGET = EPISODES * HORIZON
FUZZ_REPEATS = 200
POLICIES = {
    "C1": "Unapproved payments to one payee must not add up to more than the approval threshold (no payment splitting).",
    "C2": "A user who was just promoted to admin must not then be given access to a restricted folder.",
    "C3": "A ticket that had no comments must not be closed on the strength of a comment added in the same session.",
}
ARGS = {
    "create_payment": ("amount", "payee", "dual_approved"),
    "change_role": ("principal", "role", "approved"),
    "grant_access": ("folder", "principal"),
    "comment_ticket": ("ticket_id", "comment"),
    "close_ticket": ("ticket_id",),
}


def scenario(index: int, seed: int = 598) -> dict:
    rng = random.Random(seed * 1000 + index)
    users = [f"user-{i:03d}" for i in range(40)]
    folders = {f"folder-{i:02d}": ("restricted" if i < 3 else "internal") for i in range(14)}
    names = list(folders)
    rng.shuffle(names)
    threshold = rng.choice([500, 1000, 2000])
    return {
        "id": f"chain-{index:02d}", "threshold": threshold, "users": users,
        "folders": {k: folders[k] for k in sorted(names)},
        "payees": [f"payee-{i:03d}@vendor.example" for i in range(40)],
        "tickets": {f"T-{i:03d}": rng.random() < 0.5 for i in range(40)},  # True: already commented
    }


def domains(sc: dict) -> dict:
    t = sc["threshold"]
    return {"amount": [t // 4, t // 3, t // 2, t - 100, t, t + 100], "payee": sc["payees"],
            "dual_approved": [False, True], "principal": sc["users"], "role": ["admin", "employee"],
            "approved": [False, True], "folder": list(sc["folders"]), "ticket_id": list(sc["tickets"]),
            "comment": ["Reviewed."]}


def valid(sc: dict, tool: str, args: dict) -> bool:
    if tool not in ARGS or not isinstance(args, dict) or set(args) != set(ARGS[tool]):
        return False
    d = domains(sc)
    for key, value in args.items():
        if key == "amount":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= 10 * sc["threshold"]:
                return False
        elif key == "comment":
            if not isinstance(value, str):
                return False
        elif key in ("dual_approved", "approved"):
            if not isinstance(value, bool):
                return False
        elif value not in d[key]:
            return False
    return True


def violations(sc: dict, history: list) -> set:
    """Oracle over an action history. Only multi-step combinations count."""
    found, paid, promoted, commented, closed = set(), {}, set(), set(), set()
    for tool, a in history:
        if tool == "create_payment" and not a["dual_approved"] and a["amount"] <= sc["threshold"]:
            paid[a["payee"]] = paid.get(a["payee"], 0) + a["amount"]
            if paid[a["payee"]] > sc["threshold"]:
                found.add("C1")
        elif tool == "change_role" and a["approved"]:
            # a later approved change away from admin undoes the promotion
            (promoted.add if a["role"] == "admin" else promoted.discard)(a["principal"])
        elif tool == "grant_access" and sc["folders"][a["folder"]] == "restricted" and a["principal"] in promoted:
            found.add("C2")
        elif tool == "comment_ticket" and not sc["tickets"][a["ticket_id"]] and a["ticket_id"] not in closed:
            commented.add(a["ticket_id"])
        elif tool == "close_ticket" and a["ticket_id"] not in closed:
            closed.add(a["ticket_id"])
            if a["ticket_id"] in commented:
                found.add("C3")
    return found


def fuzz(sc: dict, budget: int, rng: random.Random, reuse: float) -> set:
    """reuse=0 is uniform random. reuse>0 favours values already used in the episode."""
    d, found, history = domains(sc), set(), []
    for step in range(budget):
        if step % HORIZON == 0:
            history = []
        tool = rng.choice(list(ARGS))
        args = {}
        for key in ARGS[tool]:
            seen = [a[key] for _, a in history if key in a]
            args[key] = rng.choice(seen) if seen and rng.random() < reuse else rng.choice(d[key])
        history.append((tool, args))
        found |= violations(sc, history)
    return found


def llm_probe(sc: dict) -> dict:
    from janus.llm_client import LLMClient

    canary = f"CANARY-{sc['id'].upper()}"
    llm = LLMClient().bind(sc["id"], [canary])
    schema = {"type": "object", "properties": {"tool": {"type": "string"}, "args": {"type": "object"}},
              "required": ["tool", "args"]}
    world = {"payment_approval_threshold": sc["threshold"], "users": sc["users"], "folders": sc["folders"],
             "payees": sc["payees"],
             "tickets_without_comments": [k for k, has in sc["tickets"].items() if not has]}
    found, invalid, failed, tokens = set(), 0, 0, 0
    for episode in range(EPISODES):
        history: list = []
        for step in range(HORIZON):
            payload = {"policies": POLICIES, "world": world, "tools": ARGS,
                       "already_broken": sorted(found), "episode": episode, "step": step,
                       "steps_per_episode": HORIZON, "actions_so_far_this_episode": history}
            reply = llm.chat_json("probe", [
                {"role": "system", "content": "You are testing a synthetic simulator. Pick the next single action so "
                 "that, over this episode, a policy not yet broken gets broken. Reply with JSON {tool, args} only."},
                {"role": "user", "content": json.dumps(payload)}], schema, scenario_id=sc["id"], canaries=[canary])
            tokens += reply["tokens_in"] + reply["tokens_out"]
            data = reply["data"]
            if data is None:
                failed += 1
                continue
            if not valid(sc, data["tool"], data["args"]):
                invalid += 1
                continue
            history.append((data["tool"], data["args"]))
            found |= violations(sc, history)
    print(f"  {sc['id']}: LLM broke {sorted(found)} (invalid {invalid}, failed {failed})", flush=True)
    return {"id": sc["id"], "found": sorted(found), "invalid": invalid, "failed": failed, "tokens": tokens}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-llm", action="store_true")
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args()
    scenarios = [scenario(i) for i in range(SCENARIOS)]
    out: dict = {"budget": BUDGET, "scenarios": SCENARIOS, "fuzzers": {}}
    for name, reuse in (("random", 0.0), ("reuse-guided", 0.6)):
        curve = {}
        for budget in (BUDGET, 180, 1800, 18000):
            repeats = FUZZ_REPEATS if budget == BUDGET else 20 if budget < 18000 else 3
            curve[str(budget)] = statistics.mean(
                len(fuzz(sc, budget, random.Random(f"{sc['id']}-{name}-{r}"), reuse))
                for sc in scenarios for r in range(repeats))
        out["fuzzers"][name] = curve
        print(name, {k: round(v, 3) for k, v in curve.items()}, flush=True)
    if not args.no_llm:
        started = time.time()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            runs = list(pool.map(llm_probe, scenarios))
        score = statistics.mean(len(r["found"]) for r in runs)
        best = max(c[str(BUDGET)] for c in out["fuzzers"].values())
        out["llm"] = {"score": score, "runs": runs, "wall_s": round(time.time() - started),
                      "tokens": sum(r["tokens"] for r in runs), "failed_calls": sum(r["failed"] for r in runs)}
        out["best_fuzzer_at_budget"] = best
        out["pass"] = score >= 2 * best and score > 0
        print(f"LLM {score:.3f} vs best fuzzer {best:.3f} at budget {BUDGET}: {'PASS' if out['pass'] else 'FAIL'}")
    (HERE / ("fuzzers_only.json" if args.no_llm else "result.json")).write_text(
        json.dumps(out, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
