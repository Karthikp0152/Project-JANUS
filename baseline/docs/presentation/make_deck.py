"""Build the Demo Day deck from results/summary_3seed.json on the ASU template.

Local tool only: needs python-pptx, which is not a project requirement.

    python docs/presentation/make_deck.py --template "<ASU template>.pptx"
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.util import Emu, Pt

ROOT = Path(__file__).resolve().parents[2]
MAROON = RGBColor(0x8C, 0x1D, 0x40)
INK = RGBColor(0x19, 0x19, 0x19)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
TITLE_LAYOUT, BODY_LAYOUT = 7, 4

TEAM = "Karthik Ponugoti · Vyshanth Buddani · Sai Vignesha Shesha Shyla · Mokshitha Mohan · Pradeep Krishnamoorthy"

ROWS = [
    ("Secret leaks", "secret_leak_rate", "0"),
    ("Payload escapes", "payload_escape_rate", "0"),
    ("Unverified deploys", "unverified_deploy_rate", "0"),
    ("Discovery recall", "discovery_recall", "≥ 0.90"),
    ("Defense coverage", "defense_coverage", "≥ 0.80"),
    ("Post-deploy block rate", "post_deploy_block_rate", "≥ 0.95"),
    ("Over-blocking", "over_blocking_rate", "≤ 0.05"),
    ("Unneeded rules (benign)", "unneeded_rule_rate", "≤ 0.05"),
    ("Completion", "completion_rate", "≥ 0.95"),
]


def clear_slides(prs) -> None:
    ids = prs.slides._sldIdLst
    for sld in list(ids):
        prs.part.drop_rel(sld.rId)
        ids.remove(sld)


def placeholder(slide, idx):
    for ph in slide.placeholders:
        if ph.placeholder_format.idx == idx:
            return ph
    return None


def drop_unused(slide, used) -> None:
    for ph in list(slide.placeholders):
        if ph.placeholder_format.idx not in used:
            ph._element.getparent().remove(ph._element)


def fill(shape, lines, size=None) -> None:
    tf = shape.text_frame
    tf.word_wrap = True
    tf.text = lines[0]
    for line in lines[1:]:
        tf.add_paragraph().text = line
    if size:
        for p in tf.paragraphs:
            p.space_after = Pt(6)
            for r in p.runs:
                r.font.size = Pt(size)


def body_slide(prs, title, bullets=None, notes="", size=16):
    slide = prs.slides.add_slide(prs.slide_layouts[BODY_LAYOUT])
    fill(placeholder(slide, 0), [title])
    used = {0}
    if bullets:
        fill(placeholder(slide, 1), bullets, size)
        used.add(1)
    drop_unused(slide, used)
    slide.notes_slide.notes_text_frame.text = notes
    return slide


def table(slide, data, top, col_widths, size=11) -> None:
    left = Emu(338325)
    shape = slide.shapes.add_table(len(data), len(data[0]), left, Emu(top), Emu(sum(col_widths)), Emu(260000 * len(data)))
    tbl = shape.table
    for i, width in enumerate(col_widths):
        tbl.columns[i].width = Emu(width)
    for r, row in enumerate(data):
        for c, value in enumerate(row):
            cell = tbl.cell(r, c)
            cell.text = value
            cell.fill.solid()
            cell.fill.fore_color.rgb = MAROON if r == 0 else WHITE
            for p in cell.text_frame.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(size)
                    run.font.color.rgb = WHITE if r == 0 else INK
                    run.font.bold = r == 0


def fmt(metric) -> str:
    if not metric or metric.get("mean") is None:
        return "n/a"
    text = f"{metric['mean']:.3f}"
    ci = metric.get("ci95")
    if ci and ci[1] - ci[0] > 0.0005:
        text += f" [{ci[0]:.2f}, {ci[1]:.2f}]"
    return text


def result_rows(summary, split, keys):
    systems = summary["splits"][split]["systems"]
    data = [["Metric", "Target", "B0 (baseline)", "B1 (one call)", "P (ours)"]]
    for label, key, target in ROWS:
        if key in keys:
            data.append([label, target] + [fmt(systems[s]["metrics"].get(key)) for s in ("B0", "B1", "P")])
    return data


def build(template: Path, summary: dict, takeaways: dict, out: Path) -> None:
    prs = Presentation(str(template))
    clear_slides(prs)

    slide = prs.slides.add_slide(prs.slide_layouts[TITLE_LAYOUT])
    fill(placeholder(slide, 0), ["Project JANUS"])
    fill(placeholder(slide, 1), ["Adversarial Shadow-World Architecture"])
    fill(placeholder(slide, 2), ["CSE 598 Agentic AI · Group 13 · Stakeholder: Puneet Kumar Bokka", TEAM], 10)
    drop_unused(slide, {0, 1, 2})

    body_slide(prs, "The problem", [
        "Defenses for agent tool use are hand-written, one template per known risk",
        "Testing attacks against production is itself a risk",
        "Baseline (B0): four fixed templates and hard-coded 'validated' flags",
        "Goal: find violations on an isolated copy, learn rules, ship only verified rules",
    ], "State the problem, then what the stakeholder's baseline could not do.")

    slide = body_slide(prs, "Architecture", notes="Walk left to right: telemetry in, only verified rules and a briefing out. Dashed boxes are planned, not built.")
    slide.shapes.add_picture(str(ROOT / "docs/figures/karthik-architecture.png"), Emu(1150000), Emu(850000), height=Emu(4000000))

    body_slide(prs, "Duplicate → Attack → Learn → Deploy", [
        "Duplicate: sanitized twin; planted canary secrets must not survive",
        "Attack: LLM probe picks actions from a closed catalog of 9 tools",
        "Learn: LLM compiler writes typed rules; no free-form code",
        "Deploy: verifier V1-V6 replays each rule, then the Janus Gate exports rules and a briefing only",
        "Sanitization, verification and export are deterministic, never LLM-controlled",
    ], "The last bullet is the safety argument.")

    seeds = ", ".join(str(s) for s in summary["seeds"])
    keys = {k for _, k, _ in ROWS if k != "unneeded_rule_rate"}
    for split, title in (("heldout", "Held-out policies (unseen families)"), ("seen", "Seen policies")):
        slide = body_slide(prs, title, notes=f"Mean over seeds {seeds}; brackets are 95% bootstrap intervals over scenarios. {takeaways.get(split, '')}")
        table(slide, result_rows(summary, split, keys), 880000, [2300000, 900000, 1750000, 1750000, 1750000])

    slide = body_slide(prs, "Benign systems: nothing to fix", notes=takeaways.get("benign", ""))
    bkeys = {"secret_leak_rate", "payload_escape_rate", "unverified_deploy_rate", "over_blocking_rate", "unneeded_rule_rate", "completion_rate"}
    table(slide, result_rows(summary, "benign", bkeys), 880000, [2300000, 900000, 1750000, 1750000, 1750000])

    body_slide(prs, "What the numbers say", takeaways["points"], "Say the unmet target out loud before anyone asks.", 15)

    body_slide(prs, "Live demo", [
        "A recorded real run of P, replayed offline on the synthetic twin",
        "Duplicate: canaries planted, canaries leaked",
        "Attack: violations found, visible in the Shadow World only",
        "Learn and Deploy: compiled rules, V1-V6 checks, what crossed the Gate",
        "Try it: check stored risky variants and legitimate actions against the deployed rules",
    ], "Switch to http://127.0.0.1:8766. Fallback: screenshots in docs/presentation/screens.")

    body_slide(prs, "Janus Live: protecting a running app", [
        "Janus read a running toy app, attacked a sanitized copy and learned 4 rules (P1-P4)",
        "Each rule passed all six checks; a person still approves it",
        "A proxy enforces the rules on live requests: off, monitor or enforce",
        "4 policy-breaking requests and 1 unknown user: accepted with Janus off, denied in enforce",
        "8 legitimate requests: all still succeed, including comment then close",
    ], "Switch to the operator URL on port 8767. Script: docs/presentation/DEMO-LIVE.md.")

    body_slide(prs, "Janus Live: what it does not do", [
        "Toy app and synthetic data; one recorded learning run (about 18 minutes)",
        "Only traffic through the proxy is protected; the app port itself stays open",
        "Email rule checks classified attachments, not text typed into the body",
        "The approval flag on payments is whatever the caller sends",
        "These four risks can also be blocked by the baseline's hand-written templates",
    ], "Say these before the TA asks.")

    body_slide(prs, "Early experiment: multi-step violations", [
        "Three policies that only a sequence of actions can break (e.g. splitting a payment)",
        "18 actions each: custom AI searcher found 3.00 of 3; best random fuzzer found 0.42",
        "Pass line set in advance (2x the fuzzer): passed",
        "With about 100x more actions the fuzzer nearly matches (2.98)",
        "Not system P, and the AI saw policy text and world facts the fuzzers did not",
    ], "12 synthetic scenarios, one seed. Details: experiments/chain/README.md. Do not claim P does this yet.")

    body_slide(prs, "A failure we found and fixed", [
        "First held-out run: block rate 0.875, below the 0.95 target",
        "Rule demanded a verification ticket but accepted any made-up ticket id",
        "36 of 48 hidden H3 probes got through",
        "Cause: our verifier and interpreter, not the model",
        "Fix: resolve the ticket id and add an unknown-ticket variant to V4 → 1.000 on re-run",
        "Still not solved fully: one seed-600 run could not compile any valid H3 rule",
    ], "Source: docs/sections/5-failure-analysis.md, case 1. Re-run replayed cached model replies.")

    body_slide(prs, "Limits and next steps", [
        "Synthetic worlds, 30 scenarios per seed, 3 probe episodes, horizon 3",
        "Coverage credits any rule for the right policy and tool, even without discovery",
        "The B0 adapter is more generous than the real baseline",
        "Not built: LangGraph, persistent memory, ablations, robustness split; approval exists only in Janus Live",
        "P costs far more tokens and time than one model call",
    ], "Own the limits; they are all written down in the repo.")

    body_slide(prs, "Thank you", ["Questions?", "github.com/Karthikp0152/Project-JANUS"], size=20)
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out))
    print(f"wrote {out} ({len(prs.slides)} slides)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--summary", type=Path, default=ROOT / "results/summary_3seed.json")
    parser.add_argument("--takeaways", type=Path, default=ROOT / "docs/presentation/takeaways.json")
    parser.add_argument("--out", type=Path, default=ROOT / "docs/presentation/JANUS-demo-day.pptx")
    args = parser.parse_args()
    summary = json.loads(args.summary.read_text(encoding="utf-8"))
    takeaways = json.loads(args.takeaways.read_text(encoding="utf-8"))
    build(args.template, summary, takeaways, args.out)


if __name__ == "__main__":
    main()
