"""The evaluation report, as Markdown."""

from __future__ import annotations

import json
from pathlib import Path

from secauto.simulations.evaluate import SIMULATED_APPROVER, Range, Run, Summary, summarize


def markdown(summaries: list[Summary], runs: list[Run]) -> str:
    attacks = [s for s in summaries if s.attack]
    controls = [s for s in summaries if not s.attack]
    lines = [
        "| Attack | Contained | Detected after | Decided in | Response time | Attacker blocked after |",
        "| --- | --- | --- | --- | --- | --- |",
        *(
            f"| {s.name} | {s.passed}/{s.runs} | {_show(s.detect)} | {_show(s.decide)} | {_show(s.respond)} | {_show(s.contain)} |"
            for s in attacks
        ),
        "",
        "| Harmless activity | Correctly ignored |",
        "| --- | --- |",
        *(f"| {s.name} | {s.passed}/{s.runs} |" for s in controls),
        "",
        "Times are seconds: median (fastest to slowest). Only contained runs are timed; misses count in "
        "the second column. *Detected after* starts at the attacker's first action. A bad rule that an "
        "attack relies on is already open, and already noticed, by then. *Decided in* is the policy "
        "decision, including looking up the target. *Response time* runs from detection until the "
        "attacker was blocked, without the wait for approval. Approvals were given automatically by a "
        f"{SIMULATED_APPROVER} after about a second, so *attacker blocked after* includes that wait and "
        "not a real person's.",
        "",
    ]
    problems = [r for r in runs if not r.passed]
    if problems:
        lines += ["Problems:", "", *(f"- {r.name}: {r.status}, {r.problem}" for r in problems), ""]
    return "\n".join(lines)


def save(output: Path, runs: list[Run]) -> None:
    """Write the report, with every run as JSON next to it."""
    output.parent.mkdir(parents=True, exist_ok=True)
    title = (
        "# Evaluation\n\nWritten by `secauto evaluate` on the live lab. Every run is in the JSON file.\n\n"
    )
    output.write_text(title + markdown(summarize(runs), runs))
    output.with_suffix(".json").write_text(json.dumps([r.model_dump() for r in runs], indent=2) + "\n")


def _show(value: Range | None) -> str:
    return f"{value[0]:.1f} ({value[1]:.1f} to {value[2]:.1f})" if value else "-"
