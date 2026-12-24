"""The evaluation report, as Markdown."""

from __future__ import annotations

from secauto.simulations.evaluate import SIMULATED_APPROVER, Range, Run, Summary


def markdown(summaries: list[Summary], runs: list[Run]) -> str:
    attacks = [s for s in summaries if s.attack]
    controls = [s for s in summaries if not s.attack]
    lines = [
        "| Attack | Contained | Detected after | Response time | Attacker blocked after |",
        "| --- | --- | --- | --- | --- |",
        *(
            f"| {s.name} | {s.passed}/{s.runs} | {_show(s.detect)} | {_show(s.respond)} | {_show(s.contain)} |"
            for s in attacks
        ),
        "",
        "| Harmless activity | Correctly ignored |",
        "| --- | --- |",
        *(f"| {s.name} | {s.passed}/{s.runs} |" for s in controls),
        "",
        "Times are seconds: median (fastest to slowest). Only contained runs are timed; misses count in "
        "the second column. *Response time* runs from detection until the attacker was blocked, without the "
        f"wait for approval. Approvals were given automatically by a {SIMULATED_APPROVER} after about a "
        "second, so *attacker blocked after* includes that wait and not a real person's.",
        "",
    ]
    problems = [r for r in runs if not r.passed]
    if problems:
        lines += ["Problems:", "", *(f"- {r.name}: {r.status}, {r.problem}" for r in problems), ""]
    return "\n".join(lines)


def _show(value: Range | None) -> str:
    return f"{value[0]:.1f} ({value[1]:.1f} to {value[2]:.1f})" if value else "-"
