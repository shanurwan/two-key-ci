"""Reduce a GitHub Actions job log to the part a person (or a model) needs to diagnose it.

A raw job log is mostly setup and teardown: runner banners, checkout, cache restore,
service containers, post-job cleanup. The failure is usually a few lines inside one
step. Sending the tail of the log to a model sends the cleanup, not the error.
"""
from __future__ import annotations

import re

TS = re.compile(r"^﻿?\d{4}-\d\d-\d\dT[\d:.]+Z ?")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
STEP = re.compile(r"^##\[group\]Run (.+)$")
TEARDOWN = re.compile(r"^(Post job cleanup|Post Run |Cleaning up orphan processes|Print service container logs)")
ERRORISH = re.compile(
    r"##\[error\]|error[:\[ ]|Error\b|FAILED|FAIL:|Traceback|\bE {3}|would reformat|"
    r"reformatted|:\d+:\d+: [A-Z]+\d+|:\d+: error|AssertionError|ModuleNotFoundError|"
    r"ImportError|No matching distribution|ResolutionImpossible|Process completed with exit code [1-9]|"
    r"files? would be|Failed\b|- hook id:|^-{3} |^\+{3} |^@@ ",
)
NOISE = re.compile(
    r"^##\[(endgroup|group\](?!Run ))|^\[command\]|^Post job cleanup|Cleaning up orphan|"
    r"Node\.js 20 is deprecated|Node 20 is being deprecated|^Temporarily overriding HOME|^Adding repository directory|"
    r"^##\[(start|end)-action",
)


def clean(line: str) -> str:
    if "â" in line:  # UTF-8 bytes that were decoded as Latin-1
        try:
            line = line.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    return ANSI.sub("", TS.sub("", line)).rstrip()


def split_steps(log: str) -> list[tuple[str, list[str]]]:
    """Split a job log into (step name, lines). Lines before the first step go under 'setup'."""
    steps: list[tuple[str, list[str]]] = [("setup", [])]
    for raw in log.splitlines():
        line = clean(raw)
        m = STEP.match(line)
        if m:
            steps.append((m.group(1)[:200], []))
        elif TEARDOWN.match(line):
            steps.append(("teardown", [line]))
        else:
            steps[-1][1].append(line)
    return steps


def failing_steps(steps: list[tuple[str, list[str]]]) -> list[int]:
    """Indexes of steps that end in an error annotation or a non-zero exit."""
    out = []
    for i, (_, lines) in enumerate(steps):
        if any("##[error]" in ln for ln in lines):
            out.append(i)
    return out


def reduce_log(job_logs: list[dict], budget: int = 12000, context: int = 6) -> dict:
    """Return the failing steps with error windows, within a character budget.

    job_logs: [{"step_name": <job name>, "log": <raw job log>}, ...] as in CI-Repair-Bench.
    """
    parts: list[str] = []
    failing: list[str] = []
    raw_chars = 0
    for job in job_logs:
        raw_chars += len(job["log"])
        steps = split_steps(job["log"])
        idx = failing_steps(steps) or [max(i for i, (n, _) in enumerate(steps) if n != "teardown")]
        for i in idx:
            name, lines = steps[i]
            failing.append(f"{job['step_name']} / {name}")
            keep: set[int] = set()
            for n, ln in enumerate(lines):
                if ERRORISH.search(ln):
                    keep.update(range(max(0, n - context), min(len(lines), n + context + 1)))
            keep.update(range(max(0, len(lines) - 15), len(lines)))  # end of the failing step
            body, last = [], -2
            for n in sorted(keep):
                ln = lines[n]
                if NOISE.search(ln) or not ln.strip():
                    continue
                if n != last + 1:
                    body.append("...")
                body.append(ln[:400])
                last = n
            parts.append(f"### job: {job['step_name']} | failing step: {name}\n" + "\n".join(body))
    text = "\n\n".join(parts)
    if len(text) > budget:  # keep the start of each failing step's evidence and the end
        text = text[: budget * 2 // 3] + "\n...[trimmed]...\n" + text[-budget // 3 :]
    return {"text": text, "failing_steps": failing, "raw_chars": raw_chars, "sent_chars": len(text)}


def tail_log(job_logs: list[dict], budget: int = 12000) -> dict:
    """The common naive approach: the last N characters of the job log."""
    raw = "\n".join(job["log"] for job in job_logs)
    text = "\n".join(clean(x) for x in raw[-budget:].splitlines())
    return {"text": text, "failing_steps": [], "raw_chars": len(raw), "sent_chars": len(text)}
