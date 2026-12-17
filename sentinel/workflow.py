"""Read-only agent-style analytics stages and optional LangGraph orchestration."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from typing import TypedDict
from .contracts import Feedback, InputError, Window, json_rows
from .context import Inventory


class State(TypedDict, total=False):
    windows: list[Window]
    inventory: Inventory
    feedback: list[Feedback]
    batch_id: str
    summaries: list[dict]
    findings: list[dict]
    evaluation: dict
    review_queue: list[dict]


def load_windows(path: Path, inventory: Inventory) -> list[Window]:
    rows = []
    ids, keys = set(), set()
    for raw in json_rows(path):
        event = Window.parse(raw)
        key = (event.service, event.minute)
        if event.service not in inventory.services:
            raise InputError("unknown service")
        if event.window_id in ids or key in keys:
            raise InputError("duplicate window identifier or service-minute")
        rows.append(event)
        ids.add(event.window_id)
        keys.add(key)
    return rows


def summarize(state: State) -> dict:
    summaries: dict[str, dict] = defaultdict(lambda: dict(windows=0, requests=0, denied=0, errors=0, dropped=0))
    for row in state["windows"]:
        values = summaries[row.service]
        values["windows"] += 1
        for name in ("requests", "denied", "errors", "dropped"):
            values[name] += getattr(row, name)
    digest = hashlib.sha256()
    for row in sorted(state["windows"], key=lambda w: (w.service, w.minute, w.window_id)):
        digest.update(json.dumps(asdict(row), sort_keys=True, separators=(",", ":")).encode())
        digest.update(b"\n")
    return {"batch_id": digest.hexdigest(), "summaries": [dict(service=service, **summary) for service, summary in sorted(summaries.items())]}


def triage(state: State) -> dict:
    findings = []
    for row in state["summaries"]:
        for category, field in (("policy_review", "denied"), ("availability_review", "errors"), ("telemetry_review", "dropped")):
            if row[field] == 0:
                continue
            service = row["service"]
            # Bind feedback to the exact canonical input batch.
            digest = hashlib.sha256(f"{state['batch_id']}:{service}:{category}".encode()).hexdigest()[:24]
            findings.append({"finding_id": f"f-{digest}", "service": service, "category": category, "observed_count": row[field], "status": "review_required"})
    return {"findings": findings}


def enrich(state: State) -> dict:
    return {"findings": [dict(f, context=state["inventory"].context(f["service"], f["category"])) for f in state["findings"]]}


def evaluate(state: State) -> dict:
    """Measure review outcomes, not hypothetical attack-detection accuracy."""
    known = {f["finding_id"] for f in state["findings"]}
    labels = {}
    for feedback in state["feedback"]:
        if feedback.finding_id not in known or feedback.finding_id in labels:
            raise InputError("feedback must identify a unique current finding")
        labels[feedback.finding_id] = feedback.outcome
    outcomes = {k: sum(v == k for v in labels.values()) for k in ("actionable", "benign", "uncertain")}
    resolved = outcomes["actionable"] + outcomes["benign"]
    evaluation = {"findings": len(known), "reviewed": len(labels), "unreviewed": len(known) - len(labels), **outcomes,
                  "review_coverage": len(labels) / len(known) if known else None,
                  "actionable_review_fraction": outcomes["actionable"] / resolved if resolved else None}
    findings = [dict(f, analyst_outcome=labels.get(f["finding_id"], "unreviewed")) for f in state["findings"]]
    return {"findings": findings, "evaluation": evaluation}


def propose(state: State) -> dict:
    """Create non-executable documentation review suggestions only."""
    categories = defaultdict(int)
    for finding in state["findings"]:
        if finding["analyst_outcome"] in {"benign", "uncertain"}:
            categories[finding["category"]] += 1
    return {"review_queue": [
        {"category": category, "reviewed_examples": n, "proposal": "Review runbook clarity and test coverage with an authorized analyst.", "approval": "pending", "execution": "not_supported"}
        for category, n in sorted(categories.items())
    ]}


STAGES = (summarize, triage, enrich, evaluate, propose)


def run(state: State, *, engine: str = "builtin") -> State:
    if engine == "builtin":
        result = dict(state)
        for stage in STAGES:
            result.update(stage(result))
        return result
    if engine != "langgraph":
        raise InputError("unknown workflow engine")
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError as exc:
        raise InputError("optional LangGraph dependency is not installed") from exc
    builder = StateGraph(State)
    previous = START
    for stage in STAGES:
        builder.add_node(stage.__name__, stage)
        builder.add_edge(previous, stage.__name__)
        previous = stage.__name__
    builder.add_edge(previous, END)
    return builder.compile().invoke(state)
