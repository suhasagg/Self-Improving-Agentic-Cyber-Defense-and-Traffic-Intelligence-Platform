"""Deterministic JSON and escaped, offline HTML reports."""
from __future__ import annotations

import html
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
from .workflow import State


def report(state: State) -> dict:
    return {"schema_version": 2, "mode": "read_only_analyst_review", **{key: state[key] for key in ("batch_id", "provenance", "data_quality", "summaries", "ids_summaries", "findings", "evaluation", "review_queue")}}


def render_html(data: dict) -> str:
    def esc(value: object) -> str:
        return html.escape(str(value), quote=True)

    quality = "".join(f"<li>{esc(key.replace('_', ' ').title())}: <strong>{esc(value if value is not None else 'N/A')}</strong></li>" for key, value in data.get("data_quality", {}).items())
    input_provenance = "".join(f"<li>{esc(key.replace('_', ' ').title())}: <strong>{esc(value)}</strong></li>" for key, value in data.get("input_attestation", {}).items())
    cards = "".join(f"<li>{esc(key.replace('_', ' ').title())}: <strong>{esc(value if value is not None else 'N/A')}</strong></li>" for key, value in data["evaluation"].items())
    rows = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in (f["service"], f["category"], f["observed_count"], f["analyst_outcome"], f["context"]["guidance"])) + "</tr>" for f in data["findings"])
    summary = "".join("<tr>" + "".join(f"<td>{esc(s[k])}</td>" for k in ("service", "windows", "requests", "denied", "errors", "dropped")) + "</tr>" for s in data["summaries"])
    ids = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in (r["service"], r["reported_alerts"], ", ".join(r["source_kinds"]), ", ".join(f"{k}: {v}" for k,v in r["severity_counts"].items()))) + "</tr>" for r in data.get("ids_summaries", []))
    reviews = "".join(f"<li>{esc(p['category'])}: {esc(p['proposal'])} ({esc(p['approval'])})</li>" for p in data["review_queue"])
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Sentinel | Defensive review</title><style>body{{font:16px system-ui;margin:2rem auto;padding:0 1rem;max-width:1100px;background:#f6f8fb;color:#16243c}}h1,h2{{color:#173d59}}section{{background:white;padding:1rem 1.5rem;margin:1rem 0;border:1px solid #dbe2e9;border-radius:10px;overflow:auto}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:0.6rem;border-bottom:1px solid #ddd}}ul{{line-height:1.7}}caption{{text-align:left;padding:0.5rem 0}}</style></head><body><h1>Sentinel defensive review</h1><p>Read-only aggregate analysis. Findings require analyst interpretation; no actions are executed.</p><section><h2>Input attestation</h2><ul>{input_provenance or "<li>Not authenticated by this runtime.</li>"}</ul></section><section><h2>Telemetry quality</h2><ul>{quality}</ul></section><section><h2>Review outcomes</h2><ul>{cards}</ul></section><section><h2>Traffic summaries</h2><table><thead><tr><th>Service</th><th>Windows</th><th>Requests</th><th>Denied</th><th>Errors</th><th>Dropped</th></tr></thead><tbody>{summary}</tbody></table></section><section><h2>Upstream IDS alert review</h2><p>Reported alert counts; not confirmed intrusions.</p><table><thead><tr><th>Service</th><th>Reported alerts</th><th>Upstream source kinds</th><th>Reported severity</th></tr></thead><tbody>{ids}</tbody></table></section><section><h2>Findings</h2><table><thead><tr><th>Service</th><th>Category</th><th>Count</th><th>Review</th><th>Runbook guidance</th></tr></thead><tbody>{rows}</tbody></table></section><section><h2>Improvement review queue</h2><ul>{reviews or '<li>No proposals.</li>'}</ul></section></body></html>'''


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            f.write(text)
            f.flush()
            import os
            os.fsync(f.fileno())
        temp.replace(path)
    finally:
        if temp is not None and temp.exists():
            temp.unlink()


def write_reports(directory: Path, data: dict) -> None:
    # Individual files are atomic, not a multi-file transaction.
    write_atomic(directory / "report.json", json.dumps(data, indent=2, sort_keys=True) + "\n")
    write_atomic(directory / "report.html", render_html(data))
