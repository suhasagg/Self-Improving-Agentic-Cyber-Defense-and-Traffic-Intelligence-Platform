"""Offline normalization of approved aggregate intrusion-detection alerts.

This is a review adapter for alerts that trusted, existing security products
have already generated. It is not a sensor, sniffer, signature engine, scanner,
or live intrusion detector. No raw packets, payloads, addresses, or commands.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .context import Inventory
from .contracts import InputError, count, exact, identifier, json_rows, timestamp

SOURCES = frozenset({"network", "endpoint", "identity", "application", "agent"})
CATEGORIES = frozenset({"access", "integrity", "availability", "policy", "other"})
SEVERITIES = frozenset({"informational", "low", "medium", "high", "critical", "unknown"})


def choice(value: Any, choices: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise InputError("unrecognized alert classification")
    return value


@dataclass(frozen=True, slots=True)
class AlertWindow:
    alert_id: str
    minute: str
    service: str
    source_kind: str
    category: str
    severity: str
    alerts: int

    @classmethod
    def parse(cls, row: dict) -> AlertWindow:
        exact(row, {"alert_id", "minute", "service", "source_kind", "category", "severity", "alerts"})
        value = count(row["alerts"])
        if not value:
            raise InputError("alert aggregate count must be positive")
        return cls(identifier(row["alert_id"]), timestamp(row["minute"]), identifier(row["service"]),
                   choice(row["source_kind"], SOURCES), choice(row["category"], CATEGORIES),
                   choice(row["severity"], SEVERITIES), value)


def load_alerts(path: Path, inventory: Inventory) -> list[AlertWindow]:
    result = []
    seen_ids, seen_keys = set(), set()
    for row in json_rows(path):
        alert = AlertWindow.parse(row)
        key = (alert.service, alert.minute, alert.source_kind, alert.category, alert.severity)
        if alert.service not in inventory.services:
            raise InputError("alert service absent from approved inventory")
        if alert.alert_id in seen_ids or key in seen_keys:
            raise InputError("duplicate alert aggregate")
        seen_ids.add(alert.alert_id)
        seen_keys.add(key)
        result.append(alert)
    return result


def summarize_alerts(alerts: list[AlertWindow]) -> list[dict]:
    """Group reported signals by service, not by target or inferred attack path."""
    groups = defaultdict(lambda: {
        "alerts": 0, "aggregate_rows": 0, "source_kinds": set(),
        "severity_counts": defaultdict(int), "category_counts": defaultdict(int),
    })
    for alert in alerts:
        item = groups[alert.service]
        item["alerts"] += alert.alerts
        item["aggregate_rows"] += 1
        item["source_kinds"].add(alert.source_kind)
        item["severity_counts"][alert.severity] += alert.alerts
        item["category_counts"][alert.category] += alert.alerts
    return [
        {"service": service, "reported_alerts": values["alerts"],
         "aggregate_rows": values["aggregate_rows"],
         "source_kinds": sorted(values["source_kinds"]),
         "severity_counts": dict(sorted(values["severity_counts"].items())),
         "category_counts": dict(sorted(values["category_counts"].items())),
         "interpretation": "Upstream alert totals; not a count of distinct or confirmed intrusions."}
        for service, values in sorted(groups.items())
    ]
