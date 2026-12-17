"""Offline dependency context and curated runbook retrieval."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from .contracts import InputError, exact, identifier, json_rows

RUNBOOKS = {
    "ids_review": ("RB-IDS", "Review existing intrusion-detection alerts, validate source provenance and document the analyst conclusion through the authorized incident process."),
    "policy_review": ("RB-POLICY", "Verify authorized business activity and review existing identity and access-control alerts with the service owner."),
    "availability_review": ("RB-AVAIL", "Review service health, capacity and recent approved changes using existing monitoring dashboards."),
    "telemetry_review": ("RB-LOG", "Validate telemetry completeness and collector health before making security conclusions."),
}


@dataclass(frozen=True)
class Inventory:
    services: dict[str, frozenset[str]]

    @classmethod
    def load(cls, path: Path) -> Inventory:
        services: dict[str, frozenset[str]] = {}
        for row in json_rows(path):
            exact(row, {"service", "depends_on"})
            service = identifier(row["service"])
            deps = row["depends_on"]
            if service in services or len(services) >= 10_000:
                raise InputError("duplicate service or inventory limit exceeded")
            if not isinstance(deps, list) or len(deps) > 100:
                raise InputError("invalid dependency list")
            parsed = frozenset(identifier(dep) for dep in deps)
            if service in parsed or len(parsed) != len(deps):
                raise InputError("self or duplicate dependency")
            services[service] = parsed
        if any(dep not in services for deps in services.values() for dep in deps):
            raise InputError("dependency not declared in inventory")
        return cls(services)

    def context(self, service: str, category: str) -> dict:
        """Return bounded context from an approved inventory; no discovery."""
        if service not in self.services:
            raise InputError("service absent from approved inventory")
        code, guidance = RUNBOOKS[category]
        return {"dependency_count": len(self.services[service]), "runbook": code, "guidance": guidance}
