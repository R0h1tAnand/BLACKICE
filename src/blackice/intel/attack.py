"""Map findings onto MITRE ATT&CK."""

import json

from pydantic import BaseModel

from blackice import paths
from blackice.model import Finding, Severity


class Technique(BaseModel):
    id: str
    name: str
    tactics: list[str]
    severity: Severity
    findings: list[str]


def table() -> dict[str, dict[str, object]]:
    if not paths.attack_data().is_file():
        return {}
    data: dict[str, dict[str, object]] = json.loads(paths.attack_data().read_text())
    return data


def techniques(findings: list[Finding]) -> list[Technique]:
    known = table()
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        for technique in finding.attack:
            grouped.setdefault(technique, []).append(finding)
    out = []
    for key, items in sorted(grouped.items()):
        entry = known.get(key, {})
        tactics = entry.get("tactics", [])
        out.append(
            Technique(
                id=key,
                name=str(entry.get("name", key)),
                tactics=list(tactics) if isinstance(tactics, list) else [],
                severity=max((f.severity for f in items), key=lambda s: s.rank),
                findings=[f.id for f in items],
            )
        )
    return out
