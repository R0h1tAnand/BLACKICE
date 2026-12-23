"""Capability identification with Mandiant capa."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from blackice import paths
from blackice.model import Evidence, EvidenceKind, Finding, Severity

NOTABLE = {
    "anti-analysis": Severity.MEDIUM,
    "collection": Severity.MEDIUM,
    "communication": Severity.LOW,
    "impact": Severity.MEDIUM,
    "load-code": Severity.MEDIUM,
    "persistence": Severity.MEDIUM,
}


def run(path: Path, timeout: int = 900) -> dict[str, Any]:
    if not paths.capa_rules().is_dir():
        raise RuntimeError("capa rules are missing; run `blackice setup`")
    command = [sys.executable, "-m", "capa.main", "-j", "-r", str(paths.capa_rules())]
    command += ["-s", str(paths.capa_signatures()), "--", str(path)]
    try:
        done = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"capa exceeded {timeout} seconds") from error
    if done.returncode:
        tail = done.stderr.decode(errors="replace").strip().splitlines()[-1:]
        raise RuntimeError(f"capa failed: {' '.join(tail)}")
    document: dict[str, Any] = json.loads(done.stdout)
    return document


def _locations(rule: dict[str, Any]) -> list[str]:
    found = []
    for address, _ in rule.get("matches", []):
        value = address.get("value")
        if isinstance(value, int):
            found.append(f"{value:#x}")
    return found


def findings(document: dict[str, Any]) -> list[Finding]:
    out = []
    for name, rule in sorted(document.get("rules", {}).items()):
        meta = rule["meta"]
        namespace = meta.get("namespace", "")
        if meta.get("lib") or meta.get("is_subscope_rule") or not namespace:
            continue
        top = namespace.split("/")[0]
        out.append(
            Finding(
                id=f"capa.{name}",
                title=name,
                severity=NOTABLE.get(top, Severity.INFO),
                source="capa",
                category="capability",
                description=namespace,
                attack=[a["id"] for a in meta.get("attack", []) if a.get("id")],
                evidence=[
                    Evidence(kind=EvidenceKind.CAPABILITY, location=where, excerpt=name)
                    for where in _locations(rule)[:20] or ["whole file"]
                ],
            )
        )
    return out
