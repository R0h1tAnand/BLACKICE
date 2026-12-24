"""Join what a binary can do to what it was seen doing."""

from blackice.iocs import IOC
from blackice.model import Evidence, EvidenceKind, Finding, Severity

# title, static finding ids (prefixes), runtime finding ids
LINKS: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "injection",
        "Process injection capability confirmed at run time",
        ("api.injection", "code.injection", "capa.inject"),
        (
            "run.injection",
            "run.process-access",
            "run.thread-context",
            "run.tampering",
            "run.api-remote-write",
            "run.api-remote-thread",
            "run.api-hollowing",
        ),
    ),
    (
        "process-access",
        "Process access imports confirmed by observed access",
        ("api.process-access", "api.injection"),
        ("run.lsass", "run.process-access", "run.open-process"),
    ),
    (
        "persistence",
        "Persistence capability confirmed at run time",
        ("api.persistence", "capa.persist"),
        ("run.run-key", "run.service", "run.task"),
    ),
    (
        "network",
        "Network capability confirmed by traffic",
        ("api.network", "api.download", "capa.reference HTTP", "capa.send", "capa.connect"),
        ("run.network", "run.dns", "run.api-http", "run.api-download"),
    ),
    (
        "execution",
        "Process creation capability confirmed",
        ("api.execution", "capa.create process"),
        ("run.lolbin",),
    ),
)


def correlate(
    static: list[Finding], runtime: list[Finding], static_iocs: list[IOC], runtime_iocs: list[IOC]
) -> list[Finding]:
    out = []
    for key, title, capabilities, observations in LINKS:
        before = [f for f in static if f.id.startswith(capabilities)]
        after = [f for f in runtime if f.id in observations]
        if not before or not after:
            continue
        evidence: list[Evidence] = []
        for finding in [*before, *after]:
            evidence += finding.evidence[:6]
        out.append(
            Finding(
                id=f"link.{key}",
                title=title,
                severity=Severity.HIGH
                if any(f.severity.rank >= Severity.MEDIUM.rank for f in after)
                else Severity.MEDIUM,
                source="correlation",
                category="behaviour",
                description=(
                    f"Static: {', '.join(f.title for f in before)}. "
                    f"Observed: {', '.join(f.title for f in after)}."
                ),
                attack=sorted({t for f in [*before, *after] for t in f.attack}),
                evidence=evidence,
            )
        )
    seen = {(i.kind, i.value.lower()): i for i in runtime_iocs}
    for ioc in static_iocs:
        if other := seen.get((ioc.kind, ioc.value.lower())):
            out.append(
                Finding(
                    id=f"link.ioc.{ioc.kind}.{ioc.value}",
                    title=f"Embedded {ioc.kind} was used: {ioc.value}",
                    severity=Severity.HIGH,
                    source="correlation",
                    category="indicator",
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.STRING, location=ioc.location, excerpt=ioc.value
                        ),
                        Evidence(
                            kind=EvidenceKind.EVENT, location=other.location, excerpt=other.value
                        ),
                    ],
                )
            )
    return out
