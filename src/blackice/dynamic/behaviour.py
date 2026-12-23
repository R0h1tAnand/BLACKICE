"""Scope events to the sample's process tree and turn them into findings."""

import re

from pydantic import BaseModel

from blackice.dynamic.events import Event
from blackice.iocs import IOC, scan
from blackice.model import Evidence, EvidenceKind, Finding, Severity


class Process(BaseModel):
    key: str
    parent: str = ""
    pid: int
    image: str
    command_line: str = ""


class Behaviour(BaseModel):
    events: list[Event]
    processes: list[Process]
    # False when the sample's own process was not found and every event is shown.
    scoped: bool


def _key(guid: str, pid: int) -> str:
    return guid or str(pid)


def scope(events: list[Event], name: str, sha256: str) -> Behaviour:
    creations = [e for e in events if e.kind == "process_create"]

    def is_sample(e: Event) -> bool:
        base = e.image.rsplit("\\", 1)[-1].lower()
        return sha256.upper() in e.get("Hashes").upper() or base == name.lower()

    tree: set[str] = set()
    processes: dict[str, Process] = {}
    for e in sorted(creations, key=lambda e: e.time):
        key = _key(e.guid, e.pid)
        parent = e.get("ParentProcessGuid") or e.get("ParentProcessId")
        if is_sample(e) or parent in tree:
            tree.add(key)
            processes[key] = Process(
                key=key,
                parent=parent if parent in tree else "",
                pid=e.pid,
                image=e.image,
                command_line=e.get("CommandLine"),
            )
    if not tree:
        for e in creations:
            key = _key(e.guid, e.pid)
            processes[key] = Process(
                key=key,
                parent=e.get("ParentProcessGuid") or e.get("ParentProcessId"),
                pid=e.pid,
                image=e.image,
                command_line=e.get("CommandLine"),
            )
        return Behaviour(events=events, processes=list(processes.values()), scoped=False)
    pids = {p.pid for p in processes.values()}
    kept = [e for e in events if (e.guid in tree) or (not e.guid and e.pid in pids)]
    return Behaviour(events=kept, processes=list(processes.values()), scoped=True)


def _describe(e: Event) -> str:
    detail = {
        "process_create": e.get("CommandLine") or e.image,
        "network_connect": f"{e.get('DestinationIp')}:{e.get('DestinationPort')} "
        f"{e.get('DestinationHostname')}".strip(),
        "dns_query": e.get("QueryName"),
        "registry_set": f"{e.get('TargetObject')} = {e.get('Details')}",
        "file_create": e.get("TargetFilename"),
        "file_delete": e.get("TargetFilename"),
        "remote_thread": f"thread in {e.get('TargetImage')}",
        "process_access": f"{e.get('TargetImage')} with access {e.get('GrantedAccess')}",
        "driver_load": e.get("ImageLoaded"),
        "service_install": f"{e.get('ServiceName')} {e.get('ImagePath', 'ServiceFileName')}",
        "task_create": e.get("TaskName"),
        "script_block": e.get("ScriptBlockText"),
    }.get(e.kind, "")
    return (detail or " ".join(f"{k}={v}" for k, v in e.data.items()) or e.kind)[:400]


describe = _describe

LOLBINS = re.compile(
    r"\\(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|"
    r"schtasks|wmic|net|net1|vssadmin|bcdedit)\.exe$",
    re.I,
)


# key, title, severity, ATT&CK, predicate
RULES = (
    (
        "injection",
        "Remote thread created in another process",
        Severity.HIGH,
        ("T1055",),
        lambda e: e.kind == "remote_thread" and e.get("SourceImage") != e.get("TargetImage"),
    ),
    (
        "lsass",
        "LSASS memory opened",
        Severity.HIGH,
        ("T1003.001",),
        lambda e: (
            e.kind == "process_access"
            and e.get("TargetImage").lower().endswith("\\lsass.exe")
            and _access(e) & 0x10
        ),
    ),
    (
        "process-access",
        "Another process opened with write or thread rights",
        Severity.MEDIUM,
        ("T1055",),
        lambda e: e.kind == "process_access" and _access(e) & (0x2 | 0x8 | 0x20),
    ),
    (
        "thread-context",
        "Thread context changed",
        Severity.MEDIUM,
        ("T1055.003",),
        lambda e: e.kind == "api_set_thread_context",
    ),
    (
        "run-key",
        "Autostart registry value written",
        Severity.HIGH,
        ("T1547.001",),
        lambda e: (
            e.kind == "registry_set"
            and re.search(r"\\CurrentVersion\\(Run|RunOnce)\\", e.get("TargetObject"), re.I)
        ),
    ),
    (
        "service",
        "Service installed",
        Severity.HIGH,
        ("T1543.003",),
        lambda e: (
            e.kind == "service_install"
            or (
                e.kind == "registry_set"
                and re.search(r"\\Services\\[^\\]+\\ImagePath$", e.get("TargetObject"), re.I)
            )
        ),
    ),
    (
        "task",
        "Scheduled task created",
        Severity.MEDIUM,
        ("T1053.005",),
        lambda e: e.kind == "task_create",
    ),
    (
        "dropped",
        "Executable or script written to disk",
        Severity.MEDIUM,
        ("T1105",),
        lambda e: (
            e.kind == "file_create"
            and re.search(r"\.(exe|dll|sys|scr|ps1|vbs|js|bat|hta)$", e.get("TargetFilename"), re.I)
        ),
    ),
    (
        "lolbin",
        "Windows scripting or system tool launched",
        Severity.MEDIUM,
        ("T1059",),
        lambda e: e.kind == "process_create" and LOLBINS.search(e.image),
    ),
    (
        "network",
        "Network connection",
        Severity.LOW,
        ("T1071",),
        lambda e: e.kind == "network_connect",
    ),
    ("dns", "DNS lookup", Severity.LOW, ("T1071.004",), lambda e: e.kind == "dns_query"),
    (
        "driver",
        "Driver loaded",
        Severity.HIGH,
        ("T1543.003",),
        lambda e: e.kind == "driver_load",
    ),
    (
        "tampering",
        "Process image tampering",
        Severity.HIGH,
        ("T1055.012",),
        lambda e: e.kind == "process_tampering",
    ),
    (
        "open-process",
        "OpenProcess observed through ETW",
        Severity.LOW,
        ("T1057",),
        lambda e: e.kind == "api_open_process",
    ),
)


def _access(event: Event) -> int:
    try:
        return int(event.get("GrantedAccess") or "0", 0)
    except ValueError:
        return 0


def findings(behaviour: Behaviour) -> list[Finding]:
    out = []
    for key, title, severity, attack, matches in RULES:
        hits = [e for e in behaviour.events if matches(e)]
        if hits:
            out.append(
                Finding(
                    id=f"run.{key}",
                    title=title,
                    severity=severity,
                    source="dynamic",
                    category="behaviour",
                    attack=list(attack),
                    evidence=[
                        Evidence(kind=EvidenceKind.EVENT, location=e.record, excerpt=_describe(e))
                        for e in hits[:50]
                    ],
                )
            )
    return out


def indicators(behaviour: Behaviour) -> list[IOC]:
    found: dict[tuple[str, str], IOC] = {}
    for e in behaviour.events:
        pairs: list[tuple[str, str]] = []
        if e.kind == "dns_query" and e.get("QueryName"):
            pairs.append(("domain", e.get("QueryName")))
        elif e.kind == "network_connect" and e.get("DestinationIp"):
            pairs.append(("ipv4", e.get("DestinationIp")))
        elif e.kind == "registry_set":
            pairs.append(("registry", e.get("TargetObject")))
        elif e.kind == "file_create":
            pairs.append(("path", e.get("TargetFilename")))
        elif e.kind in {"process_create", "script_block"}:
            pairs += list(scan(e.get("CommandLine", "ScriptBlockText")))
        for kind, value in pairs:
            if value:
                found.setdefault(
                    (kind, value),
                    IOC(kind=kind, value=value, location=e.record, origin="dynamic"),
                )
    return list(found.values())
