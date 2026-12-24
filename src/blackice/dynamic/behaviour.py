"""Scope events to the sample's process tree and turn them into findings."""

import re
from collections.abc import Callable

from pydantic import BaseModel

from blackice.code import CodeInfo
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


def guest_name(name: str) -> str:
    """The file name a sample gets inside the guest."""
    return "".join(c for c in name if c.isalnum() or c in "._-") or "sample.exe"


def _base(path: str) -> str:
    return path.rsplit("\\", 1)[-1].lower()


def _key(guid: str, pid: int) -> str:
    return guid or str(pid)


def scope(events: list[Event], name: str, sha256: str) -> Behaviour:
    names = {name.lower(), guest_name(name).lower()}
    # Sysmon and the Security log both report a new process. Sysmon says more, so it wins.
    known = {e.pid for e in events if e.kind == "process_create" and e.guid}
    events = [e for e in events if e.kind != "process_create" or e.guid or e.pid not in known]
    creations = [e for e in events if e.kind == "process_create"]

    def is_sample(e: Event) -> bool:
        if sha256.upper() in e.get("Hashes").upper() or _base(e.image) in names:
            return True
        # A DLL runs inside rundll32.
        command = e.get("CommandLine").lower()
        return _base(e.image) == "rundll32.exe" and any(n in command for n in names)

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


def locate_calls(behaviour: Behaviour, name: str, image_base: int, code: CodeInfo | None) -> None:
    """Name the sample's function behind each traced API call, from its return address."""
    names = {name.lower(), guest_name(name).lower()}
    functions = code.functions if code else []
    for e in behaviour.events:
        if e.kind != "api_call" or not e.get("Offset") or _base(e.image) not in names:
            continue
        address = image_base + int(e.get("Offset"))
        e.data["Address"] = f"{address:#x}"
        for f in functions:
            if any(b.start <= address <= b.end for b in f.blocks) or (
                f.address <= address < f.address + f.size
            ):
                e.data["Function"] = f.name
                break


def _call(e: Event) -> str:
    where = " in ".join(v for v in (e.get("Address"), e.get("Function")) if v)
    return f"{e.get('Api')}({e.get('Arguments')}){f' from {where}' if where else ''}"


def _describe(e: Event) -> str:
    detail = {
        "api_call": _call(e),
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


def _called(*names: str, remote: bool = False, argument: str = "") -> Callable[[Event], object]:
    """Match traced calls. `remote` wants another process as the target."""

    def matches(e: Event) -> bool:
        return (
            e.kind == "api_call"
            and e.get("Api") in names
            and (not remote or bool(e.get("TargetProcessId")))
            and bool(re.search(argument, e.get("Arguments")))
        )

    return matches


NETWORK_CALLS = (
    "Internet",
    "Http",
    "WinHttp",
    "URLDownload",
    "getaddrinfo",
    "GetAddrInfo",
    "gethost",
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
        "Another process opened, seen through ETW",
        Severity.LOW,
        ("T1057",),
        lambda e: e.kind == "api_open_process" and e.get("TargetProcessId") != str(e.pid),
    ),
    (
        "api-remote-write",
        "Memory of another process written",
        Severity.MEDIUM,
        ("T1055",),
        _called("WriteProcessMemory", remote=True),
    ),
    (
        "api-remote-thread",
        "Thread started in another process",
        Severity.HIGH,
        ("T1055",),
        _called("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", remote=True),
    ),
    (
        "api-hollowing",
        "Image unmapped from another process",
        Severity.HIGH,
        ("T1055.012",),
        _called("NtUnmapViewOfSection", remote=True),
    ),
    (
        "api-executable-memory",
        "Memory made writable and executable",
        Severity.LOW,
        ("T1027.002",),
        _called("VirtualProtect", "VirtualProtectEx", "VirtualAllocEx", argument=r"protect=0x40\b"),
    ),
    (
        "api-hook",
        "Keyboard or mouse hook installed",
        Severity.MEDIUM,
        ("T1056.001",),
        _called("SetWindowsHookExA", "SetWindowsHookExW", argument=r"^hook=(?:2|7|13|14)\b"),
    ),
    (
        "api-download",
        "File downloaded from a URL",
        Severity.MEDIUM,
        ("T1105",),
        _called("URLDownloadToFileA", "URLDownloadToFileW"),
    ),
    (
        "api-http",
        "HTTP request prepared",
        Severity.LOW,
        ("T1071.001",),
        _called(
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "HttpOpenRequestA",
            "HttpOpenRequestW",
            "WinHttpOpenRequest",
        ),
    ),
    (
        "api-secrets",
        "Stored secrets decrypted",
        Severity.MEDIUM,
        ("T1555",),
        _called("CryptUnprotectData"),
    ),
    (
        "api-debugger-check",
        "Checked for a debugger",
        Severity.LOW,
        ("T1622",),
        _called("IsDebuggerPresent", "CheckRemoteDebuggerPresent"),
    ),
)


def _access(event: Event) -> int:
    try:
        return int(event.get("GrantedAccess") or "0", 0)
    except ValueError:
        return 0


def findings(behaviour: Behaviour) -> list[Finding]:
    out = []
    children = {(p.parent, p.key) for p in behaviour.processes if p.parent}
    # Starting a process opens it with full access, so that alone says nothing.
    events = [
        e
        for e in behaviour.events
        if e.kind != "process_access"
        or (e.guid, e.get("TargetProcessGUID", "TargetProcessGuid")) not in children
    ]
    for key, title, severity, attack, matches in RULES:
        hits = [e for e in events if matches(e)]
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
        elif e.kind == "api_call" and e.get("Api").startswith(NETWORK_CALLS):
            pairs += [p for p in scan(e.get("Arguments")) if p[0] in {"url", "domain"}]
        for kind, value in pairs:
            if value:
                found.setdefault(
                    (kind, value),
                    IOC(kind=kind, value=value, location=e.record, origin="dynamic"),
                )
    return list(found.values())
