"""Privilege boundaries: what a program exposes to less trusted callers, and service setups."""

import re
from pathlib import Path

from blackice.model import Evidence, EvidenceKind, Finding, Severity
from blackice.pe import PEInfo
from blackice.strings import FoundString


def binary_findings(info: PEInfo, found: list[FoundString]) -> list[Finding]:
    if info.kind == "Driver":
        return []
    imports = {i.name: i for i in info.imports}
    out: list[Finding] = []

    def evidence(*names: str) -> list[Evidence]:
        return [
            Evidence(
                kind=EvidenceKind.IMPORT,
                location=f"IAT {imports[n].address:#x}",
                excerpt=f"{imports[n].dll}!{n}",
            )
            for n in names
            if n in imports
        ]

    def strings(pattern: str) -> list[Evidence]:
        return [
            Evidence(kind=EvidenceKind.STRING, location=s.location, excerpt=s.value[:200])
            for s in found
            if re.search(pattern, s.value, re.I)
        ][:10]

    def add(
        id: str, title: str, severity: Severity, items: list[Evidence], description: str
    ) -> None:
        if items:
            out.append(
                Finding(
                    id=f"surface.{id}",
                    title=title,
                    severity=severity,
                    source="research",
                    category="privilege-boundary",
                    description=description,
                    evidence=items,
                )
            )

    add(
        "service",
        "Runs as a Windows service",
        Severity.INFO,
        evidence("StartServiceCtrlDispatcherA", "StartServiceCtrlDispatcherW"),
        "Services often run as SYSTEM; review every input they accept.",
    )
    if not {"ImpersonateNamedPipeClient", "GetNamedPipeClientProcessId"} & imports.keys():
        add(
            "pipe",
            "Named pipe server that never identifies its client",
            Severity.MEDIUM,
            evidence("CreateNamedPipeA", "CreateNamedPipeW"),
            "No import that would check who connected was found.",
        )
    add(
        "rpc",
        "RPC server interface",
        Severity.INFO,
        evidence("RpcServerListen", "RpcServerRegisterIf2", "RpcServerRegisterIfEx"),
        "Check the interface security callback and registration flags.",
    )
    add(
        "autoelevate",
        "Manifest requests automatic elevation",
        Severity.MEDIUM,
        strings(r"<autoElevate[^>]*>\s*true"),
        "Auto-elevating binaries are a common UAC bypass target.",
    )
    add(
        "admin",
        "Manifest requires administrator rights",
        Severity.INFO,
        strings(r"requireAdministrator"),
        "The process runs elevated.",
    )
    safe = {"SetDefaultDllDirectories", "SetDllDirectoryA", "SetDllDirectoryW"}
    loaders = evidence("LoadLibraryA", "LoadLibraryW")
    if loaders and not safe & imports.keys():
        known = r"^(?:kernel32|ntdll|user32|advapi32|msvcrt|ole32|shell32|ws2_32)\.dll$"
        relative = [e for e in strings(r"^[\w-]+\.dll$") if not re.match(known, e.excerpt, re.I)]
        if relative:
            add(
                "dll-search",
                "Loads libraries by bare name",
                Severity.LOW,
                loaders + relative,
                "Without a restricted search path a planted DLL may be loaded.",
            )
    return out


USER_WRITABLE = re.compile(r"\\(?:users|temp|programdata|appdata)\\|^[a-z]:\\[^\\]+\.exe", re.I)


def _reg_values(text: str) -> dict[str, dict[str, str]]:
    keys: dict[str, dict[str, str]] = {}
    current = ""
    text = re.sub(r"\\\r?\n\s*", "", text)  # hex continuation lines
    for line in text.splitlines():
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            keys[current] = {}
        elif current and (match := re.match(r'"([^"]+)"=(.*)$', line)):
            name, raw = match[1], match[2]
            if raw.startswith('"'):
                value = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            elif raw.startswith(("hex(2):", "hex(1):")):
                blob = bytes(int(b, 16) for b in raw.split(":", 1)[1].split(",") if b.strip())
                value = blob.decode("utf-16-le", "replace").rstrip("\0")
            else:
                value = raw
            keys[current][name] = value
    return keys


def service_findings(export: Path) -> list[Finding]:
    """Audit a `reg export HKLM\\SYSTEM\\CurrentControlSet\\Services` file."""
    raw = export.read_bytes()
    text = raw.decode("utf-16" if raw[:2] == b"\xff\xfe" else "utf-8-sig", "replace")
    out = []
    for key, values in _reg_values(text).items():
        image = values.get("ImagePath", "")
        if not image:
            continue
        name = key.rsplit("\\", 1)[-1]
        account = values.get("ObjectName", "LocalSystem")
        where = Evidence(
            kind=EvidenceKind.SOURCE, location=key, excerpt=f"ImagePath={image} as {account}"
        )
        unquoted = re.match(r'^(?!")([a-z]:\\.*? .*?)\.exe', image, re.I)
        if unquoted and " " in unquoted[1]:
            out.append(
                Finding(
                    id=f"service.unquoted.{name}",
                    title=f"Unquoted service path: {name}",
                    severity=Severity.HIGH if account == "LocalSystem" else Severity.MEDIUM,
                    source="research",
                    category="privilege-boundary",
                    description="Windows may start a program planted earlier in the path.",
                    attack=["T1574.009"],
                    evidence=[where],
                )
            )
        if account == "LocalSystem" and USER_WRITABLE.search(image.strip('"')):
            out.append(
                Finding(
                    id=f"service.writable.{name}",
                    title=f"SYSTEM service runs from a commonly writable folder: {name}",
                    severity=Severity.MEDIUM,
                    source="research",
                    category="privilege-boundary",
                    description="Confirm the folder's permissions on the target.",
                    attack=["T1574.010"],
                    evidence=[where],
                )
            )
    return out
