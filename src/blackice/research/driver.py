"""Kernel driver surface: IOCTL codes, device names and dangerous primitives."""

import re

import capstone
from pydantic import BaseModel

from blackice.code import CodeInfo
from blackice.model import Evidence, EvidenceKind, Finding, Severity
from blackice.pe import PEInfo, load
from blackice.strings import FoundString

METHODS = ("BUFFERED", "IN_DIRECT", "OUT_DIRECT", "NEITHER")
ACCESS = ("ANY", "READ", "WRITE", "READ_WRITE")
CONSTANT = re.compile(r"\b(?:CMP|SUB)\s+[A-Z0-9]+,0x([0-9a-f]{5,8})\b", re.I)


class Ioctl(BaseModel):
    code: int
    device: int
    function: int
    method: str
    access: str
    address: int


def decode(code: int, address: int = 0) -> Ioctl | None:
    """Split a CTL_CODE value, or None when the constant does not look like one."""
    device, access = code >> 16, (code >> 14) & 3
    function, method = (code >> 2) & 0xFFF, code & 3
    # Microsoft device types are small; vendor ones start at 0x8000.
    if not (0 < device < 0x60 or 0x8000 <= device < 0xC000) or function == 0:
        return None
    return Ioctl(
        code=code,
        device=device,
        function=function,
        method=METHODS[method],
        access=ACCESS[access],
        address=address,
    )


def ioctls(data: bytes, code: CodeInfo | None = None) -> list[Ioctl]:
    """Constants compared against in code that decode as I/O control codes."""
    found: dict[int, Ioctl] = {}

    def consider(text: str, address: int) -> None:
        match = CONSTANT.search(text)
        if match and (item := decode(int(match[1], 16), address)):
            found.setdefault(item.code, item)

    if code:
        for function in code.functions:
            for block in function.blocks:
                for line in block.instructions:
                    address, _, text = line.partition("  ")
                    consider(text, int(address, 16))
    else:
        pe = load(data)
        bits = capstone.CS_MODE_64 if pe.OPTIONAL_HEADER.Magic == 0x20B else capstone.CS_MODE_32
        engine = capstone.Cs(capstone.CS_ARCH_X86, bits)
        engine.skipdata = True
        for section in pe.sections:
            if section.Characteristics & 0x20000000:
                base = pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
                for address, _, mnemonic, operands in engine.disasm_lite(section.get_data(), base):
                    consider(f"{mnemonic} {operands.replace(', ', ',')}", address)
    return sorted(found.values(), key=lambda i: i.code)


# imports, title, severity, why
PRIMITIVES = (
    (
        ("MmMapIoSpace", "MmMapIoSpaceEx", "ZwMapViewOfSection"),
        "Physical or section memory mapping",
        Severity.HIGH,
        "If a caller controls the address or size this becomes arbitrary memory access.",
    ),
    (
        ("MmCopyVirtualMemory", "MmCopyMemory", "KeStackAttachProcess"),
        "Cross-process memory access",
        Severity.MEDIUM,
        "Check that the caller is allowed to reach the target process.",
    ),
    (
        ("ZwTerminateProcess", "ZwOpenProcess", "PsLookupProcessByProcessId"),
        "Acts on processes by identifier",
        Severity.MEDIUM,
        "Unchecked, this lets any caller of the device affect protected processes.",
    ),
    (
        ("MmGetSystemRoutineAddress",),
        "Resolves kernel routines at run time",
        Severity.LOW,
        "The import table understates what the driver calls.",
    ),
)


def findings(
    info: PEInfo, data: bytes, found: list[FoundString], code: CodeInfo | None = None
) -> list[Finding]:
    if info.kind != "Driver":
        return []
    out: list[Finding] = []
    imports = {i.name: i for i in info.imports}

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

    def add(
        id: str, title: str, severity: Severity, items: list[Evidence], description: str = ""
    ) -> None:
        out.append(
            Finding(
                id=f"driver.{id}",
                title=title,
                severity=severity,
                source="research",
                category="driver",
                description=description,
                evidence=items,
            )
        )

    for names, title, severity, why in PRIMITIVES:
        if items := evidence(*names):
            add(names[0], title, severity, items, why)

    codes = ioctls(data, code)
    probes = {"ProbeForRead", "ProbeForWrite"} & imports.keys()
    for item in codes:
        text = (
            f"{item.code:#010x} device {item.device:#x} function {item.function:#x} "
            f"METHOD_{item.method} FILE_{item.access}_ACCESS"
        )
        where = [
            Evidence(kind=EvidenceKind.INSTRUCTION, location=f"{item.address:#x}", excerpt=text)
        ]
        if item.method == "NEITHER":
            add(
                f"neither.{item.code:x}",
                f"IOCTL {item.code:#010x} passes raw user pointers",
                Severity.MEDIUM if probes else Severity.HIGH,
                where,
                "METHOD_NEITHER leaves every buffer check to the driver."
                + ("" if probes else " No ProbeForRead or ProbeForWrite is imported."),
            )
        elif item.access == "ANY":
            add(
                f"any.{item.code:x}",
                f"IOCTL {item.code:#010x} needs no access right",
                Severity.LOW,
                where,
                "Any handle to the device can send it.",
            )

    if "IoCreateDevice" in imports and not any("IoCreateDeviceSecure" in n for n in imports):
        devices = [
            Evidence(kind=EvidenceKind.STRING, location=s.location, excerpt=s.value)
            for s in found
            if s.value.startswith(("\\Device\\", "\\DosDevices\\", "\\??\\"))
        ]
        add(
            "device-acl",
            "Device created without an explicit security descriptor",
            Severity.MEDIUM,
            evidence("IoCreateDevice") + devices[:10],
            "The default descriptor may let unprivileged users open the device.",
        )
    return out
