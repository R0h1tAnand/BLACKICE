"""PE structural analysis."""

import hashlib
import math
from collections import Counter
from datetime import UTC, datetime

import pefile
from pydantic import BaseModel

from blackice.apis import BEHAVIOURS
from blackice.model import Evidence, EvidenceKind, Finding, Severity

PACKER_SECTIONS = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    ".themida": "Themida",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".petite": "Petite",
    ".nsp0": "NsPack",
}
SCN_EXEC, SCN_WRITE, SCN_READ = 0x20000000, 0x80000000, 0x40000000
MITIGATIONS = {
    "ASLR": 0x0040,
    "High entropy ASLR": 0x0020,
    "DEP": 0x0100,
    "Control Flow Guard": 0x4000,
    "Force integrity": 0x0080,
}


class NotPE(ValueError):
    """The input is not a parseable PE file."""


class Section(BaseModel):
    name: str
    address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    entropy: float
    permissions: str


class Import(BaseModel):
    dll: str
    name: str
    address: int
    delayed: bool = False


class Export(BaseModel):
    name: str
    ordinal: int
    address: int
    forwarder: str = ""


class Resource(BaseModel):
    type: str
    name: str
    language: int
    offset: int
    size: int
    entropy: float
    magic: str = ""


class PEInfo(BaseModel):
    md5: str
    sha1: str
    sha256: str
    imphash: str
    size: int
    machine: str
    bits: int
    subsystem: str
    kind: str
    timestamp: str
    image_base: int
    entry_point: int
    linker: str
    dos: dict[str, int]
    nt: dict[str, int]
    mitigations: dict[str, bool]
    signed: bool
    debug_path: str = ""
    rich_hash: str = ""
    sections: list[Section]
    imports: list[Import]
    exports: list[Export]
    resources: list[Resource]
    tls_callbacks: list[int]
    overlay_offset: int = 0
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    entropy: float
    entropy_map: list[float]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return round(-sum(n / total * math.log2(n / total) for n in Counter(data).values()), 3)


def _text(value: bytes | None) -> str:
    return (value or b"").rstrip(b"\0").decode("utf-8", "replace")


def _magic(data: bytes) -> str:
    for prefix, name in (
        (b"MZ", "PE executable"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"Rar!", "RAR archive"),
        (b"7z\xbc\xaf", "7z archive"),
        (b"%PDF", "PDF"),
        (b"\x7fELF", "ELF"),
    ):
        if data.startswith(prefix):
            return name
    return ""


def load(data: bytes) -> pefile.PE:
    try:
        return pefile.PE(data=data)
    except pefile.PEFormatError as error:
        raise NotPE(str(error)) from error


def _resources(pe: pefile.PE, data: bytes) -> list[Resource]:
    found: list[Resource] = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return found
    for kind in root.entries:
        label = str(kind.name) if kind.name else pefile.RESOURCE_TYPE.get(kind.id, str(kind.id))
        for item in getattr(getattr(kind, "directory", None), "entries", []):
            for language in getattr(getattr(item, "directory", None), "entries", []):
                entry = language.data.struct
                offset = pe.get_offset_from_rva(entry.OffsetToData)
                blob = data[offset : offset + entry.Size]
                found.append(
                    Resource(
                        type=label.removeprefix("RT_"),
                        name=str(item.name or item.id),
                        language=language.id or 0,
                        offset=offset,
                        size=entry.Size,
                        entropy=entropy(blob),
                        magic=_magic(blob),
                    )
                )
    return found


def parse(data: bytes) -> PEInfo:
    pe = load(data)
    header, optional = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    base = optional.ImageBase

    sections = [
        Section(
            name=_text(s.Name),
            address=base + s.VirtualAddress,
            virtual_size=s.Misc_VirtualSize,
            raw_offset=s.PointerToRawData,
            raw_size=s.SizeOfRawData,
            entropy=entropy(s.get_data()),
            permissions="".join(
                flag if s.Characteristics & bit else "-"
                for flag, bit in (("r", SCN_READ), ("w", SCN_WRITE), ("x", SCN_EXEC))
            ),
        )
        for s in pe.sections
    ]

    imports: list[Import] = []
    for attribute, delayed in (
        ("DIRECTORY_ENTRY_IMPORT", False),
        ("DIRECTORY_ENTRY_DELAY_IMPORT", True),
    ):
        for library in getattr(pe, attribute, []):
            for symbol in library.imports:
                imports.append(
                    Import(
                        dll=_text(library.dll),
                        name=_text(symbol.name) or f"#{symbol.ordinal}",
                        address=symbol.address,
                        delayed=delayed,
                    )
                )

    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    exports = [
        Export(
            name=_text(s.name) or f"#{s.ordinal}",
            ordinal=s.ordinal,
            address=base + s.address,
            forwarder=_text(s.forwarder),
        )
        for s in (export_dir.symbols if export_dir else [])
    ]

    callbacks: list[int] = []
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls and tls.struct.AddressOfCallBacks:
        rva = tls.struct.AddressOfCallBacks - base
        read = (
            pe.get_qword_at_rva
            if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
            else (pe.get_dword_at_rva)
        )
        width = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
        while len(callbacks) < 64 and (value := read(rva + width * len(callbacks))):
            callbacks.append(value)

    security = optional.DATA_DIRECTORY[4]
    signed = bool(security.VirtualAddress and security.Size)
    end = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections), default=len(data))
    overlay = data[end:]
    if signed and security.VirtualAddress >= end:
        overlay = data[end : security.VirtualAddress]

    debug_path = ""
    for debug in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        if path := getattr(debug.entry, "PdbFileName", None):
            debug_path = _text(path)

    characteristics = header.Characteristics
    subsystem = pefile.SUBSYSTEM_TYPE.get(optional.Subsystem, "unknown")
    subsystem = subsystem.removeprefix("IMAGE_SUBSYSTEM_")
    kind = "DLL" if characteristics & 0x2000 else "EXE"
    if subsystem == "NATIVE" and any(
        i.dll.lower() in {"ntoskrnl.exe", "hal.dll", "wdfldr.sys"} for i in imports
    ):
        kind = "Driver"

    step = max(len(data) // 256, 256)
    machine = pefile.MACHINE_TYPE.get(header.Machine, hex(header.Machine))
    return PEInfo(
        md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        imphash=pe.get_imphash(),
        size=len(data),
        machine=machine.removeprefix("IMAGE_FILE_MACHINE_"),
        bits=64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32,
        subsystem=subsystem,
        kind=kind,
        timestamp=datetime.fromtimestamp(header.TimeDateStamp, UTC).isoformat(),
        image_base=base,
        entry_point=base + optional.AddressOfEntryPoint if optional.AddressOfEntryPoint else 0,
        linker=f"{optional.MajorLinkerVersion}.{optional.MinorLinkerVersion}",
        dos={"e_magic": pe.DOS_HEADER.e_magic, "e_lfanew": pe.DOS_HEADER.e_lfanew},
        nt={
            "Signature": pe.NT_HEADERS.Signature,
            "NumberOfSections": header.NumberOfSections,
            "Characteristics": characteristics,
            "SizeOfImage": optional.SizeOfImage,
            "SizeOfHeaders": optional.SizeOfHeaders,
            "SectionAlignment": optional.SectionAlignment,
            "FileAlignment": optional.FileAlignment,
            "CheckSum": optional.CheckSum,
            "DllCharacteristics": optional.DllCharacteristics,
        },
        mitigations={
            name: bool(optional.DllCharacteristics & bit) for name, bit in MITIGATIONS.items()
        },
        signed=signed,
        debug_path=debug_path,
        rich_hash=pe.get_rich_header_hash() or "",
        sections=sections,
        imports=imports,
        exports=exports,
        resources=_resources(pe, data),
        tls_callbacks=callbacks,
        overlay_offset=end if overlay else 0,
        overlay_size=len(overlay),
        overlay_entropy=entropy(overlay),
        entropy=entropy(data),
        entropy_map=[entropy(data[i : i + step]) for i in range(0, len(data), step)],
    )


def _section_of(info: PEInfo, address: int) -> Section | None:
    for section in info.sections:
        if section.address <= address < section.address + max(section.virtual_size, 1):
            return section
    return None


def _describe(section: Section) -> str:
    return (
        f"{section.name} {section.permissions} virtual {section.virtual_size:#x} "
        f"raw {section.raw_size:#x} entropy {section.entropy}"
    )


def findings(info: PEInfo) -> list[Finding]:
    out: list[Finding] = []

    def add(
        id: str,
        title: str,
        severity: Severity,
        evidence: list[Evidence],
        description: str = "",
        attack: tuple[str, ...] = (),
        category: str = "structure",
    ) -> None:
        out.append(
            Finding(
                id=id,
                title=title,
                severity=severity,
                source="pe",
                description=description,
                category=category,
                attack=list(attack),
                evidence=evidence,
            )
        )

    def section_evidence(section: Section) -> Evidence:
        return Evidence(
            kind=EvidenceKind.SECTION,
            location=f"{section.address:#x}",
            excerpt=_describe(section),
        )

    for s in info.sections:
        executable = "x" in s.permissions
        if executable and "w" in s.permissions:
            add(
                f"pe.wx.{s.name}",
                f"Writable and executable section {s.name}",
                Severity.HIGH,
                [section_evidence(s)],
                "Code in this section can rewrite itself, as unpacking stubs do.",
                ("T1027.002",),
            )
        if executable and s.entropy >= 7.0:
            add(
                f"pe.entropy.{s.name}",
                f"High entropy code in {s.name}",
                Severity.MEDIUM,
                [section_evidence(s)],
                "Compressed or encrypted code is typical of packed files.",
                ("T1027.002",),
            )
        if executable and s.raw_size == 0 and s.virtual_size:
            add(
                f"pe.empty.{s.name}",
                f"Executable section {s.name} is empty on disk",
                Severity.MEDIUM,
                [section_evidence(s)],
                "The section is filled at run time.",
                ("T1027.002",),
            )
        if packer := PACKER_SECTIONS.get(s.name.lower()):
            add(
                f"pe.packer.{s.name}",
                f"{packer} section name",
                Severity.MEDIUM,
                [section_evidence(s)],
                attack=("T1027.002",),
            )

    if info.entry_point:
        home = _section_of(info, info.entry_point)
        if home is None or "x" not in home.permissions:
            add(
                "pe.entry",
                "Entry point outside executable code",
                Severity.MEDIUM,
                [
                    Evidence(
                        kind=EvidenceKind.HEADER,
                        location=f"{info.entry_point:#x}",
                        excerpt=_describe(home) if home else "entry point is in no section",
                    )
                ],
            )

    if info.tls_callbacks:
        add(
            "pe.tls",
            "TLS callbacks run before the entry point",
            Severity.LOW,
            [
                Evidence(
                    kind=EvidenceKind.FUNCTION, location=f"{address:#x}", excerpt="TLS callback"
                )
                for address in info.tls_callbacks
            ],
            "Compiler runtimes use these too; check what each callback does.",
        )

    if info.overlay_size:
        add(
            "pe.overlay",
            "Data appended after the last section",
            Severity.MEDIUM if info.overlay_entropy >= 7.0 else Severity.INFO,
            [
                Evidence(
                    kind=EvidenceKind.BYTES,
                    location=f"file offset {info.overlay_offset:#x}",
                    excerpt=f"{info.overlay_size} bytes, entropy {info.overlay_entropy}",
                )
            ],
        )

    for r in info.resources:
        where = Evidence(
            kind=EvidenceKind.RESOURCE,
            location=f"file offset {r.offset:#x}",
            excerpt=f"{r.type}/{r.name}: {r.size} bytes, entropy {r.entropy} {r.magic}".strip(),
        )
        if r.magic in {"PE executable", "ELF"}:
            add(
                f"pe.embedded.{r.type}.{r.name}",
                "Executable embedded in a resource",
                Severity.HIGH,
                [where],
                attack=("T1027.009",),
                category="payload",
            )
        elif r.size > 4096 and r.entropy >= 7.2 and r.type not in {"ICON", "BITMAP"}:
            add(
                f"pe.blob.{r.type}.{r.name}",
                "High entropy resource",
                Severity.MEDIUM,
                [where],
                "Possibly an encrypted or compressed payload.",
                ("T1027.009",),
                "payload",
            )

    by_name: dict[str, list[Import]] = {}
    for item in info.imports:
        by_name.setdefault(item.name, []).append(item)
    for behaviour in BEHAVIOURS:
        hits = [i for name in sorted(behaviour.apis & by_name.keys()) for i in by_name[name]]
        if not hits:
            continue
        chained = bool(behaviour.chain) and all(step & by_name.keys() for step in behaviour.chain)
        add(
            f"api.{behaviour.key}",
            behaviour.title,
            Severity.HIGH if chained else behaviour.base,
            [
                Evidence(
                    kind=EvidenceKind.IMPORT,
                    location=f"IAT {i.address:#x}",
                    excerpt=f"{i.dll}!{i.name}",
                )
                for i in hits
            ],
            "The imports cover every step of this technique." if chained else "",
            behaviour.attack,
            "capability",
        )

    if info.imports and len(info.imports) <= 5 and {"GetProcAddress"} & by_name.keys():
        add(
            "pe.few-imports",
            "Very small import table with run-time resolution",
            Severity.MEDIUM,
            [
                Evidence(kind=EvidenceKind.IMPORT, location=f"IAT {i.address:#x}", excerpt=i.name)
                for i in info.imports
            ],
            attack=("T1027.007",),
        )

    missing = [
        name
        for name in ("ASLR", "DEP", "Control Flow Guard")
        if not info.mitigations.get(name, False)
    ]
    if missing:
        add(
            "pe.mitigations",
            f"Built without {', '.join(missing)}",
            Severity.INFO,
            [
                Evidence(
                    kind=EvidenceKind.HEADER,
                    location="OptionalHeader.DllCharacteristics",
                    excerpt=f"{info.nt['DllCharacteristics']:#06x}",
                )
            ],
            category="hardening",
        )
    return out
