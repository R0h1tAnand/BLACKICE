"""Write a YARA rule from a sample's own distinctive content, and test rules."""

import re
from pathlib import Path

import capstone
import yara

from blackice.analysis import Analysis
from blackice.pe import load

# Strings that compilers and C runtimes put in every program make poor signatures.
COMMON = re.compile(
    r"!This program|^Rich|^\.(?:text|data|rdata)|^GCC:|Mingw|libgcc|^(?:__|_Z)|msvcrt|api-ms-|"
    r"^(?:KERNEL32|ADVAPI32|USER32)|pseudo relocation|Virtual(?:Query|Protect) failed|_matherr|"
    r"loss of significance|too small to be represented|range error|"
    r"[Aa]rgument (?:domain|singularity)|"
    r"Unknown error|Address %p|R6\d{3}|runtime error|<assembly|</|requestedExecutionLevel",
)


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def code_pattern(data: bytes, address: int, limit: int = 40) -> str:
    """Hex pattern for a function start, wildcarding bytes that move between builds."""
    pe = load(data)
    offset = pe.get_offset_from_rva(address - pe.OPTIONAL_HEADER.ImageBase)
    bits64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    engine = capstone.Cs(
        capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits64 else capstone.CS_MODE_32
    )
    engine.detail = True
    out: list[str] = []
    for instruction in engine.disasm(data[offset : offset + 160], address):
        raw = [f"{b:02X}" for b in instruction.bytes]
        start, size = instruction.disp_offset, instruction.disp_size
        if size == 4:
            raw[start : start + size] = ["??"] * size
        start, size = instruction.imm_offset, instruction.imm_size
        if size >= 4:
            raw[start : start + size] = ["??"] * size
        if len(out) + len(raw) > limit:
            break
        out += raw
        if instruction.mnemonic == "ret":
            break
    return " ".join(out) if len(out) >= 16 else ""


def candidates(analysis: Analysis) -> list[str]:
    """Strings worth matching: indicators first, then other long, specific text."""
    static = [s.value for s in analysis.strings if s.kind in {"ascii", "utf16"}]
    indicators = [i.value for i in analysis.iocs]
    chosen = [v for v in static if any(i in v for i in indicators)]
    # Free text is a weaker signature, so it only fills in when indicators are scarce.
    if len(set(chosen)) < 3:
        chosen += [v for v in static if 10 <= len(v) <= 120 and " " in v]
    imported = {i.name for i in analysis.pe.imports} | {i.dll for i in analysis.pe.imports}
    return list(dict.fromkeys(v for v in chosen if v not in imported and not COMMON.search(v)))[:20]


def generate(analysis: Analysis, data: bytes) -> str:
    name = re.sub(r"\W", "_", f"blackice_{analysis.pe.sha256[:12]}")
    strings = [
        f'        $s{n} = "{_quote(v)}" ascii wide' for n, v in enumerate(candidates(analysis))
    ]
    text_count = len(strings)
    if analysis.code:
        top = max(analysis.code.functions, key=lambda f: f.score, default=None)
        if top and top.score and (pattern := code_pattern(data, top.address)):
            strings.append(f"        // {top.name} at {top.address:#x}")
            strings.append(f"        $code = {{ {pattern} }}")
    has_code = any("$code" in s for s in strings)

    clauses = []
    if text_count:
        clauses.append(f"{max(min(text_count, 2), (text_count + 1) // 2)} of ($s*)")
    if has_code:
        clauses.append("$code")
    if not clauses:
        clauses.append(f'pe.imphash() == "{analysis.pe.imphash}"')
    condition = " or ".join(clauses)

    lines = ['import "pe"', ""] if "pe." in condition else []
    lines += [
        f"rule {name}",
        "{",
        "    meta:",
        f'        description = "Generated from {_quote(analysis.name)}; review before use"',
        f'        sha256 = "{analysis.pe.sha256}"',
        f'        date = "{analysis.created:%Y-%m-%d}"',
    ]
    if strings:
        lines += ["    strings:", *strings]
    lines += [
        "    condition:",
        f"        uint16(0) == 0x5A4D and filesize < {max(len(data) * 4, 1 << 20)} and "
        f"({condition})",
        "}",
        "",
    ]
    return "\n".join(lines)


def test(rule: str, files: list[Path]) -> dict[str, list[str]]:
    """Matching rule names per file. Raises yara.SyntaxError on a bad rule."""
    compiled = yara.compile(source=rule, includes=False)
    return {str(f): [m.rule for m in compiled.match(str(f), timeout=60)] for f in files}
