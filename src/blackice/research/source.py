"""Memory-safety review of C and C++ source. It points at lines to read; it proves nothing."""

import re
from pathlib import Path

from blackice.model import Evidence, EvidenceKind, Finding, Severity

SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"}
LITERAL = r'(?:L?""|_T\(""\)|TEXT\(""\))'
# id, pattern, severity, title. Patterns run on code with comments and string bodies blanked.
RULES: tuple[tuple[str, str, Severity, str], ...] = (
    ("gets", r"\bgets\s*\(", Severity.HIGH, "gets cannot bound its input"),
    (
        "strcpy",
        r"\b(?:strcpy|strcat|wcscpy|wcscat|lstrcpy[AW]?|lstrcat[AW]?)\s*\("
        rf"(?![^;]*,\s*{LITERAL}\s*\))",
        Severity.HIGH,
        "Unbounded string copy",
    ),
    ("sprintf", r"\b(?:sprintf|vsprintf|wsprintf[AW]?)\s*\(", Severity.MEDIUM, "Unbounded format"),
    (
        "scanf",
        r'\b[fs]?scanf\s*\([^;]*"[^"\n]*%s',
        Severity.HIGH,
        "scanf %s without a field width",
    ),
    (
        "format",
        r"\b(?:printf|syslog)\s*\(\s*[A-Za-z_][\w.\->\[\]]*\s*\)",
        Severity.HIGH,
        "Format string is not a literal",
    ),
    (
        "copy-length",
        r"\b(?:memcpy|memmove|RtlCopyMemory|RtlMoveMemory|CopyMemory)\s*\("
        r"(?![^;]*,\s*(?:sizeof\b[^;]*|\d+|0x[0-9a-fA-F]+)\s*\)\s*;)",
        Severity.MEDIUM,
        "Copy length is not a constant",
    ),
    (
        "alloc-math",
        r"\b(?:malloc|alloca|HeapAlloc|ExAllocatePool\w*)\s*\([^;]*[A-Za-z_]\w*\s*[*+]\s*"
        r"[A-Za-z_]",
        Severity.MEDIUM,
        "Allocation size arithmetic can overflow",
    ),
    ("alloca", r"\b(?:alloca|_alloca)\s*\(", Severity.LOW, "Stack allocation of dynamic size"),
    (
        "command",
        r"\b(?:system|popen|_popen|WinExec)\s*\(\s*(?![\"L])[A-Za-z_]",
        Severity.HIGH,
        "Command built at run time",
    ),
    (
        "neither",
        r"\bType3InputBuffer\b|\bUserBuffer\b",
        Severity.MEDIUM,
        "Raw user pointer in a driver; probe it and capture it once",
    ),
)
BLANK = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)


def _blank(match: re.Match[str]) -> str:
    text = match[0]
    if text.startswith('"'):
        # Keep format specifiers: one rule needs to see them.
        return '"' + ("%s" if re.search(r"(?<!%)%s", text) else "") + '"'
    return "\n" * text.count("\n") + " "


def audit_text(text: str, name: str) -> list[Finding]:
    code = BLANK.sub(_blank, text)
    lines = text.splitlines()
    out = []
    for key, pattern, severity, title in RULES:
        numbers = sorted({code.count("\n", 0, m.start()) + 1 for m in re.finditer(pattern, code)})
        if numbers:
            out.append(
                Finding(
                    id=f"source.{key}.{name}",
                    title=f"{title} in {name}",
                    severity=severity,
                    source="research",
                    category="memory-safety",
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.SOURCE,
                            location=f"{name}:{n}",
                            excerpt=lines[n - 1].strip()[:200] or title,
                        )
                        for n in numbers[:50]
                    ],
                )
            )
    return out


def audit(root: Path) -> list[Finding]:
    files = [root] if root.is_file() else sorted(root.rglob("*"))
    out = []
    for path in files[:5000]:
        if path.suffix.lower() in SUFFIXES and path.is_file() and path.stat().st_size < 2_000_000:
            name = str(path.relative_to(root)) if root.is_dir() else path.name
            out += audit_text(path.read_text(errors="replace"), name)
    return sorted(out, key=lambda f: (-f.severity.rank, f.id))
