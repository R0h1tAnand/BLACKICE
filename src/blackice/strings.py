"""Static strings with locations, plus FLOSS for obfuscated ones."""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from blackice import pe as pe_module

ASCII = re.compile(rb"[\x20-\x7e]{5,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
LIMIT = 20_000


class FoundString(BaseModel):
    value: str
    kind: str  # ascii, utf16, stack, tight, decoded
    offset: int = -1
    address: int = 0

    @property
    def location(self) -> str:
        if self.address:
            return f"{self.address:#x}"
        return f"file offset {self.offset:#x}"


def static(data: bytes) -> list[FoundString]:
    pe = pe_module.load(data)
    base = pe.OPTIONAL_HEADER.ImageBase

    def address(offset: int) -> int:
        rva = pe.get_rva_from_offset(offset)
        return base + rva if rva is not None else 0

    found: list[FoundString] = []
    for pattern, kind, codec in ((ASCII, "ascii", "ascii"), (UTF16, "utf16", "utf-16-le")):
        for match in pattern.finditer(data):
            if len(found) >= LIMIT:
                break
            found.append(
                FoundString(
                    value=match.group().decode(codec),
                    kind=kind,
                    offset=match.start(),
                    address=address(match.start()),
                )
            )
    return sorted(found, key=lambda s: s.offset)


def parse_floss(document: dict[str, Any]) -> list[FoundString]:
    groups = document.get("strings", {})
    found = []
    for key, kind, field in (
        ("stack_strings", "stack", "function"),
        ("tight_strings", "tight", "function"),
        ("decoded_strings", "decoded", "decoding_routine"),
    ):
        for item in groups.get(key, []):
            found.append(FoundString(value=item["string"], kind=kind, address=item.get(field, 0)))
    return found


def floss(path: Path, timeout: int = 600) -> list[FoundString]:
    """Run FLOSS for stack, tight and decoded strings. Raises RuntimeError on failure."""
    command = [sys.executable, "-m", "floss.main", "-j", "-q", "--only", "stack", "tight"]
    command += ["decoded", "--", str(path)]
    try:
        done = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"FLOSS exceeded {timeout} seconds") from error
    if done.returncode:
        tail = done.stderr.decode(errors="replace").strip().splitlines()[-1:]
        raise RuntimeError(f"FLOSS failed: {' '.join(tail)}")
    return parse_floss(json.loads(done.stdout))
