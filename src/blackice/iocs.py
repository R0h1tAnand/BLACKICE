"""Indicators of compromise pulled from strings and runtime events."""

import ipaddress
import re
from collections.abc import Iterable

from pydantic import BaseModel

from blackice.strings import FoundString

TLDS = (
    "com|net|org|io|ru|cn|info|biz|top|xyz|su|cc|pw|tk|onion|test|example|invalid|co|uk|de|"
    "in|me|online|site|club|shop|app|dev"
)
PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>|^`{}\\]{4,}", re.I),
    "domain": re.compile(rf"\b(?:[a-z0-9-]{{1,63}}\.)+(?:{TLDS})\b", re.I),
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    "email": re.compile(rf"\b[\w.+-]+@(?:[\w-]+\.)+(?:{TLDS})\b", re.I),
    "registry": re.compile(
        r"(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))\\[^\"\r\n]+"
        r"|(?:SOFTWARE|SYSTEM)\\(?:Microsoft|CurrentControlSet|Classes|Policies)\\[^\"\r\n]+",
        re.I,
    ),
    "path": re.compile(r"(?:[a-z]:\\|%[a-z]+%\\)[^\"*?<>|\r\n]{3,}", re.I),
    "pipe": re.compile(r"\\\\\.\\[^\"\r\n]{2,}"),
    "user-agent": re.compile(r"Mozilla/\d\.\d \([^)]*\)[^\"\r\n]*"),
}
# Hosts that appear in most signed or compiled binaries and are not indicators.
BENIGN = (
    "microsoft.com",
    "windows.com",
    "w3.org",
    "digicert.com",
    "verisign.com",
    "globalsign.com",
)


class IOC(BaseModel):
    kind: str
    value: str
    location: str
    origin: str = "static"


def _valid(kind: str, value: str) -> bool:
    if kind == "ipv4":
        try:
            address = ipaddress.IPv4Address(value)
        except ValueError:
            return False
        # Version numbers such as 6.0.0.0 look like addresses.
        return not (address.is_unspecified or address.is_loopback or value.endswith((".0.0", ".0")))
    if kind in {"url", "domain", "email"}:
        lowered = value.lower()
        return not any(lowered == h or f".{h}" in lowered or f"//{h}" in lowered for h in BENIGN)
    return True


def scan(text: str) -> Iterable[tuple[str, str]]:
    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group().rstrip(".,;:) ")
            if _valid(kind, value):
                yield kind, value


def extract(strings: Iterable[FoundString]) -> list[IOC]:
    found: dict[tuple[str, str], IOC] = {}
    for item in strings:
        for kind, value in scan(item.value):
            found.setdefault((kind, value), IOC(kind=kind, value=value, location=item.location))
    return sorted(found.values(), key=lambda i: (i.kind, i.value))
