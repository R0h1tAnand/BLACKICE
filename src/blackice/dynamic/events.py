"""One event shape for Sysmon, Windows Event Logs, ETW and the guest agent."""

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

MAX_EVENTS = 100_000
# Samples put control characters in names and arguments; XML 1.0 forbids them, even escaped.
ILLEGAL = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]"
    r"|&#(?:x0*(?:[0-8bcef]|1[0-9a-f]|d[89a-f]..|fff[ef])|0*(?:[0-8]|1[124-9]|2\d|3[01]));",
    re.I,
)

SYSMON = {
    1: "process_create",
    3: "network_connect",
    5: "process_terminate",
    6: "driver_load",
    7: "image_load",
    8: "remote_thread",
    10: "process_access",
    11: "file_create",
    12: "registry_key",
    13: "registry_set",
    14: "registry_rename",
    15: "file_stream",
    17: "pipe_create",
    18: "pipe_connect",
    19: "wmi_filter",
    20: "wmi_consumer",
    21: "wmi_binding",
    22: "dns_query",
    23: "file_delete",
    25: "process_tampering",
    26: "file_delete",
}
OTHER = {
    ("Microsoft-Windows-Security-Auditing", 4688): "process_create",
    ("Microsoft-Windows-Security-Auditing", 4697): "service_install",
    ("Microsoft-Windows-Security-Auditing", 4698): "task_create",
    ("Service Control Manager", 7045): "service_install",
    ("Microsoft-Windows-PowerShell", 4104): "script_block",
    # The guest's API tracer, guest/tracer.c.
    ("BLACKICE-Trace", 1): "api_call",
    # ETW: records the call itself, which Sysmon does not.
    ("Microsoft-Windows-Kernel-Audit-API-Calls", 2): "api_terminate_process",
    ("Microsoft-Windows-Kernel-Audit-API-Calls", 4): "api_set_thread_context",
    ("Microsoft-Windows-Kernel-Audit-API-Calls", 5): "api_open_process",
    ("Microsoft-Windows-Kernel-Audit-API-Calls", 6): "api_open_thread",
}


class Event(BaseModel):
    record: str
    time: str = ""
    kind: str
    pid: int = 0
    guid: str = ""
    image: str = ""
    data: dict[str, str] = {}

    def get(self, *names: str) -> str:
        for name in names:
            if value := self.data.get(name):
                return value
        return ""


def _number(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError:
        return 0


def _time(value: str) -> str:
    """Sysmon writes a space and no zone, the event log a T and a Z, tracerpt a local offset."""
    if re.search(r"[+-]\d\d:\d\d$", value):
        # tracerpt writes nine decimals, datetime reads at most six.
        try:
            local = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", value))
        except ValueError:
            return value
        return local.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
    return value.replace("T", " ").rstrip("Z")


def _event_time(claimed: str, logged: str) -> str:
    """When it happened. Sysmon's DNS clock can be hours off, so check it against the log."""
    claimed, logged = _time(claimed), _time(logged)
    try:
        drift = datetime.fromisoformat(claimed[:19]) - datetime.fromisoformat(logged[:19])
    except ValueError:
        return claimed or logged
    return logged if abs(drift.total_seconds()) > 60 else claimed


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def from_xml(element: ET.Element, index: int = 0) -> Event | None:
    """Parse one `<Event>` as rendered by wevtutil, Get-WinEvent, tracerpt or python-evtx."""
    system: dict[str, ET.Element] = {}
    data: dict[str, str] = {}
    for part in element:
        if _local(part.tag) == "System":
            system = {_local(child.tag): child for child in part}
        elif _local(part.tag) in {"EventData", "UserData"}:
            for child in part.iter():
                name = child.get("Name") or _local(child.tag)
                if child.text and child.text.strip():
                    data[name] = child.text.strip()
    if "Provider" not in system or "EventID" not in system:
        return None
    provider = system["Provider"].get("Name", "")
    number = _number((system["EventID"].text or "0").strip())
    kind = SYSMON.get(number) if provider == "Microsoft-Windows-Sysmon" else None
    kind = kind or OTHER.get((provider, number))
    if not kind:
        return None
    if "NewProcessId" in data:
        # Event 4688 is about the new process; its ProcessId field is the creator.
        data["ParentProcessId"] = str(_number(data.get("ProcessId", "")))
        data["ProcessId"] = str(_number(data["NewProcessId"]))
    execution = system.get("Execution")
    record = system.get("EventRecordID")
    created = system.get("TimeCreated")
    pid = data.get("ProcessId") or data.get("SourceProcessId", "")
    if not pid and execution is not None:
        pid = execution.get("ProcessID", "")
    return Event(
        record=f"{provider.removeprefix('Microsoft-Windows-')}/{number}/"
        f"{record.text if record is not None else index}",
        time=_event_time(
            data.get("UtcTime", ""),
            created.get("SystemTime", "") if created is not None else "",
        ),
        kind=kind,
        pid=_number(pid),
        guid=data.get("ProcessGuid")
        or data.get("SourceProcessGuid")
        or data.get("SourceProcessGUID", ""),
        image=data.get("Image") or data.get("SourceImage") or data.get("NewProcessName", ""),
        data=data,
    )


def _xml_events(text: str) -> Iterator[Event]:
    # Exports are either one <Events> document or <Event> elements back to back.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("XML with a DTD is not accepted")
    text = ILLEGAL.sub("\ufffd", text.lstrip("\ufeff"))
    while text.startswith("<?xml"):
        text = text.split("?>", 1)[1].lstrip()
    if not text.startswith("<Events"):
        text = f"<Events>{text}</Events>"
    for index, element in enumerate(ET.fromstring(text)):
        if event := from_xml(element, index):
            yield event


def _evtx_events(path: Path) -> Iterator[Event]:
    from Evtx.Evtx import Evtx

    with Evtx(str(path)) as log:
        for index, record in enumerate(log.records()):
            if event := from_xml(ET.fromstring(record.xml()), index):
                yield event


def _json_events(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        if line.strip():
            yield Event.model_validate(json.loads(line))


def load(path: Path) -> list[Event]:
    """Read .evtx, .xml or .jsonl. Raises ValueError when nothing can be understood."""
    try:
        head = path.read_bytes()[:8]
        if head.startswith(b"ElfFile"):
            source: Iterator[Event] = _evtx_events(path)
        else:
            raw = path.read_bytes()
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
            if text.lstrip().startswith("<"):
                source = _xml_events(text)
            else:
                source = _json_events(text.splitlines())
        found = []
        for event in source:
            found.append(event)
            if len(found) >= MAX_EVENTS:
                break
    except (ET.ParseError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"unreadable event file: {error}") from error
    if not found:
        raise ValueError("no supported events in the file")
    return found
