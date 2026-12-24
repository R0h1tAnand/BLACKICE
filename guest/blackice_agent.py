"""Guest agent. Runs ONLY inside a disposable Windows analysis VM or Windows Sandbox.

Standard library only. Start as Administrator:
    python blackice_agent.py serve --token SECRET
    python blackice_agent.py once C:\\in\\sample.exe C:\\out\\events.xml
"""

import argparse
import ctypes
import hmac
import json
import re
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape, quoteattr

CHANNELS = (
    "Microsoft-Windows-Sysmon/Operational",
    "Security",
    "System",
    "Microsoft-Windows-PowerShell/Operational",
)
# ETW providers captured for the length of the run.
ETW = ("Microsoft-Windows-Kernel-Audit-API-Calls",)
SESSION = "blackice"
# Built from tracer.c, one per architecture. Without them the run has no API calls.
TRACERS = {0x8664: "tracer64.exe", 0x14C: "tracer32.exe"}
DLL = 0x2000


def run(command: list[str]) -> str:
    done = subprocess.run(command, capture_output=True, text=True, errors="replace", check=False)
    return done.stdout if done.returncode == 0 else ""


def set_clock(epoch: float) -> None:
    """A reverted guest resumes at the time of its snapshot, so take the host's time."""
    now = datetime.fromtimestamp(epoch, UTC)
    fields = (now.year, now.month, now.isoweekday() % 7, now.day)
    fields += (now.hour, now.minute, now.second, now.microsecond // 1000)
    if not ctypes.windll.kernel32.SetSystemTime(struct.pack("<8H", *fields)):
        print("The clock could not be set", file=sys.stderr)


def last_record(channel: str) -> int:
    newest = run(["wevtutil", "qe", channel, "/c:1", "/rd:true", "/f:xml"])
    found = re.search(r"<EventRecordID>(\d+)<", newest)
    return int(found[1]) if found else 0


def collect(before: dict[str, int], trace: Path) -> str:
    """Everything logged since `before`. Record numbers, unlike times, survive a clock change."""
    events = "".join(
        run(["wevtutil", "qe", c, f"/q:*[System[EventRecordID>{n}]]", "/f:xml"])
        for c, n in before.items()
    )
    if trace.is_file():
        rendered = trace.with_suffix(".xml")
        run(["tracerpt", str(trace), "-o", str(rendered), "-of", "XML", "-y"])
        if rendered.is_file():
            text = rendered.read_text(encoding="utf-8", errors="replace")
            events += "".join(re.findall(r"<Event[ >].*?</Event>", text, re.S))
    return f"<Events>{events}</Events>"


def pe_kind(data: bytes) -> tuple[int, bool]:
    """Machine type, and whether the file is a DLL."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return 0, False
    header = struct.unpack_from("<I", data, 0x3C)[0]
    if data[header : header + 4] != b"PE\0\0" or len(data) < header + 24:
        return 0, False
    machine = struct.unpack_from("<H", data, header + 4)[0]
    return machine, bool(struct.unpack_from("<H", data, header + 22)[0] & DLL)


def api_events(lines: list[str]) -> str:
    """Turn the tracer's JSON lines into event log XML, so one parser reads everything."""
    out = []
    for number, line in enumerate(lines, 1):
        try:
            call = json.loads(line)
        except ValueError:  # the last line can be cut off
            continue
        fields = {
            "UtcTime": call["time"],
            "ProcessId": call["pid"],
            "ThreadId": call["tid"],
            "Image": call["image"],
            "Api": call["api"],
            "Arguments": ", ".join(f"{k}={v}" for k, v in call["arguments"].items()),
            "Offset": call.get("offset", ""),
            "TargetProcessId": call.get("target", ""),
        }
        data = "".join(
            f"<Data Name={quoteattr(k)}>{escape(str(v))}</Data>" for k, v in fields.items()
        )
        out.append(
            "<Event><System><Provider Name='BLACKICE-Trace'/><EventID>1</EventID>"
            f"<EventRecordID>{number}</EventRecordID></System><EventData>{data}</EventData></Event>"
        )
    return "".join(out)


def detonate(sample: Path, seconds: int) -> str:
    with tempfile.TemporaryDirectory() as directory:
        trace, calls = Path(directory) / "api.etl", Path(directory) / "calls.jsonl"
        run(["logman", "create", "trace", SESSION, "-ets", "-o", str(trace), "-p", ETW[0]])
        before = {c: last_record(c) for c in CHANNELS}
        process = None
        try:
            machine, is_dll = pe_kind(sample.read_bytes())
            command = [str(sample)]
            if is_dll:
                folder = "SysWOW64" if machine == 0x14C else "System32"
                command = [f"C:\\Windows\\{folder}\\rundll32.exe", f"{sample},#1"]
            tracer = Path(__file__).with_name(TRACERS.get(machine, "none"))
            if tracer.is_file():
                command = [str(tracer), str(calls), str(seconds), *command]
            process = subprocess.Popen(command, cwd=sample.parent)
            time.sleep(seconds)
            if tracer.is_file():
                process.wait(30)
        finally:
            run(["logman", "stop", SESSION, "-ets"])
            if process and process.poll() is None:
                process.kill()
        events = collect(before, trace)
        if calls.is_file():
            lines = calls.read_text(encoding="utf-8", errors="replace").splitlines()
            events = events.removesuffix("</Events>") + api_events(lines) + "</Events>"
        return events


def serve(token: str, host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def _allowed(self) -> bool:
            if hmac.compare_digest(self.headers.get("x-token", ""), token):
                return True
            self.send_error(403)
            return False

        def _send(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self._allowed():
                self._send(b"ok")

        def do_POST(self) -> None:
            if not self._allowed():
                return
            query = parse_qs(urlsplit(self.path).query)
            name = Path(query.get("name", ["sample.exe"])[0]).name
            seconds = min(int(query.get("seconds", ["120"])[0]), 900)
            if "time" in query:
                set_clock(float(query["time"][0]))
            data = self.rfile.read(int(self.headers["content-length"]))
            folder = Path(tempfile.mkdtemp(prefix="blackice-"))
            (folder / name).write_bytes(data)
            try:
                events = detonate(folder / name, seconds)
            except (OSError, subprocess.SubprocessError) as error:
                print(error, file=sys.stderr)
                self.send_error(500, "The sample could not be run")
                return
            self._send(events.encode("utf-8"))

    HTTPServer((host, port), Handler).serve_forever()


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("This agent runs inside a Windows analysis guest only.")
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    server.add_argument("--token", required=True)
    server.add_argument("--host", default="0.0.0.0")
    server.add_argument("--port", type=int, default=8777)
    once = commands.add_parser("once")
    once.add_argument("sample", type=Path)
    once.add_argument("output", type=Path)
    once.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.token, args.host, args.port)
    else:
        args.output.write_text(detonate(args.sample, args.seconds), encoding="utf-8")


if __name__ == "__main__":
    main()
