"""Guest agent. Runs ONLY inside a disposable Windows analysis VM or Windows Sandbox.

Standard library only. Start as Administrator:
    python blackice_agent.py serve --token SECRET
    python blackice_agent.py once C:\\in\\sample.exe C:\\out\\events.xml
"""

import argparse
import hmac
import re
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

CHANNELS = (
    "Microsoft-Windows-Sysmon/Operational",
    "Security",
    "System",
    "Microsoft-Windows-PowerShell/Operational",
)
# ETW providers captured for the length of the run.
ETW = ("Microsoft-Windows-Kernel-Audit-API-Calls",)
SESSION = "blackice"


def run(command: list[str]) -> str:
    done = subprocess.run(command, capture_output=True, text=True, errors="replace", check=False)
    return done.stdout if done.returncode == 0 else ""


def collect(since: str, trace: Path) -> str:
    query = f"*[System[TimeCreated[@SystemTime>='{since}']]]"
    events = "".join(run(["wevtutil", "qe", c, f"/q:{query}", "/f:xml"]) for c in CHANNELS)
    if trace.is_file():
        rendered = trace.with_suffix(".xml")
        run(["tracerpt", str(trace), "-o", str(rendered), "-of", "XML", "-y"])
        if rendered.is_file():
            text = rendered.read_text(encoding="utf-8", errors="replace")
            events += "".join(re.findall(r"<Event[ >].*?</Event>", text, re.S))
    return f"<Events>{events}</Events>"


def detonate(sample: Path, seconds: int) -> str:
    with tempfile.TemporaryDirectory() as directory:
        trace = Path(directory) / "api.etl"
        run(["logman", "create", "trace", SESSION, "-ets", "-o", str(trace), "-p", ETW[0]])
        since = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        process = None
        try:
            command = [str(sample)]
            if sample.suffix.lower() == ".dll":
                command = ["rundll32.exe", f"{sample},#1"]
            process = subprocess.Popen(command, cwd=sample.parent)
            time.sleep(seconds)
        finally:
            run(["logman", "stop", SESSION, "-ets"])
            if process and process.poll() is None:
                process.kill()
        return collect(since, trace)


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
            data = self.rfile.read(int(self.headers["content-length"]))
            folder = Path(tempfile.mkdtemp(prefix="blackice-"))
            (folder / name).write_bytes(data)
            self._send(detonate(folder / name, seconds).encode("utf-8"))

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
