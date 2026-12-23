"""Simulated DNS and HTTP for the isolated analysis network. Every name resolves to us."""

import json
import socket
import socketserver
import struct
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def dns_reply(query: bytes, address: str) -> tuple[str, bytes]:
    """Answer the first question of a DNS query with `address` (A records only)."""
    if len(query) < 17:
        raise ValueError("short query")
    labels, position = [], 12
    while length := query[position]:
        if length > 63:
            raise ValueError("compressed or bad label")
        labels.append(query[position + 1 : position + 1 + length].decode("ascii", "replace"))
        position += 1 + length
    question = query[12 : position + 5]
    wants_a = question[-4:-2] == b"\x00\x01"
    header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, 1 if wants_a else 0, 0, 0)
    answer = (
        b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
        if wants_a
        else b""
    )
    return ".".join(labels), header + question + answer


class Simulator:
    """Run the fake services and append each request to a JSON lines log."""

    def __init__(self, address: str, log: Path, dns_port: int = 53, http_port: int = 80) -> None:
        self.address = address
        self.log = log
        self._lock = threading.Lock()
        simulator = self

        class Dns(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                try:
                    name, reply = dns_reply(data, simulator.address)
                except (ValueError, IndexError):
                    return
                simulator.record("dns", self.client_address[0], name)
                sock.sendto(reply, self.client_address)

        class Http(BaseHTTPRequestHandler):
            server_version = "nginx"
            sys_version = ""

            def _answer(self) -> None:
                length = min(int(self.headers.get("content-length") or 0), 1 << 20)
                body = self.rfile.read(length)
                simulator.record(
                    "http",
                    self.client_address[0],
                    f"{self.command} {self.headers.get('host', '')}{self.path}",
                    body[:2048].decode("latin-1"),
                )
                self.send_response(200)
                self.send_header("content-type", "text/html")
                self.send_header("content-length", "2")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(b"OK")

            do_GET = do_POST = do_HEAD = do_PUT = _answer

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.servers: list[socketserver.BaseServer] = [
            socketserver.ThreadingUDPServer((address, dns_port), Dns),
            ThreadingHTTPServer((address, http_port), Http),
        ]

    def record(self, service: str, client: str, request: str, body: str = "") -> None:
        entry = {
            "time": datetime.now(UTC).isoformat(),
            "service": service,
            "client": client,
            "request": request,
            "body": body,
        }
        with self._lock, self.log.open("a") as handle:
            handle.write(json.dumps(entry) + "\n")

    def __enter__(self) -> "Simulator":
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()
