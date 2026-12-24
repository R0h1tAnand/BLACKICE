"""Run a sample in a disposable libvirt guest, then roll the guest back.

The guest must sit only on libvirt networks that have no route out. That is checked before
anything is started.
"""

import json
import shutil
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

from blackice.dynamic.behaviour import guest_name
from blackice.dynamic.capture import Capture, bridge
from blackice.dynamic.netsim import Simulator

URI = "qemu:///system"


class SandboxError(RuntimeError):
    pass


def _virsh(*args: str) -> str:
    done = subprocess.run(
        ["virsh", "-c", URI, *args], capture_output=True, text=True, timeout=300, check=False
    )
    if done.returncode:
        raise SandboxError(done.stderr.strip() or f"virsh {args[0]} failed")
    return done.stdout


def isolation_problems(domain_xml: str, network_xml: Callable[[str], str]) -> list[str]:
    """Every reason the guest could reach something other than the host. Empty means isolated."""
    domain = ET.fromstring(domain_xml)
    problems = []
    interfaces = domain.findall("./devices/interface")
    for interface in interfaces:
        source = interface.find("source")
        network = source.get("network") if source is not None else None
        if interface.get("type") != "network" or not network:
            problems.append(f"interface of type {interface.get('type')} is not a libvirt network")
        elif ET.fromstring(network_xml(network)).find("forward") is not None:
            problems.append(f"network {network} forwards traffic out of the host")
    if domain.findall("./devices/filesystem"):
        problems.append("the guest shares a host folder")
    if domain.findall("./devices/hostdev"):
        problems.append("the guest has a host device passed through")
    return problems


class Sandbox:
    def __init__(self, domain: str, snapshot: str, guest_ip: str, host_ip: str, token: str) -> None:
        for value in (domain, snapshot):
            if value.startswith("-"):
                raise SandboxError("names cannot start with a dash")
        self.domain, self.snapshot = domain, snapshot
        self.guest, self.host, self.token = guest_ip, host_ip, token

    def check(self) -> None:
        if not shutil.which("virsh"):
            raise SandboxError("virsh is not installed")
        problems = isolation_problems(
            _virsh("dumpxml", self.domain), lambda n: _virsh("net-dumpxml", n)
        )
        if problems:
            raise SandboxError("guest is not isolated: " + "; ".join(problems))

    def _bridge(self) -> str:
        source = ET.fromstring(_virsh("dumpxml", self.domain)).find("./devices/interface/source")
        name = source.get("network") if source is not None else None
        return bridge(_virsh("net-dumpxml", name)) if name else ""

    def _agent(self, path: str, data: bytes | None = None, timeout: int = 30) -> bytes:
        request = urllib.request.Request(
            f"http://{self.guest}:8777{path}",
            data=data,
            headers={"x-token": self.token, "content-type": "application/octet-stream"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=timeout) as response:
            body: bytes = response.read(200 * 1024 * 1024)
        return body

    def _wait(self, seconds: int = 180) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                self._agent("/ping", timeout=3)
                return
            except OSError:
                time.sleep(3)
        raise SandboxError("the guest agent did not answer")

    def run(
        self,
        sample: Path,
        name: str,
        output: Path,
        duration: int = 120,
        say: Callable[[str], None] = lambda _: None,
        dns_port: int = 53,
        http_port: int = 80,
    ) -> Path:
        """Detonate and return the event file. The guest is reverted afterwards, always."""
        self.check()
        output.mkdir(parents=True, exist_ok=True)
        say(f"Reverting {self.domain} to {self.snapshot}")
        _virsh("snapshot-revert", self.domain, self.snapshot, "--running")
        try:
            # The snapshot may carry different devices from the current definition.
            self.check()
            self._wait()
            log, packets = output / "services.jsonl", output / "capture.pcapng"
            for old in (log, packets):
                old.unlink(missing_ok=True)
            with (
                Simulator(self.host, log, dns_port, http_port),
                Capture(self._bridge(), packets) as capture,
            ):
                if capture.problem:
                    say(f"No packet capture: {capture.problem}")
                say(f"Running {name} for {duration} seconds")
                events = self._agent(
                    f"/run?name={quote(guest_name(name))}&seconds={duration}"
                    f"&time={time.time():.3f}",
                    sample.read_bytes(),
                    duration + 300,
                )
            if not log.exists():
                say(
                    "The simulator received no requests. If this sample uses the network, "
                    "run guest/redirect.sh with sudo and try again."
                )
        finally:
            say("Reverting the guest")
            _virsh("snapshot-revert", self.domain, self.snapshot)
        target = output / "events.xml"
        target.write_bytes(events)
        (output / "run.json").write_text(json.dumps({"domain": self.domain, "seconds": duration}))
        return target
