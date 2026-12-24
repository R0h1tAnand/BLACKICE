"""Record the isolated network with dumpcap, which needs no root for the wireshark group."""

import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path


def bridge(network_xml: str) -> str:
    """The host interface of a libvirt network, or an empty string."""
    element = ET.fromstring(network_xml).find("bridge")
    return element.get("name", "") if element is not None else ""


class Capture:
    """Best effort: a failed capture sets `problem` and never stops the run."""

    def __init__(self, interface: str, target: Path) -> None:
        self.interface, self.target = interface, target
        self.problem = ""
        self._process: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> "Capture":
        if not self.interface:
            self.problem = "the guest network has no bridge"
        elif not shutil.which("dumpcap"):
            self.problem = "dumpcap is not installed"
        else:
            # The agent's own traffic on 8777 is ours, not the sample's.
            command = ["dumpcap", "-q", "-i", self.interface, "-f", "not tcp port 8777"]
            command += ["-a", "filesize:200000", "-w", str(self.target)]
            self._process = subprocess.Popen(
                command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
            )
            time.sleep(1)
            if self._process.poll() is not None:
                error = self._process.stderr.read() if self._process.stderr else b""
                lines = error.decode(errors="replace").strip().splitlines()
                self.problem = lines[-1] if lines else "dumpcap stopped at once"
        return self

    def __exit__(self, *_: object) -> None:
        if self._process:
            if self._process.poll() is None:
                self._process.terminate()
            try:
                self._process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.communicate()
