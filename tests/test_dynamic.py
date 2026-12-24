import socket
import struct
from pathlib import Path

import pytest

from blackice.analysis import Options, analyze, observe
from blackice.dynamic import events
from blackice.dynamic.capture import Capture, bridge
from blackice.dynamic.netsim import Simulator, dns_reply
from blackice.dynamic.sandbox import isolation_problems


def sysmon(number: int, record: int, **data: str) -> str:
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='Microsoft-Windows-Sysmon'/><EventID>{number}</EventID>"
        f"<EventRecordID>{record}</EventRecordID></System><EventData>{fields}</EventData></Event>"
    )


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "events.xml"
    path.write_text(
        sysmon(1, 1, ProcessGuid="a", ProcessId="10", Image="C:\\x\\injector.exe")
        + sysmon(
            10,
            2,
            SourceProcessGuid="a",
            SourceProcessId="10",
            SourceImage="C:\\x\\injector.exe",
            TargetImage="C:\\Windows\\explorer.exe",
            GrantedAccess="0x1FFFFF",
        )
        + sysmon(22, 3, ProcessGuid="a", ProcessId="10", QueryName="update.blackice.test")
        + sysmon(22, 4, ProcessGuid="other", ProcessId="99", QueryName="unrelated.example")
    )
    return path


def test_events_are_scoped_and_correlated(injector: Path, log: Path) -> None:
    result = analyze(injector, Options(ghidra=False, capa=False, floss=False), name="injector.exe")
    observe(result, events.load(log))
    observe(result, events.load(log))  # a second import must not duplicate anything
    ids = [f.id for f in result.findings]
    assert len(ids) == len(set(ids))
    assert {"run.process-access", "link.injection", "link.ioc.domain.update.blackice.test"} <= set(
        ids
    )
    assert result.behaviour and result.behaviour.scoped
    assert all(i.value != "unrelated.example" for i in result.iocs)
    linked = next(f for f in result.findings if f.id == "link.injection")
    assert {"import", "event"} <= {e.kind.value for e in linked.evidence}


def test_bad_logs_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "x.xml"
    for content in ("<Events/>", "<!DOCTYPE a><a/>", "not json"):
        path.write_text(content)
        with pytest.raises(ValueError):
            events.load(path)


NIC = "<interface type='network'><source network='n'/></interface>"
DOMAIN = f"<domain><devices>{NIC}</devices></domain>"


def test_only_isolated_guests_are_accepted() -> None:
    assert isolation_problems(DOMAIN, lambda _: "<network/>") == []
    assert isolation_problems(DOMAIN, lambda _: "<network><forward mode='nat'/></network>")
    bridged = "<domain><devices><interface type='bridge'/><filesystem/></devices></domain>"
    assert len(isolation_problems(bridged, lambda _: "<network/>")) == 2


def _query(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01"


def test_fake_dns_resolves_everything_to_us(tmp_path: Path) -> None:
    name, reply = dns_reply(_query("c2.example"), "10.66.0.1")
    assert name == "c2.example" and reply.endswith(socket.inet_aton("10.66.0.1"))
    with Simulator("127.0.0.1", tmp_path / "log", dns_port=0, http_port=0) as sim:
        port = sim.servers[0].server_address[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(_query("a.test"), ("127.0.0.1", port))
            assert client.recv(512).endswith(socket.inet_aton("127.0.0.1"))
    assert "a.test" in (tmp_path / "log").read_text()


def test_capture_problems_do_not_stop_a_run(tmp_path: Path) -> None:
    assert bridge("<network><bridge name='virbr-x'/></network>") == "virbr-x"
    with Capture(bridge("<network/>"), tmp_path / "a.pcapng") as capture:
        assert capture.problem


def test_control_characters_do_not_lose_the_log(tmp_path: Path) -> None:
    path = tmp_path / "events.xml"
    path.write_text(sysmon(22, 1, ProcessId="1", QueryName="a&#x1;b\x02.test"))
    assert events.load(path)[0].get("QueryName") == "a\ufffdb\ufffd.test"
