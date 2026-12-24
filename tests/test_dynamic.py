import importlib.util
import os
import shutil
import socket
import struct
import subprocess
from pathlib import Path

import pytest
from conftest import build

from blackice.analysis import Options, analyze, observe
from blackice.dynamic import events
from blackice.dynamic.behaviour import findings, scope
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


GUEST = Path(__file__).parent.parent / "guest"


def test_api_trace_reaches_findings(tmp_path: Path) -> None:
    """Runs our own harmless program under the real tracer, in a throwaway Wine prefix."""
    wine = shutil.which("wine")
    if not wine:
        pytest.skip("wine is not installed")
    program = build(tmp_path, "api_calls.c", "-O1", "-s", "-ladvapi32")
    build(tmp_path, str(GUEST / "tracer.c"), "-O2", "-municode", output="tracer.exe")
    env = {
        **os.environ,
        "WINEPREFIX": str(tmp_path / "prefix"),
        "WINEDEBUG": "-all",
        "WINEDLLOVERRIDES": "mscoree,mshtml,winemenubuilder.exe=",
        "DISPLAY": "",
        "WAYLAND_DISPLAY": "",
    }
    subprocess.run(
        [wine, "tracer.exe", "calls.jsonl", "60", program.name],
        cwd=tmp_path,
        env=env,
        timeout=180,
        check=True,
    )
    spec = importlib.util.spec_from_file_location("agent", GUEST / "blackice_agent.py")
    assert spec and spec.loader
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    assert agent.pe_kind(program.read_bytes()) == (0x8664, False)
    log = tmp_path / "events.xml"
    lines = (tmp_path / "calls.jsonl").read_text().splitlines()
    log.write_text(f"<Events>{agent.api_events(lines)}</Events>")

    found = events.load(log)
    assert sum(e.get("Api") == "Sleep" for e in found) == 80  # four threads, none missed
    root = found[0].pid
    log.write_text(
        sysmon(1, 1, ProcessId=str(root), Image="C:\\api_calls.exe")
        + "".join([agent.api_events(lines)])
    )
    result = analyze(program, Options(ghidra=False, capa=False, floss=False))
    observe(result, events.load(log))
    write = next(f for f in result.findings if f.id == "run.api-remote-write")
    assert "424c41434b494345" in write.evidence[0].excerpt
    assert f"from {result.pe.image_base:#x}"[:10] in write.evidence[0].excerpt
    assert any(f.id == "link.injection" for f in result.findings)


def test_a_creator_is_not_mistaken_for_the_sample(tmp_path: Path) -> None:
    """Shapes taken from a real Windows Server 2022 run: the agent's tracer starts the sample."""
    security = (
        "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
        "<EventID>4688</EventID></System><EventData><Data Name='NewProcessId'>0x9a8</Data>"
        "<Data Name='ProcessId'>0xf14</Data>"
        "<Data Name='NewProcessName'>C:\\t\\s.exe</Data></EventData></Event>"
    )
    context = (
        "<Event><System><Provider Name='Microsoft-Windows-Kernel-Audit-API-Calls'/>"
        "<EventID>4</EventID><TimeCreated SystemTime='2026-12-25T00:37:56.233746700-08:00'/>"
        "<Execution ProcessID='3860'/></System></Event>"
    )
    opened = {"TargetProcessGUID": "c", "TargetImage": "cmd.exe", "GrantedAccess": "0x1fffff"}
    path = tmp_path / "events.xml"
    path.write_text(security + context)
    created, changed = events.load(path)
    assert (created.pid, created.get("ParentProcessId")) == (2472, "3860")
    assert changed.time == "2026-12-25 08:37:56.233746"
    assert (
        events._event_time("2026-12-25 08:45:24.923", "2026-12-24T19:15:41.6Z")[:13]
        == "2026-12-24 19"
    )
    assert len(scope([created, changed], "s.exe", "").events) == 1

    path.write_text(
        security
        + context
        + sysmon(1, 1, ProcessGuid="s", ProcessId="2472", Image="C:\\t\\s.exe")
        + sysmon(1, 2, ProcessGuid="c", ProcessId="9", Image="cmd.exe", ParentProcessGuid="s")
        + sysmon(10, 3, SourceProcessGUID="s", SourceProcessId="2472", **opened)
    )
    behaviour = scope(events.load(path), "s.exe", "")
    assert [p.pid for p in behaviour.processes] == [2472, 9]
    # Opening the child it just started is not a finding, and neither is the tracer's work.
    assert not {"run.process-access", "run.thread-context"} & {f.id for f in findings(behaviour)}
