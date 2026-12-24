"""Command line interface."""

import json
import shutil
from pathlib import Path
from typing import Annotated

import typer

from blackice import bindiff, paths
from blackice import setup as setup_module
from blackice.analysis import Analysis, Options, analyze, observe
from blackice.dynamic import events as event_module
from blackice.dynamic.sandbox import Sandbox, SandboxError
from blackice.intel import report as report_module
from blackice.intel import sigma, similarity, stix, yara
from blackice.model import Finding
from blackice.pe import NotPE
from blackice.research import driver, fuzz, source, surface
from blackice.store import Store, summarise

app = typer.Typer(no_args_is_help=True, help="Evidence-first Windows binary analysis.")

File = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]
Out = Annotated[Path | None, typer.Option("--out", "-o", help="Write here instead of stdout.")]


def _fail(message: str) -> typer.Exit:
    typer.secho(message, fg="red", err=True)
    return typer.Exit(2)


def _say(message: str) -> None:
    typer.secho(message, err=True, dim=True)


def _write(text: str, out: Path | None) -> None:
    if out:
        out.write_text(text)
        _say(f"Wrote {out}")
    else:
        typer.echo(text)


def _run(path: Path, options: Options) -> Analysis:
    try:
        result = analyze(path, options, progress=_say)
    except NotPE as error:
        raise _fail(f"{path.name} is not a PE file: {error}") from error
    store = Store()
    store.keep(path.read_bytes(), result.pe.sha256)
    store.save(result)
    for stage in result.stages:
        if not stage.ok:
            typer.secho(f"{stage.name} failed: {stage.detail}", fg="yellow", err=True)
    return result


def _load(sample: str) -> Analysis:
    """A sample is a path, or the SHA-256 (or prefix) of one already analysed."""
    if Path(sample).is_file():
        return _run(Path(sample), Options())
    if found := Store().get(sample.lower()):
        return found
    raise _fail(f"No file or stored analysis matches {sample}")


@app.command()
def setup() -> None:
    """Download capa rules, capa signatures and MITRE ATT&CK."""
    setup_module.run(_say)


@app.command()
def doctor() -> None:
    """Check that the optional tools and data are present."""
    checks = {
        "Ghidra": (paths.ghidra_dir() / "Ghidra").is_dir(),
        "Java": bool(shutil.which("java")),
        "capa rules": paths.capa_rules().is_dir(),
        "ATT&CK data": paths.attack_data().is_file(),
        "libvirt (virsh)": bool(shutil.which("virsh")),
        "dumpcap": bool(shutil.which("dumpcap")),
    }
    for name, ok in checks.items():
        typer.echo(f"{'ok     ' if ok else 'missing'}  {name}")


@app.command("analyze")
def analyze_command(
    files: Annotated[list[Path], typer.Argument(exists=True)],
    ghidra: bool = True,
    capa: bool = True,
    floss: bool = True,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Analyse files, or every file in a folder, and store the results."""
    options = Options(ghidra=ghidra, capa=capa, floss=floss)
    targets = [p for f in files for p in (sorted(f.rglob("*")) if f.is_dir() else [f])]
    for path in (p for p in targets if p.is_file()):
        with path.open("rb") as handle:
            if len(targets) > 1 and handle.read(2) != b"MZ":
                continue
        result = _run(path, options)
        if as_json:
            typer.echo(result.model_dump_json())
            continue
        summary = summarise(result)
        typer.echo(f"\n{result.name}  {result.pe.sha256}")
        typer.echo(
            f"priority {summary.score}/100  high {summary.high}  medium {summary.medium}  "
            f"low {summary.low}  techniques {summary.techniques}"
        )
        for finding in result.findings:
            if finding.severity.rank:
                where = finding.evidence[0].location
                typer.echo(f"  {finding.severity.value:<6} {finding.title}  [{where}]")


@app.command("list")
def list_command() -> None:
    """Stored samples, newest first."""
    for s in Store().summaries():
        typer.echo(f"{s.sha256[:12]}  {s.score:>3}  {s.kind:<6} {s.name}")


@app.command()
def report(
    sample: str,
    out: Out = None,
    html: Annotated[bool, typer.Option("--html", help="Self-contained HTML.")] = False,
) -> None:
    """Technical report, as Markdown or HTML. A .html output file implies --html."""
    page = html or (out is not None and out.suffix.lower() in {".html", ".htm"})
    render = report_module.html if page else report_module.markdown
    _write(render(_load(sample)), out)


@app.command("yara")
def yara_command(sample: str, out: Out = None) -> None:
    """Generate a YARA rule."""
    result = _load(sample)
    path = Store().sample_path(result.pe.sha256)
    _write(yara.generate(result, path.read_bytes()), out)


@app.command("yara-test")
def yara_test(rule: File, files: Annotated[list[Path], typer.Argument(exists=True)]) -> None:
    """Run a YARA rule against files or folders."""
    targets = [p for f in files for p in (sorted(f.rglob("*")) if f.is_dir() else [f])]
    for name, matches in yara.test(rule.read_text(), [p for p in targets if p.is_file()]).items():
        typer.echo(f"{'match  ' if matches else 'no     '}  {name}  {' '.join(matches)}")


@app.command("sigma")
def sigma_command(sample: str, out: Out = None) -> None:
    """Generate Sigma rules."""
    _write("---\n".join(sigma.generate(_load(sample))), out)


@app.command("stix")
def stix_command(sample: str, out: Out = None) -> None:
    """STIX 2.1 bundle."""
    _write(stix.bundle(_load(sample)), out)


@app.command()
def similar(first: str, second: str) -> None:
    """Behavioural and code similarity of two samples."""
    result = similarity.compare(_load(first), _load(second))
    typer.echo(json.dumps(result.model_dump(exclude={"shared"}), indent=2))


@app.command()
def diff(old: str, new: str) -> None:
    """Function-level changes between two versions of a binary."""
    a, b = _load(old), _load(new)
    if not a.code or not b.code:
        raise _fail("Both samples need Ghidra results")
    result = bindiff.compare(a.code, b.code)
    typer.echo(
        f"similarity {result.similarity}  unchanged {result.unchanged}  "
        f"changed {len(result.changed)}  added {len(result.added)}  removed {len(result.removed)}"
    )
    for match in result.changed:
        typer.echo(f"\n{match.name}  {match.old:#x} -> {match.new:#x}  {match.similarity}")
        for note in match.security:
            typer.echo(f"  {note}")
    for label, names in (("added", result.added), ("removed", result.removed)):
        for name in names:
            typer.echo(f"{label}  {name}")


def _observe(result: Analysis, path: Path) -> None:
    try:
        events = event_module.load(path)
    except ValueError as error:
        raise _fail(str(error)) from error
    observe(result, events)
    Store().save(result)
    assert result.behaviour
    if not result.behaviour.scoped:
        _say("The sample's process was not found in the log; showing every event.")
    typer.echo(f"{len(result.behaviour.events)} events attributed")
    for finding in result.findings:
        if finding.source in {"dynamic", "correlation"}:
            typer.echo(f"  {finding.severity.value:<6} {finding.title}")


@app.command("events")
def events_command(sample: str, log: File) -> None:
    """Attach a .evtx, .xml or .jsonl event log to a sample and correlate."""
    _observe(_load(sample), log)


@app.command()
def detonate(
    sample: str,
    domain: Annotated[str, typer.Option(envvar="BLACKICE_DOMAIN", help="libvirt guest name")],
    token: Annotated[str, typer.Option(envvar="BLACKICE_AGENT_TOKEN")],
    snapshot: str = "clean",
    guest_ip: str = "10.66.0.10",
    host_ip: str = "10.66.0.1",
    seconds: int = 120,
    dns_port: Annotated[
        int, typer.Option(envvar="BLACKICE_DNS_PORT", help="Simulator port for DNS.")
    ] = 53,
    http_port: Annotated[
        int, typer.Option(envvar="BLACKICE_HTTP_PORT", help="Simulator port for HTTP.")
    ] = 80,
) -> None:
    """Run a sample in an isolated VM, collect telemetry and roll the VM back."""
    result = _load(sample)
    path = Store().sample_path(result.pe.sha256)
    output = Store().run_path(result.pe.sha256)
    try:
        sandbox = Sandbox(domain, snapshot, guest_ip, host_ip, token)
        log = sandbox.run(path, result.name, output, seconds, _say, dns_port, http_port)
    except (SandboxError, OSError) as error:
        raise _fail(str(error)) from error
    _observe(result, log)


def _show(findings: list[Finding]) -> None:
    if not findings:
        typer.echo("Nothing found.")
    for finding in findings:
        typer.echo(f"{finding.severity.value:<6} {finding.title}")
        for evidence in finding.evidence[:8]:
            typer.echo(f"         {evidence.location}  {evidence.excerpt}")


@app.command()
def ioctl(sample: str) -> None:
    """I/O control codes a driver or program compares against."""
    result = _load(sample)
    data = Store().sample_path(result.pe.sha256).read_bytes()
    for item in driver.ioctls(data, result.code):
        typer.echo(
            f"{item.code:#010x}  device {item.device:#x}  function {item.function:#x}  "
            f"METHOD_{item.method}  FILE_{item.access}_ACCESS  at {item.address:#x}"
        )


@app.command()
def audit(path: Annotated[Path, typer.Argument(exists=True)]) -> None:
    """Memory-safety review of C and C++ source."""
    _show(source.audit(path))


@app.command()
def services(export: File) -> None:
    """Audit a `reg export` of the Services key for unsafe service setups."""
    _show(surface.service_findings(export))


@app.command("fuzz")
def fuzz_command(
    target: File,
    seeds: Annotated[Path | None, typer.Option(help="Folder of starting inputs.")] = None,
    seconds: int = 60,
    out: Path = Path("crashes"),
) -> None:
    """Fuzz your own natively built test program through standard input."""
    inputs = [p.read_bytes() for p in seeds.iterdir() if p.is_file()] if seeds else None
    try:
        result = fuzz.fuzz(target, out, inputs, seconds, say=_say)
    except (ValueError, OSError) as error:
        raise _fail(str(error)) from error
    typer.echo(f"{result.executions} runs in {result.seconds}s, {len(result.crashes)} unique")
    for crash in result.crashes:
        typer.echo(f"  {crash.signature}  {crash.size:>4} bytes  {crash.reason}")
