"""The pipeline that turns a file into one evidence-linked result."""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from blackice import capa
from blackice import code as code_module
from blackice import iocs as ioc_module
from blackice import pe as pe_module
from blackice import strings as string_module
from blackice.code import CodeInfo
from blackice.dynamic import behaviour as behaviour_module
from blackice.dynamic.correlate import correlate
from blackice.dynamic.events import Event
from blackice.ghidra import run as ghidra
from blackice.model import Finding, Severity
from blackice.research import driver, surface


class Stage(BaseModel):
    name: str
    ok: bool
    detail: str = ""


class Options(BaseModel):
    ghidra: bool = True
    capa: bool = True
    floss: bool = True


class Analysis(BaseModel):
    name: str
    created: datetime
    pe: pe_module.PEInfo
    strings: list[string_module.FoundString] = []
    code: CodeInfo | None = None
    findings: list[Finding] = []
    iocs: list[ioc_module.IOC] = []
    stages: list[Stage] = []
    behaviour: behaviour_module.Behaviour | None = None

    @property
    def score(self) -> int:
        """Triage priority from 0 to 100. It orders work; it is not a verdict."""
        weight = {Severity.HIGH: 25, Severity.MEDIUM: 8, Severity.LOW: 2, Severity.INFO: 0}
        return min(sum(weight[f.severity] for f in self.findings), 100)


def ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.source, f.title))


def analyze(
    path: Path,
    options: Options | None = None,
    name: str = "",
    progress: Callable[[str], None] = lambda _: None,
) -> Analysis:
    options = options or Options()
    data = path.read_bytes()

    progress("PE structure")
    info = pe_module.parse(data)
    result = Analysis(name=name or path.name, created=datetime.now(UTC), pe=info)
    result.findings = pe_module.findings(info)
    result.stages.append(Stage(name="pe", ok=True))
    result.strings = string_module.static(data)
    result.stages.append(Stage(name="strings", ok=True, detail=f"{len(result.strings)}"))

    def stage(label: str, enabled: bool, work: Callable[[], str]) -> None:
        if not enabled:
            return
        progress(label)
        try:
            detail = work()
        except (RuntimeError, ValueError, OSError) as error:
            result.stages.append(Stage(name=label.lower(), ok=False, detail=str(error)))
        else:
            result.stages.append(Stage(name=label.lower(), ok=True, detail=detail))

    def run_floss() -> str:
        found = string_module.floss(path)
        result.strings += found
        return f"{len(found)} obfuscated strings"

    def run_capa() -> str:
        found = capa.findings(capa.run(path))
        result.findings += found
        return f"{len(found)} capabilities"

    def run_ghidra() -> str:
        result.code = ghidra.run(path)
        result.findings += code_module.findings(result.code)
        return f"{len(result.code.functions)} functions"

    stage("FLOSS", options.floss, run_floss)
    stage("capa", options.capa, run_capa)
    stage("Ghidra", options.ghidra, run_ghidra)

    result.findings += driver.findings(info, data, result.strings, result.code)
    result.findings += surface.binary_findings(info, result.strings)
    result.iocs = ioc_module.extract(result.strings)
    result.findings = ordered(result.findings)
    return result


def observe(result: Analysis, events: list[Event]) -> Analysis:
    """Attach runtime events, replacing any earlier run, and correlate them with the file."""
    observed = behaviour_module.scope(events, result.name, result.pe.sha256)
    behaviour_module.locate_calls(observed, result.name, result.pe.image_base, result.code)
    static = [f for f in result.findings if f.source not in {"dynamic", "correlation"}]
    static_iocs = [i for i in result.iocs if i.origin == "static"]
    runtime = behaviour_module.findings(observed)
    runtime_iocs = behaviour_module.indicators(observed)
    result.behaviour = observed
    result.iocs = static_iocs + runtime_iocs
    result.findings = ordered(
        static + runtime + correlate(static, runtime, static_iocs, runtime_iocs)
    )
    return result
