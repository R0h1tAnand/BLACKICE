"""Local HTTP API for the dashboard. It has no login and listens on 127.0.0.1 only."""

import hashlib
import itertools
import json
import tempfile
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from blackice import bindiff, pe
from blackice.analysis import Analysis, Options, analyze, observe
from blackice.dynamic import behaviour, events
from blackice.intel import attack, report, sigma, similarity, stix, yara
from blackice.model import Finding
from blackice.research import driver, source, surface
from blackice.store import Store, Summary, summarise

MAX_UPLOAD = 100 * 1024 * 1024
LOCAL = ["localhost", "127.0.0.1"]

app = FastAPI(title="BLACKICE", docs_url="/api/docs", openapi_url="/api/openapi.json")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[*LOCAL, "testserver"])


@app.middleware("http")
async def refuse_foreign_origins(request: Request, call_next: Any) -> Response:
    """A web page the analyst visits must not be able to drive this API."""
    origin = request.headers.get("origin")
    writes = request.method not in {"GET", "HEAD"}
    if writes and origin and urlsplit(origin).hostname not in LOCAL:
        return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
    response: Response = await call_next(request)
    return response


class Job(BaseModel):
    id: str
    name: str
    sha256: str
    stage: str = "Queued"
    done: bool = False
    error: str = ""


jobs: dict[str, Job] = {}
# One at a time: Ghidra and capa each take a few gigabytes.
workers = ThreadPoolExecutor(max_workers=1)
lock = threading.Lock()


def store() -> Store:
    return Store()


def _analysis(sha256: str) -> Analysis:
    if found := store().get(sha256):
        return found
    raise HTTPException(404, "Sample not found")


def _work(job: Job, path: Path, options: Options) -> None:
    try:
        result = analyze(path, options, name=job.name, progress=lambda s: setattr(job, "stage", s))
        store().save(result)
    except Exception as error:  # the job must report any failure to the browser
        job.error = str(error) or type(error).__name__
    finally:
        job.stage = "Done"
        job.done = True


@app.post("/api/samples", status_code=202)
def upload(file: UploadFile, ghidra: bool = True, capa: bool = True, floss: bool = True) -> Job:
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Files over 100 MB are not accepted")
    try:
        pe.load(data)
    except pe.NotPE as error:
        raise HTTPException(415, f"Not a Windows PE file: {error}") from error
    sha256 = hashlib.sha256(data).hexdigest()
    name = Path((file.filename or "sample").replace("\\", "/")).name[:200] or "sample"
    path = store().keep(data, sha256)
    with lock:
        running = next((j for j in jobs.values() if j.sha256 == sha256 and not j.done), None)
        if running:
            return running
        job = Job(id=uuid.uuid4().hex, name=name, sha256=sha256)
        jobs[job.id] = job
    workers.submit(_work, job, path, Options(ghidra=ghidra, capa=capa, floss=floss))
    return job


@app.get("/api/jobs/{job_id}")
def job(job_id: str) -> Job:
    if found := jobs.get(job_id):
        return found
    raise HTTPException(404, "Job not found")


@app.get("/api/samples")
def samples() -> list[Summary]:
    return store().summaries()


@app.get("/api/samples/{sha256}")
def sample(sha256: str) -> dict[str, Any]:
    """Everything except function bodies and the full string list, which load on demand."""
    a = _analysis(sha256)
    return {
        "summary": summarise(a),
        "pe": a.pe,
        "findings": a.findings,
        "iocs": a.iocs,
        "stages": a.stages,
        "techniques": attack.techniques(a.findings),
        "functions": [
            {
                "address": f.address,
                "name": f.name,
                "size": f.size,
                "score": f.score,
                "reasons": f.reasons,
                "complexity": f.complexity,
            }
            for f in sorted(a.code.functions, key=lambda f: (-f.score, f.address))
        ]
        if a.code
        else [],
        "string_count": len(a.strings),
        "ioctls": driver.ioctls(store().sample_path(a.pe.sha256).read_bytes(), a.code)
        if a.pe.kind == "Driver"
        else [],
    }


@app.get("/api/samples/{sha256}/strings")
def strings(sha256: str, q: str = "", limit: int = 300) -> list[dict[str, Any]]:
    needle = q.lower()
    # Obfuscated strings are the interesting ones, so they come first.
    found = sorted(_analysis(sha256).strings, key=lambda s: s.kind in {"ascii", "utf16"})
    matches = [s for s in found if needle in s.value.lower()][: min(max(limit, 1), 1000)]
    return [{"value": s.value, "kind": s.kind, "location": s.location} for s in matches]


@app.get("/api/samples/{sha256}/functions/{address}")
def function(sha256: str, address: int) -> Any:
    a = _analysis(sha256)
    for f in a.code.functions if a.code else []:
        if f.address == address:
            return f.model_dump(exclude={"mnemonics"})
    raise HTTPException(404, "Function not found")


@app.get("/api/samples/{sha256}/yara", response_class=PlainTextResponse)
def yara_rule(sha256: str) -> str:
    a = _analysis(sha256)
    return yara.generate(a, store().sample_path(a.pe.sha256).read_bytes())


@app.post("/api/samples/{sha256}/yara/test")
def yara_test(sha256: str, body: dict[str, str]) -> list[dict[str, Any]]:
    """Run a rule against every stored sample."""
    _analysis(sha256)
    s = store()
    summaries = s.summaries()
    paths = [s.sample_path(x.sha256) for x in summaries]
    paths = [p for p in paths if p.is_file()]
    try:
        results = yara.test(body.get("rule", ""), paths)
    except Exception as error:  # yara raises several unrelated types
        raise HTTPException(400, str(error)) from error
    by_path = {str(s.sample_path(x.sha256)): x for x in summaries}
    return [
        {"sha256": by_path[p].sha256, "name": by_path[p].name, "matched": bool(m)}
        for p, m in results.items()
    ]


@app.get("/api/samples/{sha256}/sigma", response_class=PlainTextResponse)
def sigma_rules(sha256: str) -> str:
    return "---\n".join(sigma.generate(_analysis(sha256)))


@app.get("/api/samples/{sha256}/stix")
def stix_bundle(sha256: str) -> Response:
    a = _analysis(sha256)
    return Response(
        stix.bundle(a),
        media_type="application/json",
        headers={"content-disposition": f'attachment; filename="{a.pe.sha256[:12]}.stix.json"'},
    )


@app.get("/api/samples/{sha256}/report")
def report_file(sha256: str, format: Literal["html", "md"] = "html") -> Response:
    a = _analysis(sha256)
    return Response(
        report.html(a) if format == "html" else report.markdown(a),
        media_type="text/html" if format == "html" else "text/markdown",
        headers={"content-disposition": f'attachment; filename="{a.pe.sha256[:12]}.{format}"'},
    )


@app.post("/api/samples/{sha256}/events")
def add_events(sha256: str, file: UploadFile) -> dict[str, int]:
    """Attach an event log collected in an analysis guest."""
    a = _analysis(sha256)
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Files over 100 MB are not accepted")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "events"
        path.write_bytes(data)
        try:
            found = events.load(path)
        except ValueError as error:
            raise HTTPException(415, str(error)) from error
    observe(a, found)
    store().save(a)
    return {"events": len(a.behaviour.events) if a.behaviour else 0}


@app.get("/api/samples/{sha256}/behaviour")
def behaviour_view(sha256: str, limit: int = 2000) -> dict[str, Any] | None:
    a = _analysis(sha256)
    if not a.behaviour:
        return None
    run = store().run_path(a.pe.sha256)
    return {
        "requests": _requests(run / "services.jsonl"),
        "capture": (run / "capture.pcapng").is_file(),
        "scoped": a.behaviour.scoped,
        "total": len(a.behaviour.events),
        "processes": a.behaviour.processes,
        "events": [
            {
                "record": e.record,
                "time": e.time,
                "kind": e.kind,
                "pid": e.pid,
                "image": e.image,
                "detail": behaviour.describe(e),
            }
            for e in sorted(a.behaviour.events, key=lambda e: e.time)[: min(max(limit, 1), 5000)]
        ],
    }


def _requests(path: Path, limit: int = 1000) -> list[dict[str, str]]:
    """What the simulated DNS and HTTP services were asked for during the last run."""
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as lines:
        rows = [json.loads(line) for line in itertools.islice(lines, limit)]
    return [{k: str(r.get(k, "")) for k in ("time", "service", "request", "body")} for r in rows]


@app.get("/api/samples/{sha256}/capture")
def packet_capture(sha256: str) -> FileResponse:
    a = _analysis(sha256)
    path = store().run_path(a.pe.sha256) / "capture.pcapng"
    if not path.is_file():
        raise HTTPException(404, "No packet capture for this sample")
    return FileResponse(
        path, media_type="application/x-pcapng", filename=f"{a.pe.sha256[:12]}.pcapng"
    )


def _read(file: UploadFile, limit: int = 20 * 1024 * 1024) -> bytes:
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, "That file is too large")
    return data


@app.post("/api/research/source")
def review_source(files: list[UploadFile]) -> list[Finding]:
    out: list[Finding] = []
    for file in files[:200]:
        name = Path((file.filename or "source.c").replace("\\", "/")).name
        if Path(name).suffix.lower() in source.SUFFIXES:
            out += source.audit_text(_read(file).decode("utf-8", "replace"), name)
    return sorted(out, key=lambda f: (-f.severity.rank, f.id))


@app.post("/api/research/services")
def review_services(file: UploadFile) -> list[Finding]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "services.reg"
        path.write_bytes(_read(file))
        return surface.service_findings(path)


@app.get("/api/compare")
def compare(old: str, new: str) -> dict[str, Any]:
    a, b = _analysis(old), _analysis(new)
    return {
        "old": summarise(a),
        "new": summarise(b),
        "similarity": similarity.compare(a, b),
        "diff": bindiff.compare(a.code, b.code) if a.code and b.code else None,
    }


@app.delete("/api/samples/{sha256}", status_code=204)
def delete(sha256: str) -> None:
    try:
        deleted = store().delete(sha256)
    except ValueError as error:
        raise HTTPException(404, "Sample not found") from error
    if not deleted:
        raise HTTPException(404, "Sample not found")


def main() -> None:
    uvicorn.run(app, host="127.0.0.1", port=8000)
