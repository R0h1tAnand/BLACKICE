"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";

import { count } from "@/lib/format";

type Process = { key: string; parent: string; pid: number; image: string; command_line: string };
type Entry = {
  record: string;
  time: string;
  kind: string;
  pid: number;
  image: string;
  detail: string;
};
type Request = { time: string; service: string; request: string; body: string };
type Run = {
  scoped: boolean;
  total: number;
  processes: Process[];
  events: Entry[];
  requests: Request[];
  capture: boolean;
};

const base = (path: string) => path.split("\\").pop() || path;
const words = (kind: string) => kind.replaceAll("_", " ").replace(/^(api|dns)\b/, (w) => w.toUpperCase());

function Tree({
  processes,
  parent,
  seen,
}: {
  processes: Process[];
  parent: string;
  seen: Set<string>;
}) {
  // A process whose parent is not in the log starts its own branch.
  const known = new Set(processes.map((p) => p.key));
  const children = processes.filter(
    (p) => !seen.has(p.key) && (parent ? p.parent === parent : !known.has(p.parent)),
  );
  if (children.length === 0) return null;
  return (
    <ul className={`grid gap-2 ${parent ? "tree mt-2" : ""}`}>
      {children.map((p) => (
        <li key={p.key} className="enter">
          <p>
            <span className="mono font-medium">{base(p.image)}</span>{" "}
            <span className="text-muted mono">pid {p.pid}</span>
          </p>
          <p className="text-muted mono">{p.command_line || p.image}</p>
          <Tree processes={processes} parent={p.key} seen={new Set([...seen, p.key])} />
        </li>
      ))}
    </ul>
  );
}

export function Behaviour({ sha256 }: { sha256: string }) {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [run, setRun] = useState<Run | null | undefined>(undefined);
  const [kind, setKind] = useState("all");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");

  const load = useCallback(
    () =>
      fetch(`/api/samples/${sha256}/behaviour`)
        .then((r) => (r.ok ? r.json() : null))
        .then(setRun)
        .catch(() => setRun(null)),
    [sha256],
  );
  useEffect(() => {
    void load();
  }, [load]);

  async function attach(file: File | undefined) {
    if (!file || busy) return;
    setBusy(true);
    setProblem("");
    const form = new FormData();
    form.append("file", file);
    const reply = await fetch(`/api/samples/${sha256}/events`, {
      method: "POST",
      body: form,
    }).catch(() => null);
    if (reply?.ok) {
      await load();
      router.refresh();
    } else {
      setProblem((await reply?.json().catch(() => null))?.detail ?? "The log could not be read.");
    }
    setBusy(false);
  }

  if (run === undefined) return <div className="skeleton" role="status" aria-label="Loading" />;

  const picker = (
    <>
      <input
        ref={input}
        type="file"
        accept=".evtx,.xml,.jsonl"
        className="sr-only"
        tabIndex={-1}
        aria-label="Event log"
        onChange={(e) => {
          void attach(e.target.files?.[0]);
          e.target.value = "";
        }}
      />
      <button
        type="button"
        className={`btn ${run ? "" : "btn-primary"}`}
        disabled={busy}
        onClick={() => input.current?.click()}
      >
        {busy && <span className="spinner" aria-hidden="true" />}
        {run ? "Replace event log" : "Choose event log"}
      </button>
      {problem && (
        <p role="alert" className="text-warn font-medium">
          {problem}
        </p>
      )}
    </>
  );

  if (!run) {
    return (
      <div className="dropzone">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          {picker}
          <p className="text-muted min-w-0 flex-1 basis-60">
            Attach a Sysmon, Windows Event Log or agent export (.evtx, .xml, .jsonl) from your
            analysis VM, or run <code>blackice detonate</code>.
          </p>
        </div>
      </div>
    );
  }

  const kinds = [...new Set(run.events.map((e) => e.kind))].sort();
  const needle = query.toLowerCase();
  const shown = run.events.filter(
    (e) => (kind === "all" || e.kind === kind) && e.detail.toLowerCase().includes(needle),
  );

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <p className="mr-auto">
          {count(run.total, "event")}
          {run.scoped
            ? " from the sample's process tree."
            : ". The sample's process was not found, so nothing is filtered out."}
        </p>
        {run.capture && (
          <a className="btn" href={`/api/samples/${sha256}/capture`} download>
            Download packet capture
          </a>
        )}
        {picker}
      </div>

      <h2 className="group-title mb-3">Processes</h2>
      {run.processes.length ? (
        <Tree processes={run.processes} parent="" seen={new Set()} />
      ) : (
        <p className="text-muted">The log has no process creation events.</p>
      )}

      {run.requests.length > 0 && (
        <>
          <h2 className="group-title mb-1">Simulated services</h2>
          <p className="text-muted mb-3">
            Every request the guest made during the run. Windows makes some of its own.
          </p>
          <table className="matrix">
            <thead>
              <tr>
                <th>Time</th>
                <th>Service</th>
                <th>Request</th>
              </tr>
            </thead>
            <tbody>
              {run.requests.map((r, i) => (
                <tr key={i}>
                  <td className="mono text-muted">{r.time.replace("T", " ").slice(0, 23)}</td>
                  <td data-label="Service" className="uppercase">
                    {r.service}
                  </td>
                  <td className="mono">
                    {r.request}
                    {r.body && <span className="text-muted block">{r.body}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h2 className="group-title mb-3">Timeline</h2>
      <div className="flex flex-wrap gap-2">
        <select
          className="field w-auto capitalize"
          aria-label="Event type"
          value={kind}
          onChange={(e) => setKind(e.target.value)}
        >
          <option value="all">All events</option>
          {kinds.map((k) => (
            <option key={k} value={k}>
              {words(k)}
            </option>
          ))}
        </select>
        <input
          className="field max-w-sm"
          aria-label="Search events"
          placeholder="Search events"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      <table className="matrix mt-3">
        <thead>
          <tr>
            <th>Time</th>
            <th>Type</th>
            <th>Process</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {shown.slice(0, 500).map((e) => (
            <tr key={e.record}>
              <td className="mono text-muted" title={e.record}>
                {e.time.replace("T", " ").slice(0, 23) || e.record}
              </td>
              <td data-label="Type" className="capitalize">
                {words(e.kind)}
              </td>
              <td data-label="Process" className="mono">
                {base(e.image)} {e.pid || ""}
              </td>
              <td className="mono">{e.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {shown.length > 500 && (
        <p className="text-muted mt-2">Showing 500 of {shown.length}. Filter to narrow the list.</p>
      )}
    </>
  );
}
