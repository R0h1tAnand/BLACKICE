"use client";

import { useEffect, useState } from "react";

import { hex } from "@/lib/format";
import type { FunctionDetail, Sample } from "@/lib/types";

import { Cfg } from "./cfg";

type View = "decompiled" | "graph" | "calls";

export function Code({
  sample,
  selected,
  onSelect,
}: {
  sample: Sample;
  selected: number | null;
  onSelect: (address: number) => void;
}) {
  const [query, setQuery] = useState("");
  const [view, setView] = useState<View>("decompiled");
  const [loaded, setLoaded] = useState<FunctionDetail | null>(null);
  const [failed, setFailed] = useState(false);
  const address = selected ?? sample.functions[0]?.address;
  const sha256 = sample.summary.sha256;

  useEffect(() => {
    if (address === undefined) return;
    const stop = new AbortController();
    fetch(`/api/samples/${sha256}/functions/${address}`, { signal: stop.signal })
      .then((r) => (r.ok ? r.json() : Promise.reject(r)))
      .then((value: FunctionDetail) => {
        setLoaded(value);
        setFailed(false);
      })
      .catch(() => !stop.signal.aborted && setFailed(true));
    return () => stop.abort();
  }, [sha256, address]);

  if (sample.functions.length === 0) {
    return (
      <p className="text-muted">
        No functions: run a full analysis with Ghidra installed to see code here.
      </p>
    );
  }

  const needle = query.trim().toLowerCase();
  const list = sample.functions.filter(
    (f) => f.name.toLowerCase().includes(needle) || hex(f.address).includes(needle),
  );
  const names = new Map(sample.functions.map((f) => [f.address, f.name]));
  const detail = loaded?.address === address ? loaded : null;

  const links = (addresses: number[]) =>
    addresses.length === 0
      ? "none"
      : addresses.map((a) => (
          <button
            key={a}
            type="button"
            className="mono text-accent mr-3 underline"
            onClick={() => onSelect(a)}
          >
            {names.get(a) ?? hex(a)}
          </button>
        ));

  return (
    <div className="grid gap-6 lg:grid-cols-[18rem_minmax(0,1fr)]">
      <div>
        <input
          className="field mb-2"
          aria-label="Filter functions"
          placeholder="Filter by name or address"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <ul className="path-list panel max-h-64 lg:max-h-[36rem]" aria-label="Functions, most relevant first">
          {list.slice(0, 500).map((f) => (
            <li key={f.address}>
              <button
                type="button"
                aria-pressed={f.address === address}
                onClick={() => onSelect(f.address)}
              >
                <span className={`mono ${f.score >= 50 ? "miss" : "text-muted"}`}>{f.score}</span>
                <span className="min-w-0">
                  <span className="mono block truncate font-medium">{f.name}</span>
                  <span className="text-muted mono block">{hex(f.address)}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      </div>

      <div className="min-w-0">
        {failed && (
          <p role="alert" className="text-warn font-medium">
            The function could not be loaded.
          </p>
        )}
        {!detail && !failed && <div className="skeleton" role="status" aria-label="Loading" />}
        {detail && (
          <div key={detail.address} className="enter">
            <h2 className="mono">
              {detail.name} <span className="text-muted">at {hex(detail.address)}</span>
            </h2>
            {detail.reasons.length > 0 && (
              <p className="mt-1">Ranked because: {detail.reasons.join("; ")}.</p>
            )}
            <p className="mt-2">
              <span className="text-muted">Called by </span>
              {links(detail.callers)}
            </p>
            <p>
              <span className="text-muted">Calls </span>
              {links(detail.callees)}
            </p>
            <fieldset className="segmented my-3">
              <legend className="sr-only">Function view</legend>
              {(
                [
                  ["decompiled", "Decompiled"],
                  ["graph", "Control flow"],
                  ["calls", "Calls and strings"],
                ] as const
              ).map(([value, label]) => (
                <label key={value}>
                  <input
                    type="radio"
                    name="view"
                    checked={view === value}
                    onChange={() => setView(value)}
                  />
                  {label}
                </label>
              ))}
            </fieldset>
            {view === "decompiled" &&
              (detail.decompiled ? (
                <pre className="code">{detail.decompiled.trim()}</pre>
              ) : (
                <p className="text-muted">This function was not decompiled.</p>
              ))}
            {view === "graph" && <Cfg detail={detail} />}
            {view === "calls" && (
              <table className="matrix">
                <thead>
                  <tr>
                    <th>Address</th>
                    <th>Reference</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    ...detail.api_calls.map((c) => ({
                      site: c.site,
                      text: `${c.library} ${c.name}`,
                    })),
                    ...detail.strings.map((s) => ({ site: s.site, text: `"${s.value}"` })),
                  ]
                    .sort((a, b) => a.site - b.site)
                    .map((row, i) => (
                      <tr key={i}>
                        <td className="mono text-muted">{hex(row.site)}</td>
                        <td className="mono">{row.text}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
