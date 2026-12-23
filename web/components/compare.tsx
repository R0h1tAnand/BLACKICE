"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";

import { hex } from "@/lib/format";
import type { Comparison, Summary } from "@/lib/types";

const percent = (value: number) => `${Math.round(value * 100)}%`;

export function Compare({ samples, result }: { samples: Summary[]; result: Comparison | null }) {
  const router = useRouter();
  const [old, setOld] = useState(result?.old.sha256 ?? samples[1]?.sha256 ?? "");
  const [next, setNext] = useState(result?.new.sha256 ?? samples[0]?.sha256 ?? "");
  const [pending, start] = useTransition();

  if (samples.length < 2) {
    return <p className="text-muted">Analyse at least two files to compare them.</p>;
  }

  const pick = (label: string, value: string, set: (v: string) => void) => (
    <label className="grid min-w-0 flex-1 basis-64 gap-1">
      <span className="text-muted text-[0.8125rem]">{label}</span>
      <select className="field" value={value} onChange={(e) => set(e.target.value)}>
        {samples.map((s) => (
          <option key={s.sha256} value={s.sha256}>
            {s.name} ({s.sha256.slice(0, 8)})
          </option>
        ))}
      </select>
    </label>
  );

  return (
    <>
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          start(() => router.push(`/compare?old=${old}&new=${next}`));
        }}
      >
        {pick("Older or first file", old, setOld)}
        {pick("Newer or second file", next, setNext)}
        <button type="submit" className="btn btn-primary" disabled={pending || old === next}>
          {pending && <span className="spinner" aria-hidden="true" />}
          Compare files
        </button>
      </form>

      {result && (
        <div key={`${result.old.sha256}${result.new.sha256}`} className="enter mt-8">
          <h2 className="mb-3">Similarity {percent(result.similarity.score)}</h2>
          <dl className="grid max-w-xl gap-3">
            {Object.entries(result.similarity.parts).map(([name, value]) => (
              <div key={name}>
                <dt className="flex justify-between capitalize">
                  <span>{name}</span>
                  <span className="text-muted">{percent(value)}</span>
                </dt>
                <dd className="meter">
                  <i style={{ width: percent(value) }} />
                </dd>
              </div>
            ))}
          </dl>
          <p className="text-muted mt-3">
            Import hash {result.similarity.same_imphash ? "matches" : "differs"}, Rich header{" "}
            {result.similarity.same_rich_header ? "matches" : "differs or is absent"}.
          </p>

          <h2 className="group-title">Function changes</h2>
          {!result.diff ? (
            <p className="text-muted mt-3">Both files need a full analysis to diff functions.</p>
          ) : (
            <>
              <p className="my-3">
                {result.diff.unchanged} unchanged, {result.diff.changed.length} changed,{" "}
                {result.diff.added.length} added, {result.diff.removed.length} removed.
              </p>
              <ul className="ledger">
                {result.diff.changed.map((m) => (
                  <li key={`${m.old}-${m.new}`}>
                    <details className="fold">
                      <summary>
                        <span className="mono font-medium">{m.name}</span>
                        <span className="text-muted mono">
                          {hex(m.old)} to {hex(m.new)}
                        </span>
                        <span className="text-muted">{percent(m.similarity)} alike</span>
                        {m.security.length > 0 && (
                          <span className="miss">{m.security.join("; ")}</span>
                        )}
                        <span className="chevron" aria-hidden="true">
                          ›
                        </span>
                      </summary>
                      <pre className="code mt-3">
                        {m.patch
                          ? m.patch.split("\n").map((line, i) => (
                              <span
                                key={i}
                                className={
                                  line.startsWith("+")
                                    ? "add"
                                    : line.startsWith("-")
                                      ? "del"
                                      : "block"
                                }
                              >
                                {line || " "}
                              </span>
                            ))
                          : "Only the machine code differs."}
                      </pre>
                    </details>
                  </li>
                ))}
              </ul>
              {(["added", "removed"] as const).map(
                (kind) =>
                  result.diff![kind].length > 0 && (
                    <div key={kind}>
                      <h2 className="group-title capitalize">{kind} functions</h2>
                      <ul className="mt-2 grid sm:grid-cols-2 lg:grid-cols-3">
                        {result.diff![kind].map((name) => (
                          <li key={name} className="mono">
                            {name}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ),
              )}
            </>
          )}
        </div>
      )}
    </>
  );
}
