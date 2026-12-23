"use client";

import { useRef, useState } from "react";

import { count } from "@/lib/format";
import type { Finding } from "@/lib/types";

const MODES = {
  source: {
    label: "Source review",
    button: "Choose source files",
    hint: "C or C++ files. Each result points at a line to read, not a proven bug.",
    accept: ".c,.h,.cc,.cpp,.cxx,.hpp",
    field: "files",
    multiple: true,
  },
  services: {
    label: "Service audit",
    button: "Choose registry export",
    hint: "Run: reg export HKLM\\SYSTEM\\CurrentControlSet\\Services services.reg",
    accept: ".reg",
    field: "file",
    multiple: false,
  },
};
type Mode = keyof typeof MODES;

export function Research() {
  const input = useRef<HTMLInputElement>(null);
  const [mode, setMode] = useState<Mode>("source");
  const [found, setFound] = useState<Finding[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const current = MODES[mode];

  async function review(files: FileList | null) {
    if (!files?.length || busy) return;
    setBusy(true);
    setProblem("");
    setFound(null);
    const form = new FormData();
    for (const file of files) form.append(current.field, file);
    const reply = await fetch(`/api/research/${mode}`, { method: "POST", body: form }).catch(
      () => null,
    );
    if (reply?.ok) setFound(await reply.json());
    else setProblem("The files could not be reviewed. Check that blackice-api is running.");
    setBusy(false);
  }

  return (
    <>
      <fieldset className="segmented mb-4">
        <legend className="sr-only">Kind of review</legend>
        {(Object.keys(MODES) as Mode[]).map((key) => (
          <label key={key}>
            <input
              type="radio"
              name="mode"
              checked={mode === key}
              onChange={() => {
                setMode(key);
                setFound(null);
                setProblem("");
              }}
            />
            {MODES[key].label}
          </label>
        ))}
      </fieldset>

      <div
        className="dropzone"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          void review(e.dataTransfer.files);
        }}
      >
        <input
          ref={input}
          type="file"
          className="sr-only"
          tabIndex={-1}
          aria-label={current.button}
          accept={current.accept}
          multiple={current.multiple}
          onChange={(e) => {
            void review(e.target.files);
            e.target.value = "";
          }}
        />
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => input.current?.click()}
          >
            {busy && <span className="spinner" aria-hidden="true" />}
            {current.button}
          </button>
          <p className="text-muted min-w-0 flex-1 basis-60">{current.hint}</p>
        </div>
      </div>

      {problem && (
        <p role="alert" className="text-warn mt-4 font-medium">
          {problem}
        </p>
      )}
      {found && (
        <>
          <h2 className="mt-8 mb-2">{count(found.length, "result")}</h2>
          {found.length === 0 && <p className="text-muted">None of the checks matched.</p>}
          <ul className="ledger stagger">
            {found.map((f, i) => (
              <li key={f.id} style={{ "--i": i } as React.CSSProperties}>
                <details className="fold">
                  <summary>
                    <span className="sev" data-level={f.severity}>
                      {f.severity}
                    </span>
                    <span className="min-w-0 flex-1 basis-48 font-semibold">{f.title}</span>
                    <span className="text-muted text-[0.8125rem]">
                      {count(f.evidence.length, "place")}
                    </span>
                    <span className="chevron" aria-hidden="true">
                      ›
                    </span>
                  </summary>
                  <div className="pt-3 sm:pl-24">
                    {f.description && <p className="mb-2">{f.description}</p>}
                    <ul className="grid gap-1">
                      {f.evidence.map((e, n) => (
                        <li key={n} className="flex flex-wrap gap-x-3">
                          <span className="mono text-muted">{e.location}</span>
                          <span className="mono min-w-0">{e.excerpt}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </details>
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}
