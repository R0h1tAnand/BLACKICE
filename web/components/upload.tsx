"use client";

import { useRouter } from "next/navigation";
import { useRef, useState } from "react";

type State =
  | { step: "idle"; error?: string }
  | { step: "sending"; name: string; percent: number }
  | { step: "analysing"; name: string; stage: string };

type Job = { id: string; sha256: string; stage: string; done: boolean; error: string };

export function Upload() {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [state, setState] = useState<State>({ step: "idle" });
  const [over, setOver] = useState(false);
  const [deep, setDeep] = useState(true);
  const busy = state.step !== "idle";

  async function follow(job: Job, name: string) {
    while (!job.done) {
      setState({ step: "analysing", name, stage: job.stage });
      await new Promise((resolve) => setTimeout(resolve, 700));
      const reply = await fetch(`/api/jobs/${job.id}`);
      if (!reply.ok) throw new Error("The analysis job was lost. The API may have restarted.");
      job = await reply.json();
    }
    if (job.error) throw new Error(job.error);
    router.push(`/samples/${job.sha256}`);
    router.refresh();
    setState({ step: "idle" });
  }

  // XMLHttpRequest, because fetch cannot report upload progress.
  function send(file: File | undefined) {
    if (!file || busy) return;
    const fail = (error: string) => setState({ step: "idle", error });
    const request = new XMLHttpRequest();
    request.open("POST", `/api/samples?ghidra=${deep}&capa=${deep}&floss=${deep}`);
    request.upload.onprogress = (event) => {
      const percent = event.lengthComputable ? Math.round((event.loaded / event.total) * 100) : 0;
      setState({ step: "sending", name: file.name, percent });
    };
    request.onload = () => {
      let body: Partial<Job> & { detail?: string } = {};
      try {
        body = JSON.parse(request.responseText);
      } catch {
        // A proxy error is plain text.
      }
      if (request.status !== 202) {
        return fail(body.detail ?? "The API did not answer. Check that blackice-api is running.");
      }
      follow(body as Job, file.name).catch((error: Error) => fail(error.message));
    };
    request.onerror = () => fail("The upload was interrupted.");
    setState({ step: "sending", name: file.name, percent: 0 });
    const form = new FormData();
    form.append("file", file);
    request.send(form);
  }

  return (
    <div
      data-over={over}
      className="dropzone"
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        send(e.dataTransfer.files[0]);
      }}
    >
      <input
        ref={input}
        type="file"
        className="sr-only"
        tabIndex={-1}
        aria-label="Windows executable"
        onChange={(e) => {
          send(e.target.files?.[0]);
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
          {busy ? (
            <span className="spinner" aria-hidden="true" />
          ) : (
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" className="nudge">
              <path
                d="M8 10.5v-8m0 0L4.75 5.75M8 2.5l3.25 3.25M2.5 10.5v2a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-2"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          )}
          {state.step === "sending"
            ? "Uploading"
            : state.step === "analysing"
              ? "Analysing"
              : "Choose file"}
        </button>
        <p className="text-muted min-w-0 flex-1 basis-52" aria-live="polite">
          {state.step === "sending" && `${state.name}: ${state.percent}%`}
          {state.step === "analysing" && `${state.name}: ${state.stage}`}
          {state.step === "idle" &&
            (over ? "Release to analyse." : "or drop an EXE, DLL or driver. It is never executed.")}
        </p>
        <fieldset className="segmented" disabled={busy}>
          <legend className="sr-only">Analysis depth</legend>
          <label>
            <input type="radio" name="depth" checked={deep} onChange={() => setDeep(true)} />
            Full
          </label>
          <label>
            <input type="radio" name="depth" checked={!deep} onChange={() => setDeep(false)} />
            Quick
          </label>
        </fieldset>
      </div>
      <progress
        className="rail"
        hidden={!busy}
        max={100}
        value={state.step === "sending" ? state.percent : undefined}
        aria-label="Upload progress"
      />
      {state.step === "idle" && state.error && (
        <p role="alert" className="text-warn mt-3 font-medium">
          Analysis failed. {state.error}
        </p>
      )}
    </div>
  );
}
