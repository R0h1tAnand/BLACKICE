"use client";

import { useState, useSyncExternalStore } from "react";

import { Copy } from "@/components/copy";
import { formatBytes, formatDate, level } from "@/lib/format";
import type { Sample } from "@/lib/types";

import { Attack } from "./attack";
import { Behaviour } from "./behaviour";
import { Code } from "./code";
import { Findings } from "./findings";
import { Overview } from "./overview";
import { Rules } from "./rules";
import { Strings } from "./strings";
import { Structure } from "./structure";

const TABS = ["overview", "findings", "structure", "code", "behaviour", "strings", "attack", "rules"] as const;
export type Tab = (typeof TABS)[number];
const LABELS: Record<Tab, string> = {
  overview: "Overview",
  findings: "Findings",
  structure: "Structure",
  code: "Code",
  behaviour: "Behaviour",
  strings: "Strings",
  attack: "ATT&CK",
  rules: "Rules",
};

export type Open = (tab: Tab, address?: number) => void;

// The tab lives in the URL fragment, so a view can be linked and survives reload.
function subscribe(change: () => void) {
  window.addEventListener("hashchange", change);
  return () => window.removeEventListener("hashchange", change);
}

function show(tab: Tab) {
  window.location.hash = tab;
}

export function Workbench({ sample }: { sample: Sample }) {
  const hash = useSyncExternalStore(
    subscribe,
    () => window.location.hash.slice(1),
    () => "",
  );
  const tab = TABS.find((t) => t === hash) ?? "overview";
  const [address, setAddress] = useState<number | null>(null);
  const { summary, pe } = sample;

  const open: Open = (next, target) => {
    if (target !== undefined) setAddress(target);
    show(next);
  };

  return (
    <>
      <div className="flex flex-wrap items-end gap-x-6 gap-y-4">
        <div className="min-w-0 flex-1 basis-80">
          <h1 className="break-all">{summary.name}</h1>
          <p className="text-muted mono mt-1">{summary.sha256}</p>
          <p className="text-muted mt-1">
            {summary.kind}, {pe.bits}-bit {summary.machine}, {formatBytes(summary.size)}, analysed{" "}
            {formatDate(summary.created)} UTC
          </p>
        </div>
        <div className="w-full sm:w-56">
          <p className="text-muted mb-1 flex justify-between text-[0.8125rem]">
            <span>Triage priority</span>
            <span>{summary.score} of 100</span>
          </p>
          <div className="meter" aria-hidden="true">
            <i data-level={level(summary.score)} style={{ width: `${summary.score}%` }} />
          </div>
        </div>
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        <Copy text={summary.sha256} label="Copy SHA-256" />
        <a className="btn" href={`/api/samples/${summary.sha256}/report`} download>
          Download HTML report
        </a>
        <a className="btn" href={`/api/samples/${summary.sha256}/report?format=md`} download>
          Download Markdown
        </a>
        <a className="btn" href={`/api/samples/${summary.sha256}/stix`} download>
          Export STIX
        </a>
      </div>
      {sample.stages.some((s) => !s.ok) && (
        <p role="alert" className="text-warn mt-4 font-medium">
          Incomplete analysis:{" "}
          {sample.stages
            .filter((s) => !s.ok)
            .map((s) => `${s.name} (${s.detail})`)
            .join("; ")}
        </p>
      )}

      <div className="mt-8 mb-6">
        <div role="tablist" aria-label="Views" className="segmented tabs">
          {TABS.map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              id={`tab-${t}`}
              aria-controls="view"
              aria-selected={t === tab}
              aria-current={t === tab ? "true" : undefined}
              onClick={() => open(t)}
            >
              {LABELS[t]}
            </button>
          ))}
        </div>
      </div>

      <section key={tab} id="view" role="tabpanel" aria-labelledby={`tab-${tab}`} className="enter">
        {tab === "overview" && <Overview sample={sample} open={open} />}
        {tab === "findings" && <Findings sample={sample} open={open} />}
        {tab === "structure" && <Structure pe={pe} />}
        {tab === "code" && <Code sample={sample} selected={address} onSelect={setAddress} />}
        {tab === "behaviour" && <Behaviour sha256={summary.sha256} />}
        {tab === "strings" && <Strings sha256={summary.sha256} total={sample.string_count} />}
        {tab === "attack" && <Attack sample={sample} />}
        {tab === "rules" && <Rules sha256={summary.sha256} />}
      </section>
    </>
  );
}
