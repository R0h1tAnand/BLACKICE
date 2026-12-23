"use client";

import { useState } from "react";

import type { Sample, Severity } from "@/lib/types";

import { FindingRow } from "./finding-row";
import type { Open } from "./workbench";

const FILTERS: (Severity | "all")[] = ["all", "high", "medium", "low", "info"];

export function Findings({ sample, open }: { sample: Sample; open: Open }) {
  const [filter, setFilter] = useState<Severity | "all">("all");
  const shown = sample.findings.filter((f) => filter === "all" || f.severity === filter);
  return (
    <>
      <fieldset className="segmented mb-2">
        <legend className="sr-only">Severity</legend>
        {FILTERS.map((value) => (
          <label key={value} className="capitalize">
            <input
              type="radio"
              name="severity"
              checked={filter === value}
              onChange={() => setFilter(value)}
            />
            {value}
          </label>
        ))}
      </fieldset>
      {shown.length === 0 ? (
        <p className="text-muted mt-3">No findings at this severity.</p>
      ) : (
        <ul key={filter} className="ledger stagger">
          {shown.map((f, i) => (
            <FindingRow
              key={f.id}
              index={i}
              finding={f}
              functions={sample.functions}
              open={open}
            />
          ))}
        </ul>
      )}
    </>
  );
}
