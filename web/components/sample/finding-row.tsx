import { count, hex } from "@/lib/format";
import type { Finding, FunctionRow } from "@/lib/types";

import type { Open } from "./workbench";

/** The function that contains an address, when Ghidra saw one. */
export function containing(functions: FunctionRow[], location: string): FunctionRow | undefined {
  if (!location.startsWith("0x")) return undefined;
  const address = Number(location);
  return functions.find((f) => address >= f.address && address < f.address + f.size);
}

export function FindingRow({
  finding,
  functions,
  open,
  index,
}: {
  finding: Finding;
  functions: FunctionRow[];
  open: Open;
  index: number;
}) {
  return (
    <li style={{ "--i": index } as React.CSSProperties}>
      <details className="fold">
        <summary>
          <span className="sev" data-level={finding.severity}>
            {finding.severity}
          </span>
          <span className="min-w-0 flex-1 basis-48 font-semibold">{finding.title}</span>
          <span className="text-muted text-[0.8125rem]">
            {finding.source}, {count(finding.evidence.length, "piece")} of evidence
          </span>
          <span className="chevron" aria-hidden="true">
            ›
          </span>
        </summary>
        <div className="pt-3 sm:pl-24">
          {finding.description && <p className="mb-2">{finding.description}</p>}
          {finding.attack.length > 0 && (
            <p className="text-muted mb-2">ATT&amp;CK {finding.attack.join(", ")}</p>
          )}
          <ul className="grid gap-1">
            {finding.evidence.map((e, i) => {
              const target = containing(functions, e.location);
              return (
                <li key={i} className="flex flex-wrap items-baseline gap-x-3">
                  {target ? (
                    <button
                      type="button"
                      className="mono text-accent underline"
                      onClick={() => open("code", target.address)}
                      title={`Open ${target.name}`}
                    >
                      {e.location}
                    </button>
                  ) : (
                    <span className="mono text-muted">{e.location}</span>
                  )}
                  <span className="mono min-w-0">{e.excerpt}</span>
                  {target && (
                    <span className="text-muted text-[0.8125rem]">
                      in {target.name} at {hex(target.address)}
                    </span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      </details>
    </li>
  );
}
