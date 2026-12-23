import { hex } from "@/lib/format";
import type { Sample } from "@/lib/types";

import { FindingRow } from "./finding-row";
import type { Open } from "./workbench";

export function Overview({ sample, open }: { sample: Sample; open: Open }) {
  const { pe, findings, iocs } = sample;
  const top = findings.filter((f) => f.severity === "high" || f.severity === "medium").slice(0, 8);
  const facts: [string, string][] = [
    ["MD5", pe.md5],
    ["SHA-1", pe.sha1],
    ["Imphash", pe.imphash || "none"],
    ["Rich header hash", pe.rich_hash || "none"],
    ["Subsystem", pe.subsystem],
    ["Entry point", hex(pe.entry_point)],
    ["Image base", hex(pe.image_base)],
    ["Compile time in header", pe.timestamp.replace("T", " ").replace("+00:00", " UTC")],
    ["Linker", pe.linker],
    ["Signature", pe.signed ? "Present, not verified" : "Not signed"],
    ["Debug path", pe.debug_path || "none"],
  ];
  return (
    <div className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <div>
        <h2 className="mb-1">Read these first</h2>
        {top.length === 0 ? (
          <p className="text-muted">Nothing rated medium or higher.</p>
        ) : (
          <ul className="ledger stagger">
            {top.map((f, i) => (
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
        <button type="button" className="btn mt-4" onClick={() => open("findings")}>
          Show all {findings.length} findings
        </button>

        {sample.ioctls.length > 0 && (
          <>
            <h2 className="group-title">I/O control codes</h2>
            <table className="matrix">
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Function</th>
                  <th>Method</th>
                  <th>Access</th>
                  <th>Compared at</th>
                </tr>
              </thead>
              <tbody>
                {sample.ioctls.map((c) => (
                  <tr key={c.code}>
                    <td className="mono">{hex(c.code)}</td>
                    <td data-label="Function" className="mono">
                      {hex(c.function)}
                    </td>
                    <td data-label="Method" className={c.method === "NEITHER" ? "miss" : ""}>
                      {c.method}
                    </td>
                    <td data-label="Access">{c.access}</td>
                    <td data-label="At" className="mono text-muted">
                      {hex(c.address)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}

        <h2 className="group-title">Indicators</h2>
        {iocs.length === 0 ? (
          <p className="text-muted mt-3">No indicators were found in the strings.</p>
        ) : (
          <table className="matrix">
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Location</th>
              </tr>
            </thead>
            <tbody>
              {iocs.map((i) => (
                <tr key={`${i.kind}:${i.value}`}>
                  <td data-label="Type">{i.kind}</td>
                  <td className="mono">{i.value}</td>
                  <td className="mono text-muted">{i.location}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <aside>
        <h2 className="mb-3">File</h2>
        <dl className="grid gap-3">
          {facts.map(([term, value]) => (
            <div key={term}>
              <dt className="text-muted text-[0.8125rem]">{term}</dt>
              <dd className="mono">{value}</dd>
            </div>
          ))}
        </dl>
      </aside>
    </div>
  );
}
