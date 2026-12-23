import type { Sample } from "@/lib/types";

const ORDER = [
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "stealth",
  "defense-impairment",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];

export function Attack({ sample }: { sample: Sample }) {
  if (sample.techniques.length === 0) {
    return <p className="text-muted">No findings map to an ATT&amp;CK technique.</p>;
  }
  const title = new Map(sample.findings.map((f) => [f.id, f.title]));
  const tactics = [...new Set(sample.techniques.flatMap((t) => t.tactics))].sort(
    (a, b) => ORDER.indexOf(a) - ORDER.indexOf(b),
  );
  const groups = tactics.length ? tactics : ["unmapped"];
  return (
    <div className="stagger grid items-start gap-4 sm:grid-cols-2 lg:grid-cols-3">
      {groups.map((tactic, i) => (
        <div key={tactic} className="panel p-3" style={{ "--i": i } as React.CSSProperties}>
          <h2 className="mb-2 capitalize">{tactic.replaceAll("-", " ")}</h2>
          <ul className="grid gap-2">
            {sample.techniques
              .filter((t) => tactic === "unmapped" || t.tactics.includes(tactic))
              .map((t) => (
                <li key={t.id}>
                  <details className="fold">
                    <summary>
                      <span className="sev min-w-0!" data-level={t.severity}>
                        <span className="sr-only">{t.severity}</span>
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block">{t.name}</span>
                        <span className="text-muted mono block">{t.id}</span>
                      </span>
                    </summary>
                    <ul className="tree text-muted mt-1 ml-1">
                      {t.findings.map((id) => (
                        <li key={id}>{title.get(id) ?? id}</li>
                      ))}
                    </ul>
                  </details>
                </li>
              ))}
          </ul>
        </div>
      ))}
    </div>
  );
}
