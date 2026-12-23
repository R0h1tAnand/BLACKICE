"use client";

import { useEffect, useState } from "react";

import { Copy } from "@/components/copy";

type Match = { sha256: string; name: string; matched: boolean };

function useText(url: string) {
  const [text, setText] = useState<string | null>(null);
  useEffect(() => {
    fetch(url)
      .then((r) => (r.ok ? r.text() : "The rule could not be generated."))
      .then(setText)
      .catch(() => setText("The API did not answer."));
  }, [url]);
  return [text, setText] as const;
}

export function Rules({ sha256 }: { sha256: string }) {
  const [rule, setRule] = useText(`/api/samples/${sha256}/yara`);
  const [sigma] = useText(`/api/samples/${sha256}/sigma`);
  const [matches, setMatches] = useState<Match[] | null>(null);
  const [problem, setProblem] = useState("");
  const [testing, setTesting] = useState(false);

  async function test() {
    setTesting(true);
    setProblem("");
    setMatches(null);
    const reply = await fetch(`/api/samples/${sha256}/yara/test`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rule }),
    }).catch(() => null);
    if (reply?.ok) setMatches(await reply.json());
    else setProblem((await reply?.json().catch(() => null))?.detail ?? "The test did not run.");
    setTesting(false);
  }

  return (
    <div className="grid gap-10 lg:grid-cols-2">
      <div className="min-w-0">
        <h2 className="mb-2">YARA</h2>
        {rule === null ? (
          <div className="skeleton" role="status" aria-label="Loading" />
        ) : (
          <>
            <textarea
              className="code w-full"
              rows={20}
              spellCheck={false}
              aria-label="YARA rule, editable"
              value={rule}
              onChange={(e) => setRule(e.target.value)}
            />
            <div className="mt-2 flex flex-wrap gap-2">
              <button type="button" className="btn btn-primary" onClick={test} disabled={testing}>
                {testing && <span className="spinner" aria-hidden="true" />}
                Test against stored samples
              </button>
              <Copy text={rule} label="Copy rule" />
            </div>
          </>
        )}
        {problem && (
          <p role="alert" className="text-warn mt-2 font-medium">
            {problem}
          </p>
        )}
        {matches && (
          <ul className="ledger stagger mt-2">
            {matches.map((m, i) => (
              <li
                key={m.sha256}
                className="flex justify-between gap-4"
                style={{ "--i": i } as React.CSSProperties}
              >
                <span className="min-w-0 truncate">
                  {m.name} <span className="text-muted mono">{m.sha256.slice(0, 12)}</span>
                </span>
                <span className={m.matched ? "miss" : "text-muted"}>
                  {m.matched ? "Matched" : "No match"}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="min-w-0">
        <h2 className="mb-2">Sigma</h2>
        {sigma === null ? (
          <div className="skeleton" role="status" aria-label="Loading" />
        ) : (
          <>
            <pre className="code">{sigma}</pre>
            <div className="mt-2">
              <Copy text={sigma} label="Copy rules" />
            </div>
          </>
        )}
      </div>
    </div>
  );
}
