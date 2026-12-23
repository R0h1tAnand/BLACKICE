"use client";

import { useEffect, useState } from "react";

type Found = { value: string; kind: string; location: string };

export function Strings({ sha256, total }: { sha256: string; total: number }) {
  const [query, setQuery] = useState("");
  const [found, setFound] = useState<Found[] | null>(null);

  useEffect(() => {
    const stop = new AbortController();
    const wait = setTimeout(() => {
      fetch(`/api/samples/${sha256}/strings?q=${encodeURIComponent(query)}`, {
        signal: stop.signal,
      })
        .then((r) => r.json())
        .then(setFound)
        .catch(() => !stop.signal.aborted && setFound([]));
    }, 150);
    return () => {
      clearTimeout(wait);
      stop.abort();
    };
  }, [sha256, query]);

  return (
    <>
      <input
        className="field max-w-md"
        aria-label="Search strings"
        placeholder={`Search ${total} strings`}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
      />
      {found === null ? (
        <div className="skeleton" role="status" aria-label="Loading" />
      ) : found.length === 0 ? (
        <p className="text-muted mt-3">No string contains that.</p>
      ) : (
        <table className="matrix mt-3">
          <thead>
            <tr>
              <th>Location</th>
              <th>Kind</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {found.map((s, i) => (
              <tr key={i}>
                <td className="mono text-muted">{s.location}</td>
                <td data-label="Kind">{s.kind}</td>
                <td className="mono">{s.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {found && found.length === 300 && (
        <p className="text-muted mt-2">Showing the first 300. Search to narrow the list.</p>
      )}
    </>
  );
}
