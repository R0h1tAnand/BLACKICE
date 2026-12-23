"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { count, formatBytes, formatDate, level } from "@/lib/format";
import type { Summary } from "@/lib/types";

export function SampleList({ samples }: { samples: Summary[] }) {
  const router = useRouter();
  const [confirming, setConfirming] = useState<string | null>(null);
  const [gone, setGone] = useState<string[]>([]);
  const [error, setError] = useState("");
  const shown = samples.filter((s) => !gone.includes(s.sha256));

  async function remove(sha256: string) {
    setConfirming(null);
    setError("");
    setGone((list) => [...list, sha256]);
    const reply = await fetch(`/api/samples/${sha256}`, { method: "DELETE" }).catch(() => null);
    if (!reply?.ok) {
      setGone((list) => list.filter((id) => id !== sha256));
      setError("The sample could not be deleted.");
    }
    router.refresh();
  }

  if (shown.length === 0) {
    return <p className="text-muted">No samples yet. Results appear here after your first file.</p>;
  }

  return (
    <>
      {error && (
        <p role="alert" className="text-warn font-medium">
          {error}
        </p>
      )}
      <ul className="ledger stagger">
        {shown.map((s, i) => (
          <li
            key={s.sha256}
            className="flex flex-wrap items-center gap-x-5 gap-y-2"
            style={{ "--i": i } as React.CSSProperties}
          >
            <div className="min-w-0 flex-1 basis-64">
              <Link
                href={`/samples/${s.sha256}`}
                className="row-link block truncate text-base font-semibold"
              >
                {s.name}
              </Link>
              <p className="text-muted mono truncate">{s.sha256.slice(0, 32)}</p>
              <p className="text-muted">
                {s.kind}, {s.machine}, {formatBytes(s.size)}, {formatDate(s.created)} UTC
              </p>
            </div>
            <div className="grid w-full gap-1 sm:w-56">
              <p className="text-muted flex justify-between text-[0.8125rem]">
                <span>Priority</span>
                <span>{s.score} of 100</span>
              </p>
              <div className="meter" aria-hidden="true">
                <i data-level={level(s.score)} style={{ width: `${s.score}%` }} />
              </div>
              <p className="text-muted text-[0.8125rem]">
                {count(s.high, "high finding")}, {count(s.techniques, "technique")}
              </p>
            </div>
            {confirming === s.sha256 ? (
              <div className="flex gap-2">
                <button type="button" className="btn btn-danger" onClick={() => remove(s.sha256)}>
                  Delete sample
                </button>
                <button type="button" className="btn" onClick={() => setConfirming(null)} autoFocus>
                  Keep
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn btn-quiet max-sm:-ml-4"
                onClick={() => setConfirming(s.sha256)}
                aria-label={`Delete ${s.name}`}
              >
                Delete
              </button>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}
