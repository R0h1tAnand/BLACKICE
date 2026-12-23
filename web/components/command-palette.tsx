"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import type { Summary } from "@/lib/types";

type Command = { label: string; hint: string; href: string };

const PAGES: Command[] = [
  { label: "Analyse a file", hint: "Page", href: "/" },
  { label: "Compare two samples", hint: "Page", href: "/compare" },
  { label: "Review source or services", hint: "Page", href: "/research" },
];

export function CommandPalette() {
  const dialog = useRef<HTMLDialogElement>(null);
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [samples, setSamples] = useState<Command[]>([]);

  async function open() {
    setQuery("");
    setActive(0);
    dialog.current?.showModal();
    const found: Summary[] = await fetch("/api/samples")
      .then((r) => (r.ok ? r.json() : []))
      .catch(() => []);
    setSamples(found.map((s) => ({ label: s.name, hint: "Sample", href: `/samples/${s.sha256}` })));
  }

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        if (dialog.current?.open) dialog.current.close();
        else void open();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const needle = query.trim().toLowerCase();
  const results = [...PAGES, ...samples].filter((c) => c.label.toLowerCase().includes(needle));

  function go(command: Command | undefined) {
    if (!command) return;
    dialog.current?.close();
    router.push(command.href);
  }

  function onKeyDown(event: React.KeyboardEvent) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      setActive((i) => (i + step + results.length) % Math.max(results.length, 1));
    } else if (event.key === "Enter") {
      event.preventDefault();
      go(results[active]);
    }
  }

  return (
    <>
      <button
        type="button"
        className="btn max-sm:btn-icon"
        onClick={() => void open()}
        aria-label="Jump to"
        aria-keyshortcuts="Control+K"
      >
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="sm:hidden">
          <path
            d="M7.5 2.5a5 5 0 1 1 0 10 5 5 0 0 1 0-10m3.5 8.5 4.5 4.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
        <span className="max-sm:hidden">Jump to</span>
        <kbd className="mono text-muted max-sm:hidden">Ctrl K</kbd>
      </button>
      <dialog
        ref={dialog}
        className="sheet"
        aria-label="Jump to"
        onClick={(e) => e.target === e.currentTarget && e.currentTarget.close()}
      >
        <input
          role="combobox"
          aria-expanded="true"
          aria-controls="commands"
          aria-activedescendant={results[active] ? `command-${active}` : undefined}
          aria-label="Page or sample name"
          className="border-line w-full border-b bg-transparent px-4 py-3 -outline-offset-2"
          placeholder="Page or sample name"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActive(0);
          }}
          onKeyDown={onKeyDown}
          autoFocus
        />
        <ul id="commands" role="listbox" className="max-h-80 overflow-y-auto p-2">
          {results.map((command, index) => (
            <li
              key={command.href}
              id={`command-${index}`}
              role="option"
              aria-selected={index === active}
              className="aria-selected:bg-sunken flex cursor-pointer items-center gap-3 rounded-md px-2 py-2"
              onMouseMove={() => setActive(index)}
              onClick={() => go(command)}
            >
              <span className="min-w-0 flex-1 truncate">{command.label}</span>
              <span className="text-muted text-[0.8125rem]">{command.hint}</span>
            </li>
          ))}
          {results.length === 0 && <li className="text-muted px-2 py-2">Nothing by that name.</li>}
        </ul>
      </dialog>
    </>
  );
}
