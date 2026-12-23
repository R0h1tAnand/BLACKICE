"use client";

import { flushSync } from "react-dom";

export function ThemeToggle() {
  function toggle(event: React.MouseEvent<HTMLButtonElement>) {
    const root = document.documentElement;
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    const apply = () => {
      root.dataset.theme = next;
      try {
        localStorage.setItem("theme", next);
      } catch {
        // Private windows can refuse storage; the choice then lasts for this page.
      }
    };
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!document.startViewTransition || still) return apply();
    const box = event.currentTarget.getBoundingClientRect();
    root.style.setProperty("--x", `${box.left + box.width / 2}px`);
    root.style.setProperty("--y", `${box.top + box.height / 2}px`);
    const transition = document.startViewTransition(() => flushSync(apply));
    // A tab that is not painting times the animation out; the theme still changes.
    transition.ready.catch(() => {});
  }

  return (
    <button
      type="button"
      className="btn btn-quiet btn-icon"
      onClick={toggle}
      aria-label="Switch between light and dark theme"
      title="Switch theme"
    >
      {/* A disc that is half filled; it turns over with the theme. */}
      <svg
        width="20"
        height="20"
        viewBox="0 0 20 20"
        aria-hidden="true"
        className="transition-transform duration-500 [[data-theme=dark]_&]:rotate-180"
      >
        <circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M10 2.75a7.25 7.25 0 0 1 0 14.5z" fill="currentColor" />
      </svg>
    </button>
  );
}
