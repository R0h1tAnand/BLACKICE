"use client";

export default function Error({ reset }: { error: Error; reset: () => void }) {
  return (
    <>
      <h1>This page failed to load</h1>
      <p className="text-muted mt-2 mb-5">The terminal running the dashboard has the details.</p>
      <button type="button" className="btn btn-primary" onClick={reset}>
        Try again
      </button>
    </>
  );
}
