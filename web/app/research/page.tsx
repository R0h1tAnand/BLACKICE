import type { Metadata } from "next";

import { Research } from "@/components/research";

export const metadata: Metadata = { title: "Research" };

export default function ResearchPage() {
  return (
    <div className="mx-auto max-w-4xl">
      <h1>Review what crosses a boundary</h1>
      <p className="text-muted mt-2 mb-6 max-w-prose">
        Find memory-safety risks in C and C++ source, and unsafe service setups in a registry
        export. Driver and pipe checks run automatically when you analyse a binary.
      </p>
      <Research />
    </div>
  );
}
