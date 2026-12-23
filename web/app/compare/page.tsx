import type { Metadata } from "next";

import { Compare } from "@/components/compare";
import { api, ApiError } from "@/lib/server";
import type { Comparison, Summary } from "@/lib/types";

export const metadata: Metadata = { title: "Compare" };
export const dynamic = "force-dynamic";

export default async function ComparePage({ searchParams }: PageProps<"/compare">) {
  const { old, new: next } = await searchParams;
  let samples: Summary[];
  let result: Comparison | null = null;
  try {
    samples = await api<Summary[]>("/api/samples");
    if (typeof old === "string" && typeof next === "string") {
      result = await api<Comparison>(`/api/compare?${new URLSearchParams({ old, new: next })}`);
    }
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    return (
      <p role="alert" className="text-warn font-medium">
        {error.message}
      </p>
    );
  }
  return (
    <>
      <h1>Compare two samples</h1>
      <p className="text-muted mt-2 mb-6 max-w-prose">
        Measure how alike two files are, and see which functions changed between builds.
      </p>
      <Compare samples={samples} result={result} />
    </>
  );
}
