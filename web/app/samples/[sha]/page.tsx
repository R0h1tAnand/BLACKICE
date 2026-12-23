import type { Metadata } from "next";

import { Workbench } from "@/components/sample/workbench";
import { api } from "@/lib/server";
import type { Sample } from "@/lib/types";

export async function generateMetadata({ params }: PageProps<"/samples/[sha]">): Promise<Metadata> {
  const { sha } = await params;
  const sample = await api<Sample>(`/api/samples/${encodeURIComponent(sha)}`);
  return { title: sample.summary.name };
}

export default async function SamplePage({ params }: PageProps<"/samples/[sha]">) {
  const { sha } = await params;
  const sample = await api<Sample>(`/api/samples/${encodeURIComponent(sha)}`);
  return <Workbench sample={sample} />;
}
