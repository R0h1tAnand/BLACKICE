import { SampleList } from "@/components/sample-list";
import { Upload } from "@/components/upload";
import { api, ApiError } from "@/lib/server";
import type { Summary } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function Home() {
  let samples: Summary[] = [];
  let problem = "";
  try {
    samples = await api<Summary[]>("/api/samples");
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    problem = error.message;
  }
  return (
    <div className="mx-auto max-w-4xl">
      <h1>Analyse a Windows binary</h1>
      <p className="text-muted mt-2 mb-6 max-w-prose">
        Structure, capabilities, functions and indicators, each tied to an address or a record you
        can check.
      </p>
      <Upload />
      <h2 className="mt-10 mb-2">Samples</h2>
      {problem ? (
        <p role="alert" className="text-warn font-medium">
          {problem}
        </p>
      ) : (
        <SampleList samples={samples} />
      )}
    </div>
  );
}
