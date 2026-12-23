import { notFound } from "next/navigation";

export const API_URL = process.env.BLACKICE_API_URL ?? "http://127.0.0.1:8000";

export class ApiError extends Error {}

/** Server components read the engine directly. */
export async function api<T>(path: string): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_URL}${path}`, { cache: "no-store" });
  } catch {
    throw new ApiError("The API is not running. Start it with: uv run blackice-api");
  }
  if (response.status === 404) notFound();
  if (!response.ok) throw new ApiError(response.statusText);
  return (await response.json()) as T;
}
