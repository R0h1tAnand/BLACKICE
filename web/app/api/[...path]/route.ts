// Forwards the browser's API calls to the local engine, streaming bodies both ways.
import { isLocalHost } from "@/lib/host";
import { API_URL } from "@/lib/server";

async function forward(request: Request) {
  if (!isLocalHost(request.headers.get("host"))) return new Response("Forbidden", { status: 403 });
  const origin = request.headers.get("origin");
  if (request.method !== "GET" && origin && !isLocalHost(new URL(origin).host)) {
    return Response.json({ detail: "Cross-origin request refused" }, { status: 403 });
  }
  const url = new URL(request.url);
  const headers = new Headers();
  const type = request.headers.get("content-type");
  if (type) headers.set("content-type", type);
  try {
    const reply = await fetch(`${API_URL}${url.pathname}${url.search}`, {
      method: request.method,
      headers,
      body: request.body,
      cache: "no-store",
      // Required by Node when the body is a stream.
      duplex: "half",
    } as RequestInit);
    const out = new Headers();
    for (const name of ["content-type", "content-disposition"]) {
      const value = reply.headers.get(name);
      if (value) out.set(name, value);
    }
    return new Response(reply.body, { status: reply.status, headers: out });
  } catch {
    return Response.json(
      { detail: "The API is not running. Start it with: uv run blackice-api" },
      { status: 502 },
    );
  }
}

export { forward as DELETE, forward as GET, forward as POST };
