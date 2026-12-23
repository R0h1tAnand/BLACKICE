import { NextResponse, type NextRequest } from "next/server";

import { isLocalHost } from "@/lib/host";

export function proxy(request: NextRequest) {
  if (isLocalHost(request.headers.get("host"))) return NextResponse.next();
  return new NextResponse("Forbidden", { status: 403 });
}

export const config = {
  // API requests are excluded so upload bodies are not buffered and cut at 10 MB.
  // The route handler checks the host itself.
  matcher: ["/((?!api/).*)"],
};
