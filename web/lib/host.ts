// The dashboard has no login, so it only answers to local host names. This stops a
// web page from reaching it through DNS rebinding.
const LOCAL = /^(localhost|127\.0\.0\.1)(:\d+)?$/;

export function isLocalHost(host: string | null): boolean {
  return LOCAL.test(host ?? "");
}
