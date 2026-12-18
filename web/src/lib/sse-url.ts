// SSE URL construction without query credentials.
//
// The HttpOnly session cookie authenticates streaming GETs, including the
// cross-origin dev backend on :8787 (localhost ports are same-site, so the
// cookie is sent when EventSource is created with { withCredentials: true }).
// Auth is negotiated by the browser's cookie jar, so EventSource's automatic
// reconnect reuses a live credential instead of replaying a consumed
// single-use ticket or exposing the long-lived JWT in a URL.

export type SseEnv = Record<string, string | undefined>;

export interface SseLocation {
  protocol: string;
  hostname: string;
}

function currentLocation(): SseLocation | undefined {
  return typeof window === "undefined" ? undefined : window.location;
}

function trimTrailingSlashes(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

export function sseBase(env?: SseEnv, location: SseLocation | undefined = currentLocation()): string {
  // Keep direct process.env reads in the default path: Next inlines
  // NEXT_PUBLIC_* only for static references, while tests may inject `env`.
  const configured = env === undefined ? process.env.NEXT_PUBLIC_SSE_BASE : env.NEXT_PUBLIC_SSE_BASE;
  if (configured !== undefined) return trimTrailingSlashes(configured);
  const nodeEnv = env === undefined ? process.env.NODE_ENV : env.NODE_ENV;
  if (nodeEnv !== "production" && location) {
    return `${location.protocol}//${location.hostname}:8787`;
  }
  return "";
}

export function sseUrl(path: string, env?: SseEnv, location: SseLocation | undefined = currentLocation()): string {
  const base = sseBase(env, location);
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${base}${normalizedPath}`;
}
