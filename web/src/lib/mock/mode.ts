/**
 * Mock strictness (FE-10). The mock handler used to answer every unmatched
 * route with a plausible fake success ({ok:true} / [] / {}), so a missing
 * mock handler looked exactly like a working backend and drift between
 * lib/api.ts and lib/mock/handler.ts stayed invisible.
 *
 * Now an unhandled route THROWS (loudly, naming method + path) unless
 * leniency is explicitly opted into with NEXT_PUBLIC_MOCK_LENIENT=1
 * (MOCK_LENIENT=1 also works outside the browser bundle). The lenient
 * fallback keeps the historic shapes so demo deployments that rely on
 * unimplemented routes can opt back in knowingly.
 *
 * Coverage of the api surface is pinned by lib/mock-contract.test.mjs.
 */

export type MockEnv = Readonly<Record<string, string | undefined>>;

export function isMockLenient(env: MockEnv = process.env): boolean {
  return env.NEXT_PUBLIC_MOCK_LENIENT === "1" || env.MOCK_LENIENT === "1";
}

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** The historic lenient shapes, preserved for opt-in demo mode. */
export function mockFallback(method: string, path: string): unknown {
  if (WRITE_METHODS.has(method.toUpperCase())) return { ok: true };
  return /(\/(tasks|profiles|conversations|rules|history|projects|tokens|agents|servers|skills|tools|findings|intents)s?$)|s$/.test(
    path,
  )
    ? []
    : {};
}

/**
 * Route-table tail: throws in strict mode, returns the lenient fallback
 * otherwise. The error message is what a developer sees instead of a
 * silent fake success — it names the exact route to implement.
 */
export function unhandledMock(method: string, path: string, options: { lenient?: boolean } = {}): unknown {
  const lenient = options.lenient ?? isMockLenient();
  if (lenient) return mockFallback(method, path);
  const message =
    `[mock] unhandled ${method.toUpperCase()} ${path} — no mock handler matched. ` +
    "Add one in lib/mock/handler.ts (see lib/mock-contract.test.mjs), " +
    "or set NEXT_PUBLIC_MOCK_LENIENT=1 to opt into the fake-success fallback.";
  console.error(message);
  throw new Error(message);
}
