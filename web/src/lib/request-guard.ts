/**
 * Per-key request tokens (FE-8). Every async load that can race itself (or a
 * task switch) takes a token with next(key) before issuing, and applies its
 * result only if isCurrent(key, token) still holds when the response lands.
 * invalidate(key) supersedes one key's in-flight work; invalidate() with no
 * key supersedes everything — call it when the task/session context switches.
 *
 * This is the generalized form of the reqTokenRef pattern sessions-tab
 * already used for loadSession; loadEarlier and the intents lists share the
 * same guard so their late responses cannot clobber newer state.
 */
export interface RequestGuard {
  /** Issue the next token for a key, superseding any earlier one. */
  next(key: string): number;
  /** The key's current token (0 before the first next/invalidate). */
  current(key: string): number;
  /** True when token is still the latest issued for key. */
  isCurrent(key: string, token: number): boolean;
  /** Supersede in-flight work: one key, or every key when key is omitted. */
  invalidate(key?: string): void;
}

export function createRequestGuard(): RequestGuard {
  const tokens = new Map<string, number>();

  function bump(key: string): number {
    const token = (tokens.get(key) ?? 0) + 1;
    tokens.set(key, token);
    return token;
  }

  return {
    next: bump,
    current: (key) => tokens.get(key) ?? 0,
    isCurrent: (key, token) => (tokens.get(key) ?? 0) === token,
    invalidate: (key) => {
      if (key === undefined) {
        for (const existing of tokens.keys()) bump(existing);
        return;
      }
      bump(key);
    },
  };
}
