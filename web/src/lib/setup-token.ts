// PLAT-07: first-run setup behind a reverse proxy or Docker NAT needs the
// one-time setup token printed on the server console. Direct loopback setup
// remains tokenless, so the header is sent only when the operator pastes one.

export const SETUP_TOKEN_HEADER = "X-Obsidra-Setup-Token";

export interface InitPasswordRequest {
  path: "/auth/init";
  init: {
    method: "POST";
    body: string;
    headers: Record<string, string>;
  };
}

export function setupTokenHeaders(setupToken: string): Record<string, string> {
  const token = setupToken.trim();
  return token ? { [SETUP_TOKEN_HEADER]: token } : {};
}

export function buildInitPasswordRequest(password: string, setupToken = ""): InitPasswordRequest {
  return {
    path: "/auth/init",
    init: {
      method: "POST",
      body: JSON.stringify({ password }),
      headers: setupTokenHeaders(setupToken),
    },
  };
}
