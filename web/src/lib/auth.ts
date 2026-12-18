// FE-1: the JWT lives in memory only. The persistent browser session is the
// server-set HttpOnly cookie (login/init set it; JS cannot read it), so an
// XSS payload cannot exfiltrate a long-lived credential from storage. The
// login JSON response token seeds memory for same-page API calls; after a
// reload, probeSession() revalidates via the cookie instead. Legacy
// localStorage values are deliberately ignored (one re-login on upgrade).

export function decodeBase64Url(segment: string): string {
  const base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  return atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
}

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

let memoryToken: string | null = null;

export const auth = {
  getToken(): string | null {
    if (memoryToken) return memoryToken;
    // Mock demo: no real login; return a fake token so the route guard passes and we go straight to the main UI.
    return process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null;
  },

  setToken(token: string): void {
    memoryToken = token;
  },

  clearToken(): void {
    memoryToken = null;
  },

  // Server-side logout: expire the HttpOnly session cookie before landing on
  // /login. Clearing only memory would let the login page's /api/auth/me probe
  // succeed from the still-valid seven-day cookie and redirect straight back
  // into the app. The local token is cleared even if the request fails.
  async logout(): Promise<void> {
    try {
      await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    } catch {
      // Best effort: still clear local state and return to the login page.
    } finally {
      memoryToken = null;
    }
  },

  // True when the HttpOnly session cookie still validates (post-reload).
  async probeSession(): Promise<boolean> {
    if (memoryToken) return true;
    try {
      const r = await fetch("/api/auth/me", { credentials: "same-origin" });
      return r.ok;
    } catch {
      return false;
    }
  },

  // Parse the current user from the JWT payload's sub field; display only, no signature verification.
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      const payload = JSON.parse(decodeBase64Url(parts[1]));
      const username: string = payload.sub ?? "Obsidra";
      return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
