"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { CircleAlertIcon } from "lucide-react";

import { AnimatedWords } from "@/components/fx/animated-words";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

import { AuthShell } from "../_components/auth-shell";

export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    // Already signed in: go straight to the main UI (static export, so no middleware redirect).
    // FE-1: the token is memory-only now; after a reload probe the HttpOnly
    // session cookie instead of trusting JS-readable storage.
    if (auth.getToken()) {
      window.location.replace("/function/tasks");
      return;
    }
    let cancelled = false;
    void (async () => {
      if (await auth.probeSession()) {
        if (!cancelled) window.location.replace("/function/tasks");
        return;
      }
      try {
        const { initialized } = await api.authStatus();
        if (!cancelled && !initialized) router.replace("/setup");
      } catch {
        if (!cancelled) setError("Cannot reach the backend");
      } finally {
        if (!cancelled) setChecking(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const { token } = await api.login("obsidra", password);
      auth.setToken(token);
      window.location.replace("/function/tasks");
    } catch {
      setError("Incorrect username or password");
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <AuthShell>
        <div role="status" aria-live="polite" className="flex items-center gap-3">
          <span aria-hidden="true" className="live-dot text-signal" />
          <span className="font-mono text-[10px] uppercase leading-none tracking-[0.16em] text-muted-foreground">
            Checking sign-in status
          </span>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <div className="space-y-8">
        <div style={{ animation: "reveal-up 0.62s cubic-bezier(0.22, 1, 0.36, 1) both" }}>
          <div className="eyebrow">Access control</div>
          <h1 className="mt-4 text-[32px] font-semibold leading-[1.05] tracking-[-0.035em] sm:text-[36px]">
            <AnimatedWords text="Sign in" gradient />
          </h1>
          <p className="mt-3 max-w-sm text-sm leading-relaxed text-muted-foreground">Sign in to the hunter console.</p>
          <div className="signal-rule mt-6" />
        </div>

        <div style={{ animation: "reveal-up 0.62s cubic-bezier(0.22, 1, 0.36, 1) 80ms both" }}>
          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <div className="space-y-2">
              <Label htmlFor="username" className="text-[13px]">
                Username
              </Label>
              <Input
                id="username"
                value="obsidra"
                readOnly
                className="h-11 bg-muted/60 text-muted-foreground focus-visible:border-signal focus-visible:ring-signal/40"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password" className="text-[13px]">
                Password
              </Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                autoFocus
                autoComplete="current-password"
                className="h-11 bg-card/60 focus-visible:border-signal focus-visible:ring-signal/40"
              />
            </div>
            {error && (
              <p
                role="alert"
                className="flex items-start gap-2 text-sm leading-relaxed text-[#b42345] dark:text-destructive"
              >
                <CircleAlertIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                <span>{error}</span>
              </p>
            )}
            <Button
              type="submit"
              className="h-11 w-full font-medium disabled:bg-muted disabled:text-muted-foreground disabled:opacity-100"
              style={loading ? { opacity: 1 } : undefined}
              aria-busy={loading}
              disabled={loading || !password}
            >
              {loading ? "Signing in..." : "Sign in"}
            </Button>
          </form>
        </div>
      </div>
    </AuthShell>
  );
}
