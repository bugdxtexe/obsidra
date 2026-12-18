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

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // When the setup status cannot be read, do not assume "not initialized": that would
  // show the setup form for an instance that already has a password, and submitting
  // would overwrite it. Close the entry point in that case.
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Cannot reach the backend");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("Passwords do not match");
      return;
    }
    if (password.length < 12) {
      setError("Password must be at least 12 characters");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password, setupToken);
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Setup failed");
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
            Checking setup status
          </span>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <div className="space-y-8">
        <div style={{ animation: "reveal-up 0.62s cubic-bezier(0.22, 1, 0.36, 1) both" }}>
          <div className="eyebrow">First run</div>
          <h1 className="mt-4 text-[32px] font-semibold leading-[1.05] tracking-[-0.035em] sm:text-[36px]">
            {unavailable ? "Setup unavailable" : <AnimatedWords text="Set login password" gradient />}
          </h1>
          <p className="mt-3 max-w-sm text-sm leading-relaxed text-muted-foreground">
            {unavailable
              ? "The backend or database is unavailable, so setup is closed to protect the existing password. Restore the service and try again."
              : "Set the operator password for this instance, twelve characters minimum."}
          </p>
          <div className="signal-rule mt-6" />
        </div>

        <div style={{ animation: "reveal-up 0.62s cubic-bezier(0.22, 1, 0.36, 1) 80ms both" }}>
          {unavailable ? (
            <div className="flex flex-col gap-5">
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
                type="button"
                className="h-11 w-full font-medium disabled:bg-muted disabled:text-muted-foreground disabled:opacity-100"
                onClick={() => window.location.reload()}
              >
                Retry
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-5">
              <div className="space-y-2">
                <Label htmlFor="password" className="text-[13px]">
                  New password
                </Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 12 characters"
                  autoFocus
                  autoComplete="new-password"
                  className="h-11 bg-card/60 focus-visible:border-signal focus-visible:ring-signal/40"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="confirm" className="text-[13px]">
                  Confirm password
                </Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="Re-enter password"
                  autoComplete="new-password"
                  className="h-11 bg-card/60 focus-visible:border-signal focus-visible:ring-signal/40"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="setup-token" className="text-[13px]">
                  Setup token <span className="text-muted-foreground">(required behind a proxy)</span>
                </Label>
                <Input
                  id="setup-token"
                  type="password"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder="Paste the token printed on the server console"
                  autoComplete="off"
                  className="h-11 bg-card/60 focus-visible:border-signal focus-visible:ring-signal/40"
                />
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Leave blank for direct loopback setup. Behind a reverse proxy or Docker, paste the one-time token
                  printed on the server console (stderr).
                </p>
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
                disabled={loading || !password || !confirm}
              >
                {loading ? "Saving..." : "Set password and sign in"}
              </Button>
            </form>
          )}
        </div>
      </div>
    </AuthShell>
  );
}
