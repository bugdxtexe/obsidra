"use client";

import * as React from "react";

import {
  Loader2Icon,
  PlugZapIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  StarIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { LLMPoolMember, LLMPoolStatus, LLMProfile, LLMRetryOverride } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ProfileRetryFields, RetryPolicyPanel, ZERO_OVERRIDE } from "./_components/retry";
import { VisionProfileCard } from "./_components/vision-profile";

// The thinking switch (thinking.type) and thinking effort (reasoning_effort) are two
// [independent] fields set separately - some endpoints have no thinking field and enable
// reasoning from the effort parameter alone, so they must be decoupled.
// An empty string in the DB means [do not send] the field; Radix Select rejects an empty value,
// so the UI uses the "none" sentinel and converts to/from "" on store (NONE / fromStore / toStore).
const NONE = "none";
const fromStore = (v?: string) => (v ? v : NONE);
const toStore = (v: string) => (v === NONE ? "" : v);
const THINKING_TYPES: { value: string; label: string }[] = [
  { value: NONE, label: "Do not send (default)" },
  { value: "disabled", label: "Disabled" },
  { value: "enabled", label: "Enabled" },
];
// Which request field carries the output cap (only meaningful for the openai format).
// NONE <-> "" uses the same sentinel conversion.
const MAX_TOKENS_FIELDS: { value: string; label: string }[] = [
  { value: NONE, label: "max_tokens (default)" },
  { value: "max_completion_tokens", label: "max_completion_tokens" },
];
// The other two formats fix the field name, so the options are meaningless for them; the help
// text below says so outright.
const MAX_TOKENS_FIELD_HINTS: Record<string, string> = {
  openai:
    "Which key carries the cap. max_tokens is the default and nearly every compatible gateway accepts it; OpenAI's official reasoning models (o series / GPT-5) only accept max_completion_tokens and report unsupported_parameter when sent max_tokens.",
  anthropic: "Only selectable for the openai format. Anthropic's field name is fixed at max_tokens.",
  "openai-responses":
    "Only selectable for the openai format. The Responses API field name is fixed at max_output_tokens.",
};
const EFFORT_LEVELS: { value: string; label: string }[] = [
  { value: NONE, label: "Do not send (default)" },
  { value: "low", label: "low" },
  { value: "medium", label: "medium" },
  { value: "high", label: "high" },
  { value: "xhigh", label: "xhigh" },
  { value: "max", label: "max" },
];

function cooldownText(secs: number) {
  if (secs <= 0) return "";
  if (secs < 60) return `${secs}s`;
  return `${Math.ceil(secs / 60)}min`;
}

// Provider presets: base URL, format and key shape as the provider documents them.
// Choosing one fills the form, so the common failure ("wrong base URL", "key pasted
// into the wrong field") stops happening. Custom stays the default.
const PRESETS = [
  {
    key: "openrouter",
    label: "OpenRouter",
    base: "https://openrouter.ai/api/v1",
    format: "openai",
    keyHint: "sk-or-v1-...",
  },
  {
    key: "fireworks",
    label: "Fireworks",
    base: "https://api.fireworks.ai/inference/v1",
    format: "openai",
    keyHint: "fw_...",
  },
  {
    key: "dashscope",
    label: "DashScope",
    base: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
    format: "openai",
    keyHint: "sk-...",
  },
  {
    key: "anthropic",
    label: "Anthropic",
    base: "https://api.anthropic.com",
    format: "anthropic",
    keyHint: "sk-ant-...",
  },
] as const;

// providerHint turns the provider's own error text into the thing to change in this
// form. Providers answer with a status and a machine message; "401 Missing
// Authentication header" is not a sentence anyone should have to decode.
function providerHint(err: string): string | undefined {
  const e = err.toLowerCase();
  if (
    e.includes("missing authentication") ||
    e.includes("invalid api key") ||
    e.includes("invalid api-key") ||
    e.includes("401")
  ) {
    return "The provider rejected the key. Paste the full API key (leave the field empty only to keep the one already stored).";
  }
  if (e.includes("not a valid model") || (e.includes("model") && e.includes("400")) || e.includes("model_not_found")) {
    return "That model id does not exist on this provider. Use the refresh button next to Model to pick a real one.";
  }
  if (e.includes("403")) return "The key is valid but not allowed to use this model or endpoint.";
  if (e.includes("429")) return "Rate limited: lower the rate limits on this profile or try again later.";
  if (e.includes("deadline") || e.includes("timeout"))
    return "The provider did not answer in time. Check Base URL and proxy.";
  return undefined;
}

// The health shown on a profile card. A profile with no key cannot send anything at all, so it
// is reported before the breaker; other states come from polling breaker records (with polling
// off no new records appear, and "OK" then means no known fault).
type Health = { label: string; cls: string; hint?: string };
function healthOf(p: LLMProfile, m?: LLMPoolMember): Health {
  if (!p.api_key_hint) {
    return {
      label: "No key",
      cls: "border-muted-foreground/40 text-muted-foreground",
      hint: "No API key set, cannot call",
    };
  }
  if (m?.state === "tripped") {
    return {
      label: m.cooldown_secs > 0 ? `Tripped · ${cooldownText(m.cooldown_secs)}` : "Tripped",
      cls: "border-destructive/50 text-destructive",
      hint: m.last_error,
    };
  }
  if (m?.state === "degraded") {
    return {
      label: `Degraded · ${m.fails} failures`,
      cls: "border-amber-400/60 text-amber-600 shadow-[0_0_12px_-2px_rgb(255_154_61/0.55)] dark:text-amber-300",
      hint: m.last_error,
    };
  }
  return {
    label: "OK",
    cls: "border-emerald-400/60 text-emerald-600 shadow-[0_0_12px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300",
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// Polling config drawer
// ─────────────────────────────────────────────────────────────────────────────

function PoolSheet({
  open,
  onOpenChange,
  pool,
  onReload,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  pool: LLMPoolStatus | null;
  onReload: () => Promise<void>;
}) {
  const [busy, setBusy] = React.useState(false);

  // The cooldown countdown is the remaining seconds computed by the backend; poll only while the
  // drawer is open and some profile is unhealthy, so the clock actually ticks.
  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await onReload();
    },
    {
      intervalMs: 10_000,
      immediate: false,
      enabled: open && !!pool?.enabled && pool.chain.some((m) => m.state !== "ok"),
    },
  );

  async function toggle(patch: { llm_pool_enabled?: boolean; llm_pool_bind_fallback?: boolean }) {
    if (busy) return;
    setBusy(true);
    try {
      await api.setSettings(patch);
      await onReload();
      if (patch.llm_pool_enabled !== undefined) {
        toast.success(patch.llm_pool_enabled ? "LLM polling enabled" : "LLM polling disabled");
      } else {
        toast.success("Fallback settings updated");
      }
    } catch (e) {
      toast.error(`Update failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function recover(id?: string) {
    try {
      await api.resetLLMPool(id);
      await onReload();
      toast.success(id ? "Profile reset" : "All profiles reset");
    } catch (e) {
      toast.error(`Reset failed: ${(e as Error).message}`);
    }
  }

  const enabled = pool?.enabled ?? false;
  const chain = pool?.chain ?? [];
  // Members in the poll (those not marked "excluded from polling"); the order is the backend's
  // actual attempt order.
  const inChain = chain.filter((m) => m.active || !m.excluded);
  const tripped = chain.filter((m) => m.state === "tripped");

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            <ZapIcon className="size-4" /> LLM polling · failover
          </SheetTitle>
          <SheetDescription>
            When on, an agent <b>without an explicit model</b> switches to the next profile automatically when the
            current one is unavailable (no balance / dead key / rate limited / service error).
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-6">
          <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
            <div className="grid gap-0.5">
              <Label className="text-sm">Enable polling</Label>
              <p className="text-muted-foreground text-xs">
                Off by default. When off, only the active profile is used and a failure stays a failure.
              </p>
            </div>
            <Switch
              checked={enabled}
              disabled={busy}
              onCheckedChange={(v) => void toggle({ llm_pool_enabled: v })}
              aria-label="LLM polling switch"
            />
          </div>

          {enabled && (
            <>
              <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
                <div className="grid gap-0.5">
                  <Label className="text-sm">Also fall back when an assigned profile fails</Label>
                  <p className="text-muted-foreground text-xs">
                    Off by default: when an agent or task names a profile, only that one is used and a failure stays a
                    failure (no silent model swap). When on, a failing named profile also falls back to the polling
                    chain below.
                  </p>
                </div>
                <Switch
                  checked={pool?.bind_fallback ?? false}
                  disabled={busy}
                  onCheckedChange={(v) => void toggle({ llm_pool_bind_fallback: v })}
                  aria-label="Fallback on assigned-profile failure"
                />
              </div>

              <Separator />

              <div className="grid gap-2">
                <div className="flex items-center justify-between">
                  <Label className="text-sm">Poll order</Label>
                  {tripped.length > 0 && (
                    <Button size="sm" variant="ghost" onClick={() => void recover()}>
                      <RotateCcwIcon /> Reset all
                    </Button>
                  )}
                </div>
                {inChain.length < 2 && (
                  <p className="text-muted-foreground text-xs">
                    Only {inChain.length} usable profiles, so polling has no effect - it needs at least 2 profiles with
                    an API key that take part in polling.
                  </p>
                )}
                {chain.map((m) => {
                  const excluded = m.excluded && !m.active;
                  const order = excluded ? null : inChain.findIndex((x) => x.profile_id === m.profile_id) + 1;
                  return (
                    <div
                      key={m.profile_id}
                      className={cn(
                        "grid gap-1 rounded-lg border p-2.5 text-sm",
                        excluded && "opacity-55",
                        m.state === "tripped" && "border-destructive/40",
                      )}
                    >
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="w-5 shrink-0 text-center font-mono text-muted-foreground text-xs">
                          {order ?? "n/a"}
                        </span>
                        <span className="font-medium">{m.name}</span>
                        {m.active && (
                          <Badge
                            variant="outline"
                            className="border-amber-400/60 text-amber-600 shadow-[0_0_12px_-2px_rgb(255_176_32/0.55)] dark:text-amber-300"
                          >
                            Active
                          </Badge>
                        )}
                        {excluded && <Badge variant="outline">Excluded</Badge>}
                        <div className="ml-auto flex items-center gap-2">
                          {m.state === "tripped" && m.cooldown_secs > 0 && (
                            <span className="text-muted-foreground text-xs">
                              Cooldown {cooldownText(m.cooldown_secs)}
                            </span>
                          )}
                          {m.state === "degraded" && (
                            <span className="text-muted-foreground text-xs">{m.fails} failures in a row</span>
                          )}
                          {m.state !== "ok" && (
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-7"
                              aria-label="Reset now"
                              title="Reset now: clear the breaker and retry this profile on the next call"
                              onClick={() => void recover(m.profile_id)}
                            >
                              <RotateCcwIcon className="size-3.5" />
                            </Button>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 pl-7 text-muted-foreground text-xs">
                        <code className="truncate font-mono">{m.model}</code>
                        {!m.active && <span>Priority {m.priority}</span>}
                      </div>
                      {m.last_error && (
                        <p className="truncate pl-7 font-mono text-muted-foreground text-xs" title={m.last_error}>
                          {m.last_error}
                        </p>
                      )}
                    </div>
                  );
                })}
                {chain.length === 0 && (
                  <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
                    No profiles yet
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-dashed p-3 text-muted-foreground text-xs leading-relaxed">
                The active profile always holds position 1; the rest follow by priority, high to low (set per profile).
                A failing profile enters cooldown (60s, then 5min, then 30min), is skipped while cooling down, and
                returns automatically once it recovers. Profiles whose context window cannot hold the request are
                skipped. Agents and tasks with an explicit model do not join the poll by default.
              </div>
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Model profile drawer (new and edit share one form)
// ─────────────────────────────────────────────────────────────────────────────

function ProfileSheet({
  profile,
  open,
  onOpenChange,
  onSaved,
}: {
  profile: LLMProfile | null; // null = create new
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSaved: (id: string) => void;
}) {
  const isNew = !profile;
  const [name, setName] = React.useState("");
  const [format, setFormat] = React.useState<"anthropic" | "openai" | "openai-responses">("anthropic");
  const [model, setModel] = React.useState("");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [proxy, setProxy] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  // Last failed test, as classified by the server: a code and the sentence that says
  // which field to change. Cleared as soon as a test passes.
  const [diag, setDiag] = React.useState<{ code: string; hint: string } | null>(null);
  // Money view for this page: tokens are on the cards, spend was not visible at all.
  const [keyHint, setKeyHint] = React.useState("");
  const [rps, setRps] = React.useState("0");
  const [rpm, setRpm] = React.useState("0");
  const [cw, setCw] = React.useState("0"); // Context window (K tokens); 0 = default 200K
  const [thinkingType, setThinkingType] = React.useState(NONE);
  const [effort, setEffort] = React.useState(NONE);
  const [priority, setPriority] = React.useState("0"); // Poll position; higher goes first
  const [poolExclude, setPoolExclude] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true); // true = streaming (default); false = non-streaming
  const [maxTokens, setMaxTokens] = React.useState("0"); // Max output per reply; 0 = do not send
  const [maxTokensField, setMaxTokensField] = React.useState(NONE); // Which field carries the cap; NONE = max_tokens
  const [compactionThreshold, setCompactionThreshold] = React.useState("0"); // Explicit compaction trigger (tokens); 0 = automatic
  const [sessionHeaderKey, setSessionHeaderKey] = React.useState(""); // Custom session header name; empty = do not send
  const [retry, setRetry] = React.useState<LLMRetryOverride>(ZERO_OVERRIDE); // Retry overrides for this profile; all 0 = follow the global
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [models, setModels] = React.useState<string[]>([]);
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [modelsOpen, setModelsOpen] = React.useState(false);

  // Each open fills the form from the given profile (new resets to defaults). Closing and
  // reopening the drawer starts clean, with no trace of the previous profile.
  React.useEffect(() => {
    if (!open) return;
    setName(profile?.name ?? "");
    setFormat(profile?.format === "openai" || profile?.format === "openai-responses" ? profile.format : "anthropic");
    setModel(profile?.model ?? "");
    setBaseUrl(profile?.base_url ?? "");
    setProxy(profile?.proxy ?? "");
    setRps(String(profile?.rate_per_second ?? 0));
    setRpm(String(profile?.rate_per_minute ?? 0));
    setCw(String(profile?.context_window_k ?? 0));
    setThinkingType(fromStore(profile?.thinking_type));
    setEffort(fromStore(profile?.reasoning_effort));
    setPriority(String(profile?.priority ?? 0));
    setPoolExclude(profile?.pool_exclude ?? false);
    setStreaming(profile?.streaming ?? true);
    setMaxTokens(String(profile?.max_tokens ?? 0));
    setMaxTokensField(fromStore(profile?.max_tokens_field));
    setCompactionThreshold(String(profile?.compaction_threshold_tokens ?? 0));
    setSessionHeaderKey(profile?.session_header_key ?? "");
    setRetry(profile?.retry ?? ZERO_OVERRIDE);
    setApiKey("");
    setKeyHint(profile?.api_key_hint ?? "");
    setModels([]);
    setModelsOpen(false);
  }, [open, profile]);

  const profileId = profile ? Number(profile.id) : undefined;

  // Load the provider's model list as soon as a stored profile is opened, so the
  // Model field is validated against reality instead of guessed at. A failure here
  // is fine: the field still accepts a typed id.
  React.useEffect(() => {
    if (!open || !profile?.base_url) return;
    void loadModels();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, profile?.id]);

  // A model that the fetched catalogue does not contain is almost certainly a typo;
  // the provider will answer 400 for it. Warn, and block Save only when the list is
  // authoritative (it loaded and this id is not in it).
  const modelMismatch = models.length > 0 && model.trim() !== "" && !models.includes(model.trim());

  async function loadModels() {
    if (loadingModels) return;
    setLoadingModels(true);
    setModels([]);
    try {
      const r = await api.fetchLLMModels(format, baseUrl, apiKey, proxy, profileId);
      if (r.ok && r.models && r.models.length > 0) {
        setModels(r.models);
        setModelsOpen(true);
        toast.success(`Loaded ${r.models.length} models`);
      } else {
        toast.error(`Failed to load models: ${r.error ?? "no models returned"}`);
      }
    } catch (e) {
      toast.error(`Error loading models: ${(e as Error).message}`);
    } finally {
      setLoadingModels(false);
    }
  }

  async function testConnection() {
    if (testing) return;
    setTesting(true);
    try {
      // Test with the thinking parameters the profile would actually use, so a model that does
      // not support the field fails here instead of during a task. The profile id is passed so an
      // empty key field falls back to the stored key.
      const r = await api.testLLM(
        format,
        model,
        baseUrl,
        apiKey,
        proxy,
        toStore(thinkingType),
        toStore(effort),
        profileId,
        streaming,
        sessionHeaderKey.trim(),
      );
      // Show the reply too: seeing the model actually speak is what proves the session path works.
      if (r.ok) {
        setDiag(null);
        toast.success(`Connected · ${r.latency_ms ?? "?"}ms · ${r.model ?? model}`, {
          description: r.reply ? `Reply: ${r.reply}` : undefined,
        });
      } else {
        // The server classifies the provider's failure; fall back to the local rule set
        // against an older server that does not send a code yet.
        const hint = r.hint || providerHint(r.error ?? "") || "";
        const code = r.code ?? "";
        setDiag(code || hint ? { code, hint } : null);
        toast.error(`Connection failed: ${r.error ?? "unknown"}`, hint ? { description: hint } : undefined);
      }
    } catch (e) {
      toast.error(`Test error: ${(e as Error).message}`);
    } finally {
      setTesting(false);
    }
  }

  async function save() {
    if (!name.trim() || !model.trim()) {
      toast.error("Name and model are required");
      return;
    }
    if (saving) return;
    setSaving(true);
    try {
      const { id } = await api.saveLLMProfile({
        ...(profile ? { id: Number(profile.id) } : {}),
        name: name.trim(),
        format,
        model: model.trim(),
        base_url: baseUrl.trim(),
        proxy: proxy.trim(),
        api_key: apiKey,
        rate_per_second: Number(rps) || 0,
        rate_per_minute: Number(rpm) || 0,
        context_window_k: Number(cw) || 0,
        thinking_type: toStore(thinkingType),
        reasoning_effort: toStore(effort),
        priority: Number(priority) || 0,
        pool_exclude: poolExclude,
        streaming,
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        compaction_threshold_tokens: Math.max(0, Number(compactionThreshold) || 0),
        // The field-name switch only matters for openai (Chat Completions); other formats fall
        // back to the default. The backend normalizes the same way, so this just keeps the UI from
        // sending self-contradictory values.
        max_tokens_field: format === "openai" ? toStore(maxTokensField) : "",
        session_header_key: sessionHeaderKey.trim(),
        retry,
      });
      if (isNew) toast.success(`Created ${name.trim()} (use Set active on the card to enable it)`);
      else
        toast.success(profile?.is_default ? "Saved; the active profile applies at once, no restart needed" : "Saved");
      onSaved(String(id));
      onOpenChange(false);
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:min-w-[420px] data-[side=right]:sm:max-w-xl"
      >
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            {isNew ? "New model profile" : `Edit: ${profile?.name}`}
            {profile?.is_default && (
              <Badge
                variant="outline"
                className="border-amber-400/60 text-amber-600 shadow-[0_0_12px_-2px_rgb(255_176_32/0.55)] dark:text-amber-300"
              >
                Active
              </Badge>
            )}
          </SheetTitle>
          <SheetDescription>
            {isNew
              ? "A new profile is not activated automatically; use Set active on the card to enable it."
              : "Click Save after editing; the active profile applies to every agent as soon as it is saved."}
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          {diag && (
            <div className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-[12px]">
              <div className="font-mono text-[10px] uppercase tracking-[0.12em] text-destructive">
                {diag.code || "connection failed"}
              </div>
              {diag.hint && <p className="mt-1 text-muted-foreground">{diag.hint}</p>}
            </div>
          )}

          <div className="grid gap-2">
            <Label>Start from</Label>
            <div className="flex flex-wrap gap-2">
              {PRESETS.map((preset) => (
                <Button
                  key={preset.key}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setBaseUrl(preset.base);
                    setFormat(preset.format);
                    setDiag(null);
                    if (!name.trim()) setName(preset.label);
                  }}
                >
                  {preset.label}
                </Button>
              ))}
            </div>
            <p className="text-[11px] text-muted-foreground">
              Fills the base URL, format and expected key shape. Custom endpoints: set them by hand.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="p-name">Name</Label>
              <Input
                id="p-name"
                placeholder="e.g. OpenAI production"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="grid gap-2">
              <Label>Format</Label>
              <Select value={format} onValueChange={(v) => setFormat(v as "anthropic" | "openai" | "openai-responses")}>
                <SelectTrigger>
                  <SelectValue placeholder="Select a format" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="anthropic">Anthropic</SelectItem>
                  <SelectItem value="openai">OpenAI (Chat Completions)</SelectItem>
                  <SelectItem value="openai-responses">OpenAI (Responses API)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-model">Model</Label>
            <div className="flex gap-2">
              <Input
                id="p-model"
                className="font-mono"
                placeholder="claude-opus-4-8"
                value={model}
                onChange={(e) => setModel(e.target.value)}
              />
              {modelMismatch && (
                <p className="text-[11px] text-amber-500 [text-shadow:0_0_12px_rgb(255_154_61/0.45)]">
                  Not in this provider&apos;s model list. Pick one from the list or refresh it — an unknown id fails
                  with 400.
                </p>
              )}
              {/* modal: this Popover portals its content to <body>, outside the Sheet's scroll lock,
                  so without modal the list renders but never scrolls. modal gives it its own
                  topmost scroll lock. */}
              <Popover open={modelsOpen} onOpenChange={setModelsOpen} modal>
                <PopoverTrigger asChild>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon"
                    className="shrink-0"
                    disabled={loadingModels}
                    onClick={loadModels}
                    title="Load available models from the API"
                  >
                    {loadingModels ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
                  </Button>
                </PopoverTrigger>
                {models.length > 0 && (
                  <PopoverContent className="max-h-72 w-72 gap-0 overflow-y-auto overscroll-contain p-1" align="end">
                    {models.map((m) => (
                      <button
                        key={m}
                        type="button"
                        className="w-full shrink-0 rounded-md px-2 py-1.5 text-left font-mono text-xs hover:bg-accent hover:text-accent-foreground"
                        onClick={() => {
                          setModel(m);
                          setModelsOpen(false);
                        }}
                      >
                        {m}
                      </button>
                    ))}
                  </PopoverContent>
                )}
              </Popover>
            </div>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-base-url">Base URL (optional)</Label>
            <Input
              id="p-base-url"
              className="font-mono"
              placeholder="https://api.openai.com/v1"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
            />
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-proxy">Proxy (optional)</Label>
            <Input
              id="p-proxy"
              className="font-mono"
              placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080"
              value={proxy}
              onChange={(e) => setProxy(e.target.value)}
            />
            <p className="text-muted-foreground text-xs">
              Only LLM outbound requests use this proxy. Supports http/https/socks5 with optional credentials (e.g.
              socks5://user:pass@host:port; URL-encode special characters in the password). Empty means no proxy
              (direct).
            </p>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-session-header">Custom session header (optional)</Label>
            <Input
              id="p-session-header"
              className="font-mono"
              autoComplete="off"
              name="llm-session-header"
              placeholder="e.g. x-session-id (empty = do not send)"
              value={sessionHeaderKey}
              onChange={(e) => setSessionHeaderKey(e.target.value)}
            />
            <p className="text-muted-foreground text-xs">
              With a header name set, every request carries it with the value filled in as the
              <b>current session id</b> (chat sessions like conv-12, workers like exp3-worker-i87). Use it for gateways
              that do prompt caching or sticky routing on a session-id header; it stays stable across turns of one
              session and differs between sessions. Empty sends nothing.
            </p>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-api-key">API Key</Label>
            {/* Without this hint Chrome treats the sheet as a login form (it contains a password
                input) and fills the saved console credential into the key field; saving then
                overwrites the provider key with the browser password. */}
            <Input
              id="p-api-key"
              type="password"
              autoComplete="new-password"
              placeholder={keyHint ? `Set (${keyHint}); leave empty to keep it` : "sk-..."}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="grid gap-2">
              <Label htmlFor="p-rps">Rate limit per second</Label>
              <Input id="p-rps" type="number" min={0} value={rps} onChange={(e) => setRps(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="p-rpm">Rate limit per minute</Label>
              <Input id="p-rpm" type="number" min={0} value={rpm} onChange={(e) => setRpm(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="p-cw">Context window (K)</Label>
              <Input
                id="p-cw"
                type="number"
                min={0}
                max={1000}
                value={cw}
                onChange={(e) => setCw(e.target.value)}
                placeholder="200"
              />
            </div>
          </div>
          <p className="-mt-2 text-muted-foreground text-xs">
            A rate limit of 0 means unlimited and is shared by all agents. The context window is in K (thousand tokens);
            0 = the 200K default, max 1000 (i.e. 1M). Set it too high and compaction never triggers.
          </p>

          <div className="grid gap-3 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-4">
              <div className="grid gap-0.5">
                <Label htmlFor="p-priority" className="text-sm">
                  Poll priority
                </Label>
                <p className="text-muted-foreground text-xs">
                  Higher numbers are chosen first; the active profile always holds position 1 regardless of this value.
                  Profiles with equal priority take turns going first, which spreads quota evenly.
                </p>
              </div>
              <Input
                id="p-priority"
                type="number"
                className="w-24 shrink-0"
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
              />
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Exclude from polling</Label>
                <p className="text-muted-foreground text-xs">
                  When on it is never a failover target (agents and tasks can still name it explicitly). Suits an
                  expensive profile you reserve for one agent and do not want burned by others' failures.
                </p>
              </div>
              <Switch checked={poolExclude} onCheckedChange={setPoolExclude} aria-label="Exclude from polling" />
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Streaming output · streaming</Label>
                <p className="text-muted-foreground text-xs">
                  On by default: streaming SSE with live progress and live token counts while running. Off uses true
                  non-streaming (stream:false, the full response at once), which sidesteps poor SSE implementations in
                  some gateways (empty frames, dropped thinking fields) at the cost of losing live progress.
                </p>
              </div>
              <Switch checked={streaming} onCheckedChange={setStreaming} aria-label="Streaming output" />
            </div>
          </div>

          <div className="grid gap-3 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-4">
              <div className="grid gap-0.5">
                <Label htmlFor="p-max-tokens" className="text-sm">
                  Output cap · max tokens
                </Label>
                <p className="text-muted-foreground text-xs">
                  How many tokens one reply may generate, sent with every request. 0 (default) omits the field and lets
                  the server default decide. This is unrelated to the context window above, which is total model
                  capacity used locally to compute the compaction threshold. Set it too low and a reasoning model is cut
                  off mid-thought with no answer at all.
                </p>
              </div>
              <Input
                id="p-max-tokens"
                type="number"
                min={0}
                className="w-28 shrink-0"
                value={maxTokens}
                onChange={(e) => setMaxTokens(e.target.value)}
                placeholder="0"
              />
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Cap field name</Label>
                <p className="text-muted-foreground text-xs">{MAX_TOKENS_FIELD_HINTS[format]}</p>
              </div>
              <Select
                value={format === "openai" ? maxTokensField : NONE}
                onValueChange={setMaxTokensField}
                disabled={format !== "openai"}
              >
                <SelectTrigger className="w-56 shrink-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {MAX_TOKENS_FIELDS.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label htmlFor="p-compaction-threshold" className="text-sm">
                  Compaction trigger (tokens)
                </Label>
                <p className="text-muted-foreground text-xs">
                  Token count at which the agent compacts its context. 0 (default) derives thresholds from the context
                  window. Set an explicit count to compact earlier during long autonomous hunts; capped at the context
                  window, minimum 1000.
                </p>
              </div>
              <Input
                id="p-compaction-threshold"
                type="number"
                min={0}
                className="w-28 shrink-0"
                value={compactionThreshold}
                onChange={(e) => setCompactionThreshold(e.target.value)}
                placeholder="0"
              />
            </div>
          </div>

          <div className="grid gap-3 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-4">
              <div className="grid gap-0.5">
                <Label className="text-sm">Thinking switch · thinking.type</Label>
                <p className="text-muted-foreground text-xs">
                  Controls whether the thinking field is sent. Do not send = omit it (for models like MiniMax that
                  reject it); Disabled = send disabled; Enabled = send enabled. Independent of the effort setting below.
                </p>
              </div>
              <Select value={thinkingType} onValueChange={setThinkingType}>
                <SelectTrigger className="w-32 shrink-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {THINKING_TYPES.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Thinking effort · reasoning_effort</Label>
                <p className="text-muted-foreground text-xs">
                  A separate effort level (OpenAI reasoning_effort / Anthropic output_config.effort). Some endpoints
                  have no thinking field and enable reasoning from effort alone, so this can be set on its own without
                  the thinking switch.
                </p>
              </div>
              <Select value={effort} onValueChange={setEffort}>
                <SelectTrigger className="w-32 shrink-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {EFFORT_LEVELS.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <ProfileRetryFields value={retry} onChange={setRetry} />
        </div>

        <div className="flex gap-2 border-t px-4 py-3">
          <Button variant="outline" onClick={testConnection} disabled={testing}>
            {testing ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
            {testing ? "Testing..." : "Test connection"}
          </Button>
          <Button onClick={save} disabled={saving || modelMismatch} className="flex-1">
            {saving && <Loader2Icon className="animate-spin" />}
            {!saving && (isNew ? <PlusIcon /> : <SaveIcon />)}
            {isNew ? "Create" : "Save"}
          </Button>
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ─────────────────────────────────────────────────────────────────────────────

export default function LLMPage() {
  // Money view for this page: the cards show tokens, and spend was not visible at all.
  const [spend, setSpend] = React.useState<{ cost_usd: number; unpriced_calls: number } | null>(null);
  React.useEffect(() => {
    api
      .usageStats(30)
      .then((u) => setSpend(u.cost ?? null))
      .catch(() => setSpend(null));
  }, []);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [poolOpen, setPoolOpen] = React.useState(false);
  // The drawer's open state and content are stored separately: editing stays put while closing,
  // or the title flashes from "Edit X" to "New" during the close animation. editing = null means
  // new.
  const [editOpen, setEditOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<LLMProfile | null>(null);
  const openEditor = React.useCallback((p: LLMProfile | null) => {
    setEditing(p);
    setEditOpen(true);
  }, []);

  const loadPool = React.useCallback(async () => {
    try {
      setPool(await api.llmPool());
    } catch {
      /* ignore */
    }
  }, []);

  const load = React.useCallback(async () => {
    try {
      setProfiles(await api.llmProfiles());
    } catch {
      /* ignore */
    }
    await loadPool();
  }, [loadPool]);

  React.useEffect(() => {
    void load();
  }, [load]);

  // The health badge on a card reads poll state by profile id.
  const health = React.useMemo(() => {
    const m = new Map<string, LLMPoolMember>();
    for (const c of pool?.chain ?? []) m.set(c.profile_id, c);
    return m;
  }, [pool]);

  async function activate(id: string, name: string) {
    try {
      await api.activateLLMProfile(id);
      toast.success(`Activated: ${name}`);
      await load();
    } catch (e) {
      toast.error(`Activation failed: ${(e as Error).message}`);
    }
  }

  async function remove(p: LLMProfile) {
    if (p.is_default) {
      toast.error("Cannot delete the active profile");
      return;
    }
    try {
      await api.deleteLLMProfile(p.id);
      toast.success(`Deleted: ${p.name}`);
      await load();
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    }
  }

  const poolOn = pool?.enabled ?? false;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader
        size="compact"
        eyebrow="System / LLM"
        title="LLM"
        description="Format / model / rate-limit profiles shared by all agents. Click a card to edit; the starred one is active."
        meta={[
          ...(spend ? [{ label: "spend 30d", value: `$${spend.cost_usd.toFixed(spend.cost_usd >= 1 ? 2 : 4)}` }] : []),
          ...(spend && spend.unpriced_calls > 0 ? [{ label: "unpriced calls", value: spend.unpriced_calls }] : []),
        ]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => setPoolOpen(true)}>
              <ZapIcon /> Polling config
              {poolOn && (
                <Badge
                  variant="outline"
                  className="ml-1 border-emerald-400/60 text-emerald-600 shadow-[0_0_12px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300"
                >
                  On
                </Badge>
              )}
            </Button>
            <Button size="sm" variant="outline" onClick={() => openEditor(null)}>
              <PlusIcon /> New
            </Button>
          </div>
        }
      />

      <Tabs defaultValue="profiles" className="flex-1">
        <TabsList>
          <TabsTrigger value="profiles">Model profiles</TabsTrigger>
          <TabsTrigger value="retry">Retry and backoff</TabsTrigger>
          <TabsTrigger value="vision">Vision</TabsTrigger>
        </TabsList>

        <TabsContent value="profiles" className="mt-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {profiles.map((p) => {
              const h = healthOf(p, health.get(p.id));
              return (
                <Card
                  key={p.id}
                  onClick={() => openEditor(p)}
                  className={cn(
                    "cursor-pointer gap-0 py-4 outline-none transition-colors hover:border-foreground/30",
                    p.is_default &&
                      "border-amber-400/60 bg-gradient-to-r from-amber-400/15 to-transparent shadow-[0_0_20px_-6px_rgb(255_176_32/0.55)]",
                  )}
                >
                  <CardContent className="grid gap-2 px-4">
                    <div className="flex items-start gap-2">
                      <StarIcon
                        className={cn(
                          "mt-0.5 size-4 shrink-0",
                          p.is_default
                            ? "fill-amber-400 text-amber-400 [filter:drop-shadow(0_0_6px_rgb(255_176_32/0.85))]"
                            : "text-muted-foreground",
                        )}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            aria-label={`Edit profile ${p.name}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              openEditor(p);
                            }}
                            className="max-w-full truncate rounded-sm text-left font-medium text-sm underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {p.name}
                          </button>
                          <Badge variant="outline" className="uppercase">
                            {p.format}
                          </Badge>
                          <Badge variant="outline" className={cn("ml-auto", h.cls)} title={h.hint}>
                            {h.label}
                          </Badge>
                        </div>
                        <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">{p.model}</code>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6 text-muted-foreground text-xs">
                      {p.api_key_hint && <span>{p.api_key_hint}</span>}
                      <span>
                        {p.rate_per_second}/s · {p.rate_per_minute}/min
                      </span>
                      {p.proxy && <span className="truncate">Proxy {p.proxy}</span>}
                      {p.reasoning_effort && (
                        <span>Thinking {p.reasoning_effort === "off" ? "off" : p.reasoning_effort}</span>
                      )}
                      {/* The two poll fields only matter when polling is on, so they take no space when off */}
                      {poolOn &&
                        !p.is_default &&
                        (p.pool_exclude ? <span>Excluded</span> : <span>Priority {p.priority ?? 0}</span>)}
                    </div>

                    <div className="mt-1 flex gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1"
                        disabled={p.is_default}
                        onClick={(e) => {
                          e.stopPropagation();
                          void activate(p.id, p.name);
                        }}
                      >
                        {p.is_default ? "Active" : "Set active"}
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label="Delete profile"
                        onClick={(e) => {
                          e.stopPropagation();
                          void remove(p);
                        }}
                      >
                        <Trash2Icon className="text-destructive" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
            {profiles.length === 0 && (
              <div className="col-span-full rounded-lg border border-dashed p-10 text-center text-muted-foreground text-sm">
                No model profiles yet. Click New in the top right to create the first one.
              </div>
            )}
          </div>
        </TabsContent>

        <TabsContent value="retry" className="mt-4">
          <RetryPolicyPanel />
        </TabsContent>

        <TabsContent value="vision" className="mt-4">
          <VisionProfileCard />
        </TabsContent>
      </Tabs>

      <ProfileSheet profile={editing} open={editOpen} onOpenChange={setEditOpen} onSaved={() => void load()} />
      <PoolSheet open={poolOpen} onOpenChange={setPoolOpen} pool={pool} onReload={loadPool} />
    </div>
  );
}
