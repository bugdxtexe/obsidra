"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, DownloadIcon, Loader2Icon, PlusIcon, RotateCcwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";

export type EvidenceScreenshotTarget =
  | { kind: "finding"; findingId: string; bindingId: string; contextTask?: string; label?: string }
  | { kind: "traffic"; trafficId: string; label?: string };

const CAIDO_DEFAULT_HIDDEN_HEADERS = [
  "Accept",
  "Accept-Encoding",
  "Accept-Language",
  "Accept-Ranges",
  "Age",
  "Alt-Svc",
  "Cache-Control",
  "CF-Cache-Status",
  "CF-RAY",
  "Connection",
  "Content-Length",
  "Date",
  "ETag",
  "Expect-CT",
  "Expires",
  "Keep-Alive",
  "Last-Modified",
  "NEL",
  "Permissions-Policy",
  "Pragma",
  "Priority",
  "Report-To",
  "Sec-CH-UA",
  "Sec-CH-UA-Arch",
  "Sec-CH-UA-Bitness",
  "Sec-CH-UA-Full-Version",
  "Sec-CH-UA-Full-Version-List",
  "Sec-CH-UA-Mobile",
  "Sec-CH-UA-Model",
  "Sec-CH-UA-Platform",
  "Sec-CH-UA-Platform-Version",
  "Sec-Fetch-Dest",
  "Sec-Fetch-Mode",
  "Sec-Fetch-Site",
  "Sec-Fetch-User",
  "Server-Timing",
  "Strict-Transport-Security",
  "Transfer-Encoding",
  "Upgrade-Insecure-Requests",
  "Vary",
  "Via",
  "X-Amz-Cf-Id",
  "X-Amz-Cf-Pop",
  "X-Amz-Id-2",
  "X-Amz-Request-Id",
  "X-Cache",
  "X-Content-Type-Options",
  "X-Frame-Options",
  "X-Powered-By",
  "X-Request-Id",
  "X-Served-By",
  "X-Timer",
  "X-XSS-Protection",
].join("\n");

interface HighlightRuleRow {
  id: string;
  pattern: string;
  target: "request" | "response" | "both";
  mode: "highlight" | "rectangle";
  match_mode: "string" | "regex";
  color: string;
}

interface RedactionRuleRow {
  id: string;
  pattern: string;
  target: "request" | "response" | "both";
  mode: "blur" | "opaque" | "replace";
  match_mode: "string" | "regex";
  replacement: string;
}

function nextRuleId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

export function EvidenceScreenshotDialog({
  target,
  onClose,
}: {
  target: EvidenceScreenshotTarget | null;
  onClose: () => void;
}) {
  const [headersText, setHeadersText] = React.useState("");
  const [layout, setLayout] = React.useState<"side_by_side" | "stacked">("side_by_side");
  const [widthPreset, setWidthPreset] = React.useState<"full" | "a4" | "letter" | "wide">("full");
  const [redactAuth, setRedactAuth] = React.useState(false);
  const [redactMode, setRedactMode] = React.useState<"blur" | "opaque" | "replace">("blur");
  const [showTimestamp, setShowTimestamp] = React.useState(false);
  const [showResponseInfo, setShowResponseInfo] = React.useState(true);
  const [prettyJSON, setPrettyJSON] = React.useState(false);
  const [highlights, setHighlights] = React.useState<HighlightRuleRow[]>([]);
  const [redactions, setRedactions] = React.useState<RedactionRuleRow[]>([]);

  const [blob, setBlob] = React.useState<Blob | null>(null);
  const [previewUrl, setPreviewUrl] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [copied, setCopied] = React.useState(false);

  // Debounce free-text edits (headers/patterns) so typing stays snappy.
  const payloadKey = React.useMemo(
    () =>
      JSON.stringify({
        headersText,
        layout,
        widthPreset,
        redactAuth,
        redactMode,
        showTimestamp,
        showResponseInfo,
        prettyJSON,
        highlights,
        redactions,
      }),
    [
      headersText,
      layout,
      widthPreset,
      redactAuth,
      redactMode,
      showTimestamp,
      showResponseInfo,
      prettyJSON,
      highlights,
      redactions,
    ],
  );

  React.useEffect(() => {
    if (!target) {
      setBlob(null);
      setPreviewUrl(null);
      setError("");
      return;
    }
    let active = true;
    let createdUrl: string | null = null;

    const timer = setTimeout(() => {
      if (!active) return;
      setLoading(true);
      setError("");

      const parsedHeaders = headersText
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);

      const widthMode: "full" | "a4" | "letter" | "pixel" = widthPreset === "wide" ? "pixel" : widthPreset;
      const opts = {
        layout,
        width_mode: widthMode,
        width: widthPreset === "wide" ? 1440 : undefined,
        headers_to_hide: parsedHeaders,
        use_default_hidden: false,
        redact: redactAuth,
        // Send an explicit "off" when the toggle is off so the backend's
        // secure default (redact when no mode is given) can't override it.
        redact_mode: redactAuth ? redactMode : ("off" as const),
        highlight_rules: highlights
          .filter((r) => r.pattern.trim() !== "")
          .map(({ pattern, target: t, mode, match_mode, color }) => ({
            pattern: pattern.trim(),
            target: t,
            mode,
            match_mode,
            color,
          })),
        redaction_rules: redactions
          .filter((r) => r.pattern.trim() !== "")
          .map(({ pattern, target: t, mode, match_mode, replacement }) => ({
            pattern: pattern.trim(),
            target: t,
            mode,
            match_mode,
            replacement: replacement.trim() || "[REDACTED]",
          })),
        show_timestamp: showTimestamp,
        show_response_info: showResponseInfo,
        pretty_json: prettyJSON,
      };

      const req =
        target.kind === "finding"
          ? api.fetchFindingTrafficScreenshot(target.findingId, target.bindingId, opts, target.contextTask)
          : api.fetchTrafficExchangeScreenshot(target.trafficId, opts);

      req
        .then((nextBlob) => {
          if (!active) return;
          createdUrl = URL.createObjectURL(nextBlob);
          setBlob(nextBlob);
          setPreviewUrl((prev) => {
            if (prev) URL.revokeObjectURL(prev);
            return createdUrl;
          });
        })
        .catch((e: Error) => {
          if (active) setError(e.message || "Failed to render screenshot");
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }, 220);

    return () => {
      active = false;
      clearTimeout(timer);
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [
    target,
    payloadKey,
    headersText,
    layout,
    widthPreset,
    redactAuth,
    redactMode,
    showTimestamp,
    showResponseInfo,
    prettyJSON,
    highlights,
    redactions,
  ]);

  const filename =
    target?.kind === "finding"
      ? `finding-${target.findingId}-evidence-${target.bindingId}.png`
      : target?.kind === "traffic"
        ? `traffic-${target.trafficId}.png`
        : "screenshot.png";

  function handleDownload() {
    if (!blob) return;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.success(`Saved ${filename}`);
  }

  async function handleCopy() {
    if (!blob) return;
    try {
      if (typeof ClipboardItem === "undefined" || !navigator.clipboard?.write) {
        throw new Error("Clipboard PNG copy unavailable in this browser; use Save Screenshot");
      }
      await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
      setCopied(true);
      toast.success("Screenshot copied to clipboard");
      setTimeout(() => setCopied(false), 1800);
    } catch (e) {
      toast.error((e as Error).message || "Failed to copy PNG");
    }
  }

  function resetDefaults() {
    setHeadersText("");
    setLayout("side_by_side");
    setWidthPreset("full");
    setRedactAuth(false);
    setRedactMode("blur");
    setShowTimestamp(false);
    setShowResponseInfo(true);
    setPrettyJSON(false);
    setHighlights([]);
    setRedactions([]);
  }

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="flex! h-[92vh]! max-h-[92vh]! w-[96vw]! max-w-[1520px]! sm:max-w-[1520px]! flex-col! gap-0! overflow-hidden! p-0!">
        {/* Top bar matching Caido Screenshot Mode */}
        <DialogHeader className="flex shrink-0 flex-row items-center justify-between gap-3 border-b border-[#3f434e] bg-[#25272d] px-4 py-3 pr-12 text-left">
          <div className="flex items-center gap-3">
            <DialogTitle className="text-base font-semibold text-white">Screenshot Mode</DialogTitle>
            <Button
              size="sm"
              className="h-8 bg-[#b8324c] text-white hover:bg-[#a02840]"
              disabled={!blob || loading}
              onClick={handleDownload}
            >
              <DownloadIcon className="size-3.5" data-icon="inline-start" />
              Save Screenshot
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="h-8 border-[#3f434e] bg-[#32353d] text-white hover:bg-[#3f434e]"
              disabled={!blob || loading}
              onClick={() => void handleCopy()}
            >
              {copied ? (
                <CheckIcon className="size-3.5" data-icon="inline-start" />
              ) : (
                <CopyIcon className="size-3.5" data-icon="inline-start" />
              )}
              {copied ? "Copied" : "Copy"}
            </Button>
            <DialogDescription className="sr-only">
              {target?.label || "Caido-style HTTP request/response screenshot editor"}
            </DialogDescription>
          </div>
        </DialogHeader>

        {/* 2-column Caido layout: left settings sidebar + right dark preview stage */}
        <div className="flex min-h-0 flex-1 overflow-hidden">
          <aside className="flex w-72 shrink-0 flex-col gap-4 overflow-y-auto border-r border-[#3f434e] bg-[#25272d] p-4 text-xs text-slate-200">
            <div className="flex items-center justify-between">
              <span className="font-medium text-slate-300">Preset</span>
              <Button
                variant="ghost"
                size="sm"
                className="h-7 gap-1 px-2 text-xs text-amber-400 hover:bg-[#32353d] hover:text-amber-300"
                onClick={resetDefaults}
              >
                <RotateCcwIcon className="size-3" />
                Reset
              </Button>
            </div>

            {/* Headers to Hide */}
            <div className="flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <Label htmlFor="sm-headers" className="text-xs font-medium text-slate-200">
                  Headers to Hide
                </Label>
                <button
                  type="button"
                  className="text-[11px] text-amber-400 hover:underline"
                  onClick={() => setHeadersText((prev) => (prev.trim() ? "" : CAIDO_DEFAULT_HIDDEN_HEADERS))}
                >
                  {headersText.trim() ? "Show all" : "Hide noisy"}
                </button>
              </div>
              <span className="text-[11px] text-slate-400">One header per line (prefix ! to force-show)</span>
              <Textarea
                id="sm-headers"
                rows={5}
                className="h-28 resize-y border-[#3f434e] bg-[#1c1e24] font-mono text-[11px] leading-relaxed text-slate-100"
                value={headersText}
                onChange={(e) => setHeadersText(e.target.value)}
              />
            </div>

            {/* Layout */}
            <div className="flex flex-col gap-1.5">
              <Label className="text-xs font-medium text-slate-200">Layout</Label>
              <div className="grid grid-cols-2 gap-1 rounded-md border border-[#3f434e] bg-[#1c1e24] p-1">
                <button
                  type="button"
                  className={`rounded px-2 py-1.5 text-xs font-medium transition ${
                    layout === "side_by_side" ? "bg-[#32353d] text-white" : "text-slate-400 hover:text-slate-200"
                  }`}
                  onClick={() => setLayout("side_by_side")}
                >
                  Side by Side
                </button>
                <button
                  type="button"
                  className={`rounded px-2 py-1.5 text-xs font-medium transition ${
                    layout === "stacked" ? "bg-[#32353d] text-white" : "text-slate-400 hover:text-slate-200"
                  }`}
                  onClick={() => setLayout("stacked")}
                >
                  Stacked
                </button>
              </div>
            </div>

            {/* Content Width */}
            <div className="flex flex-col gap-1.5">
              <Label className="text-xs font-medium text-slate-200">Content Width</Label>
              <Select value={widthPreset} onValueChange={(v) => setWidthPreset(v as "full" | "a4" | "letter" | "wide")}>
                <SelectTrigger className="h-8 border-[#3f434e] bg-[#1c1e24] text-xs text-slate-100">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="full">Full (1280px)</SelectItem>
                  <SelectItem value="a4">A4 (595px)</SelectItem>
                  <SelectItem value="letter">Letter (612px)</SelectItem>
                  <SelectItem value="wide">Wide (1440px)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* Quick Auth Redaction */}
            <div className="flex flex-col gap-2 rounded-md border border-[#3f434e] bg-[#1c1e24] p-2.5">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="sm-redact-auth" className="cursor-pointer text-xs text-slate-200">
                  Auto-redact auth/cookies
                </Label>
                <Switch id="sm-redact-auth" checked={redactAuth} onCheckedChange={setRedactAuth} />
              </div>
              {redactAuth ? (
                <Select value={redactMode} onValueChange={(v) => setRedactMode(v as "blur" | "opaque" | "replace")}>
                  <SelectTrigger className="h-7 border-[#3f434e] bg-[#25272d] text-xs text-slate-100">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="blur">Blur</SelectItem>
                    <SelectItem value="opaque">Opaque Bar</SelectItem>
                    <SelectItem value="replace">Replace [REDACTED]</SelectItem>
                  </SelectContent>
                </Select>
              ) : null}
            </div>

            {/* Highlights */}
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <Label className="text-xs font-medium text-slate-200">Highlights</Label>
                <Button
                  size="icon-sm"
                  className="size-6 bg-amber-500 text-black hover:bg-amber-400"
                  aria-label="Add highlight rule"
                  onClick={() =>
                    setHighlights((prev) => [
                      ...prev,
                      {
                        id: nextRuleId(),
                        pattern: "",
                        target: "both",
                        mode: "highlight",
                        match_mode: "string",
                        color: "#eab308",
                      },
                    ])
                  }
                >
                  <PlusIcon className="size-3.5" />
                </Button>
              </div>
              {highlights.map((rule) => (
                <div
                  key={rule.id}
                  className="flex flex-col gap-1.5 rounded-md border border-[#3f434e] bg-[#1c1e24] p-2"
                >
                  <div className="flex items-center gap-1.5">
                    <Input
                      className="h-7 border-[#3f434e] bg-[#25272d] font-mono text-xs text-slate-100"
                      placeholder="String or regex..."
                      value={rule.pattern}
                      onChange={(e) =>
                        setHighlights((prev) =>
                          prev.map((r) => (r.id === rule.id ? { ...r, pattern: e.target.value } : r)),
                        )
                      }
                    />
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      className="size-7 text-rose-400 hover:bg-[#32353d]"
                      aria-label="Remove highlight rule"
                      onClick={() => setHighlights((prev) => prev.filter((r) => r.id !== rule.id))}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Select
                      value={rule.target}
                      onValueChange={(v) =>
                        setHighlights((prev) =>
                          prev.map((r) =>
                            r.id === rule.id ? { ...r, target: v as "request" | "response" | "both" } : r,
                          ),
                        )
                      }
                    >
                      <SelectTrigger className="h-7 flex-1 border-[#3f434e] bg-[#25272d] text-[11px] text-slate-100">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="both">Both</SelectItem>
                        <SelectItem value="request">Request</SelectItem>
                        <SelectItem value="response">Response</SelectItem>
                      </SelectContent>
                    </Select>
                    <Select
                      value={rule.mode}
                      onValueChange={(v) =>
                        setHighlights((prev) =>
                          prev.map((r) => (r.id === rule.id ? { ...r, mode: v as "highlight" | "rectangle" } : r)),
                        )
                      }
                    >
                      <SelectTrigger className="h-7 flex-1 border-[#3f434e] bg-[#25272d] text-[11px] text-slate-100">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="highlight">Highlight</SelectItem>
                        <SelectItem value="rectangle">Rectangle</SelectItem>
                      </SelectContent>
                    </Select>
                    <input
                      type="color"
                      aria-label="Highlight color"
                      className="h-7 w-7 shrink-0 cursor-pointer rounded border border-[#3f434e] bg-transparent p-0.5"
                      value={rule.color}
                      onChange={(e) =>
                        setHighlights((prev) =>
                          prev.map((r) => (r.id === rule.id ? { ...r, color: e.target.value } : r)),
                        )
                      }
                    />
                  </div>
                </div>
              ))}
            </div>

            {/* Redactions */}
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <Label className="text-xs font-medium text-slate-200">Redactions</Label>
                <Button
                  size="icon-sm"
                  className="size-6 bg-amber-500 text-black hover:bg-amber-400"
                  aria-label="Add redaction rule"
                  onClick={() =>
                    setRedactions((prev) => [
                      ...prev,
                      {
                        id: nextRuleId(),
                        pattern: "",
                        target: "both",
                        mode: "blur",
                        match_mode: "string",
                        replacement: "[REDACTED]",
                      },
                    ])
                  }
                >
                  <PlusIcon className="size-3.5" />
                </Button>
              </div>
              {redactions.map((rule) => (
                <div
                  key={rule.id}
                  className="flex flex-col gap-1.5 rounded-md border border-[#3f434e] bg-[#1c1e24] p-2"
                >
                  <div className="flex items-center gap-1.5">
                    <Input
                      className="h-7 border-[#3f434e] bg-[#25272d] font-mono text-xs text-slate-100"
                      placeholder="Secret or regex..."
                      value={rule.pattern}
                      onChange={(e) =>
                        setRedactions((prev) =>
                          prev.map((r) => (r.id === rule.id ? { ...r, pattern: e.target.value } : r)),
                        )
                      }
                    />
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      className="size-7 text-rose-400 hover:bg-[#32353d]"
                      aria-label="Remove redaction rule"
                      onClick={() => setRedactions((prev) => prev.filter((r) => r.id !== rule.id))}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Select
                      value={rule.target}
                      onValueChange={(v) =>
                        setRedactions((prev) =>
                          prev.map((r) =>
                            r.id === rule.id ? { ...r, target: v as "request" | "response" | "both" } : r,
                          ),
                        )
                      }
                    >
                      <SelectTrigger className="h-7 flex-1 border-[#3f434e] bg-[#25272d] text-[11px] text-slate-100">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="both">Both</SelectItem>
                        <SelectItem value="request">Request</SelectItem>
                        <SelectItem value="response">Response</SelectItem>
                      </SelectContent>
                    </Select>
                    <Select
                      value={rule.mode}
                      onValueChange={(v) =>
                        setRedactions((prev) =>
                          prev.map((r) => (r.id === rule.id ? { ...r, mode: v as "blur" | "opaque" | "replace" } : r)),
                        )
                      }
                    >
                      <SelectTrigger className="h-7 flex-1 border-[#3f434e] bg-[#25272d] text-[11px] text-slate-100">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="blur">Blur</SelectItem>
                        <SelectItem value="opaque">Opaque</SelectItem>
                        <SelectItem value="replace">Replace</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              ))}
            </div>

            {/* Display options */}
            <div className="flex flex-col gap-2 border-t border-[#3f434e] pt-3">
              <div className="flex items-center justify-between">
                <Label htmlFor="sm-resp-info" className="cursor-pointer text-xs text-slate-300">
                  Response bytes & timing
                </Label>
                <Switch id="sm-resp-info" checked={showResponseInfo} onCheckedChange={setShowResponseInfo} />
              </div>
              <div className="flex items-center justify-between">
                <Label htmlFor="sm-ts" className="cursor-pointer text-xs text-slate-300">
                  Show timestamp
                </Label>
                <Switch id="sm-ts" checked={showTimestamp} onCheckedChange={setShowTimestamp} />
              </div>
              <div className="flex items-center justify-between">
                <Label htmlFor="sm-json" className="cursor-pointer text-xs text-slate-300">
                  Pretty-print JSON
                </Label>
                <Switch id="sm-json" checked={prettyJSON} onCheckedChange={setPrettyJSON} />
              </div>
            </div>
          </aside>

          {/* Right preview canvas */}
          <div className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto bg-[#1b1d23] p-6">
            {error ? (
              <Alert variant="destructive" className="mb-4 max-w-2xl">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            {loading && !previewUrl ? (
              <div className="flex h-64 items-center justify-center gap-2 text-sm text-slate-400">
                <Loader2Icon className="size-4 animate-spin" />
                Rendering Caido-style screenshot...
              </div>
            ) : previewUrl ? (
              <div className="relative">
                {loading ? (
                  <div className="absolute top-2 right-2 z-10 flex items-center gap-1.5 rounded bg-black/70 px-2 py-1 text-[11px] text-slate-200">
                    <Loader2Icon className="size-3 animate-spin" />
                    Updating...
                  </div>
                ) : null}
                {/* biome-ignore lint/performance/noImgElement: rendered PNG blob preview */}
                <img
                  src={previewUrl}
                  alt="Caido-style HTTP evidence screenshot"
                  className="h-auto max-w-full shadow-2xl"
                />
              </div>
            ) : null}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
