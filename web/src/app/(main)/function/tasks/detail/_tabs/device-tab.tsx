"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowLeftIcon,
  BellIcon,
  CameraIcon,
  CircleIcon,
  CopyIcon,
  EyeIcon,
  HandIcon,
  PackageIcon,
  PanelRightCloseIcon,
  PanelRightOpenIcon,
  PauseIcon,
  PlayIcon,
  PlugIcon,
  PowerIcon,
  PowerOffIcon,
  RefreshCwIcon,
  RotateCwIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
  SmartphoneIcon,
  SquareIcon,
  Trash2Icon,
  UploadIcon,
  Volume1Icon,
  Volume2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ContentValue } from "@/components/content/content-value";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { VSPhoneRootControls } from "@/components/vsphone-root-controls";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { TrafficDetail, TrafficExchange } from "@/lib/types";
import { copyText } from "@/lib/utils";

interface CloudDeviceEntry {
  id: string;
  pad_code?: string;
  label?: string;
  android_version?: string;
  region?: string;
  country_code?: string;
  tier?: string;
  serial?: string;
  connected?: boolean;
  tunnel_alive?: boolean;
  leased_by?: string;
  meta?: {
    manufacturer?: string;
    model?: string;
    android_version?: string;
    abi?: string;
    phone_number?: string;
    public_ip?: string;
    rooted?: boolean;
  };
}

interface ActionEntry {
  id: string;
  ts: string;
  actor: "operator" | "system";
  text: string;
}

interface TapMark {
  id: number;
  pctX: number;
  pctY: number;
  longPress?: boolean;
}

interface DragVector {
  x1Pct: number;
  y1Pct: number;
  x2Pct: number;
  y2Pct: number;
}

type StreamEngine = "webrtc" | "h264" | "mjpeg";
type SidePanelTab = "traffic" | "apps" | "specs";

interface WebRTCEngineHandle {
  sendCommand: (cmd: string) => void;
  increaseVolume: () => void;
  decreaseVolume: () => void;
  setPhoneRotation: (dir: 0 | 1) => void;
  sendInputClipper: (text: string) => void;
  setStreamConfig: (cfg: { definitionId: number; framerateId: number; bitrateId: number }) => void;
}

/**
 * Official VSPhone WebRTC H5 SDK player (`armcloud-rtc`).
 * Renders true 30-60 FPS hardware WebRTC <video> with native mouse-wheel scrolling
 * (TikTok/Facebook/Chrome feeds), drag/long-press, local keyboard, and 2-way clipboard sync.
 */
function VSPhoneWebRTCPlayer({
  padCode,
  active,
  streamNonce,
  takeControl,
  engineHandleRef,
  onFallback,
  onTelemetry,
  onDimensions,
  onPromptControl,
}: {
  padCode: string;
  active: boolean;
  streamNonce: number;
  takeControl: boolean;
  engineHandleRef: React.MutableRefObject<WebRTCEngineHandle | null>;
  onFallback: (reason: string) => void;
  onTelemetry: (fps: number, rttMs: number) => void;
  onDimensions: (w: number, h: number) => void;
  onPromptControl: () => void;
}) {
  const containerId = React.useMemo(
    () => `obsidra-rtc-${padCode.replace(/[^A-Za-z0-9]/g, "")}-${streamNonce}`,
    [padCode, streamNonce],
  );
  const [connecting, setConnecting] = React.useState(true);
  const cbRef = React.useRef({ onFallback, onTelemetry, onDimensions });
  cbRef.current = { onFallback, onTelemetry, onDimensions };

  React.useEffect(() => {
    if (!active || !padCode) {
      engineHandleRef.current = null;
      return;
    }
    let cancelled = false;
    let engine: {
      start: () => void;
      stop: () => Promise<unknown>;
      sendCommand: (cmd: string) => void;
      increaseVolume: () => void;
      decreaseVolume: () => void;
      setPhoneRotation: (dir: 0 | 1) => void;
      sendInputClipper: (text: string) => void;
      setStreamConfig: (cfg: {
        definitionId: number | null;
        framerateId: number | null;
        bitrateId: number | null;
      }) => void;
      reshapeWindow: () => void;
    } | null = null;
    let gotFirstFrame = false;

    setConnecting(true);
    const guard = window.setTimeout(() => {
      if (!gotFirstFrame && !cancelled) {
        cbRef.current.onFallback("WebRTC startup timed out; switched to Canvas stream");
      }
    }, 15000);

    async function boot() {
      try {
        const [{ ArmcloudEngine, KeyboardMode }, rtc] = await Promise.all([
          import("armcloud-rtc"),
          api.mobile.rtcToken(padCode),
        ]);
        if (cancelled) return;
        if (!rtc.ok || !rtc.token) {
          throw new Error("Empty WebRTC STS token");
        }
        if (typeof ArmcloudEngine.isSupported === "function" && !ArmcloudEngine.isSupported()) {
          throw new Error("WebRTC not supported in this browser");
        }

        const inst = new ArmcloudEngine({
          token: rtc.token,
          baseUrl: rtc.base_url || "https://openapi-hk.armcloud.net",
          viewId: containerId,
          retryCount: 2,
          retryTime: 2000,
          enableMicrophone: false,
          enableCamera: false,
          deviceInfo: {
            padCode: rtc.pad_code || padCode,
            userId: rtc.user_id || "obsidra-operator",
            autoRecoveryTime: 0,
            mediaType: 2, // video only (clean autoplay without browser audio gesture block)
            rotateType: 0,
            keyboard: KeyboardMode.LOCAL,
            allowLocalIMEInCloud: true,
            saveCloudClipboard: true,
            disableContextMenu: true,
            videoStream: { resolution: 18, frameRate: 4, bitrate: 5 },
          },
          callbacks: {
            onInit: (res) => {
              if (cancelled) return;
              if (String(res?.code) === "0") {
                inst.start();
              } else {
                cbRef.current.onFallback(`WebRTC init failed (${res?.msg || res?.code}); switched to Canvas`);
              }
            },
            onConnectFail: (payload) => {
              if (!cancelled) {
                cbRef.current.onFallback(
                  `WebRTC connect failed (${payload?.msg || payload?.code}); switched to Canvas`,
                );
              }
            },
            onRenderedFirstFrame: (ev) => {
              if (cancelled) return;
              gotFirstFrame = true;
              setConnecting(false);
              window.clearTimeout(guard);
              if (ev?.width && ev?.height) {
                cbRef.current.onDimensions(ev.width, ev.height);
              }
              window.setTimeout(() => {
                try {
                  inst.reshapeWindow();
                } catch {
                  // ignore
                }
              }, 120);
            },
            onRunInformation: (stats) => {
              if (cancelled) return;
              const fps = Math.round(Number(stats?.videoStats?.decoderOutputFrameRate || 0));
              const rtt = Math.round(Number(stats?.videoStats?.rtt || 0));
              cbRef.current.onTelemetry(fps, rtt);
            },
            onOutputClipper: (data) => {
              if (data?.content && typeof navigator !== "undefined" && navigator.clipboard) {
                void navigator.clipboard.writeText(data.content).catch(() => {});
              }
            },
          },
        });
        engine = inst;
        engineHandleRef.current = {
          sendCommand: (c) => inst.sendCommand(c),
          increaseVolume: () => inst.increaseVolume(),
          decreaseVolume: () => inst.decreaseVolume(),
          setPhoneRotation: (d) => inst.setPhoneRotation(d),
          sendInputClipper: (t) => inst.sendInputClipper(t),
          setStreamConfig: (cfg) => inst.setStreamConfig(cfg),
        };
      } catch (err) {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : String(err);
          cbRef.current.onFallback(`WebRTC unavailable (${msg}); switched to Canvas`);
        }
      }
    }

    void boot();

    return () => {
      cancelled = true;
      window.clearTimeout(guard);
      engineHandleRef.current = null;
      cbRef.current.onTelemetry(0, 0);
      if (engine) {
        void engine.stop().catch(() => {});
      }
    };
  }, [padCode, active, streamNonce, containerId, engineHandleRef]);

  return (
    <div className="relative h-full w-full overflow-hidden bg-black">
      <div id={containerId} className="h-full w-full" />
      {connecting && (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 bg-black/75 font-mono text-xs text-muted-foreground">
          <Spinner className="size-4" />
          <span>Connecting WebRTC (60 fps)…</span>
        </div>
      )}
      {!takeControl && (
        <div
          onClick={onPromptControl}
          title="Watch mode — click Take Control to scroll, tap, drag, and type directly"
          className="absolute inset-0 z-10 cursor-default bg-transparent"
        />
      )}
    </div>
  );
}

function statusTone(code: number): string {
  if (code >= 500) return "text-rose-300 border-rose-400/40 bg-rose-500/15 shadow-[0_0_10px_-2px_rgb(255_56_96/0.6)]";
  if (code >= 400)
    return "text-amber-300 border-amber-400/40 bg-amber-500/15 shadow-[0_0_10px_-2px_rgb(255_154_61/0.55)]";
  if (code >= 300) return "text-sky-300 border-sky-400/40 bg-sky-500/15 shadow-[0_0_10px_-2px_rgb(56_189_248/0.55)]";
  return "text-emerald-300 border-emerald-400/40 bg-emerald-500/15 shadow-[0_0_10px_-2px_rgb(0_255_163/0.5)]";
}

function shortTime(ts: string): string {
  if (!ts) return "";
  const idx = ts.indexOf("T");
  if (idx >= 0) return ts.slice(idx + 1, idx + 9);
  return ts.slice(0, 8);
}

function authHeaders(): Record<string, string> | undefined {
  if (typeof window === "undefined") return undefined;
  const tok = localStorage.getItem("obsidra_token");
  return tok ? { Authorization: `Bearer ${tok}` } : undefined;
}

/** Split an Annex-B byte buffer into raw NAL unit payloads (without 00 00 00 01 start codes). */
function splitAnnexBNALs(buf: Uint8Array): Uint8Array[] {
  const starts: Array<{ start: number; len: number }> = [];
  for (let i = 0; i + 2 < buf.length; i++) {
    if (buf[i] === 0 && buf[i + 1] === 0) {
      if (buf[i + 2] === 1) {
        starts.push({ start: i, len: 3 });
        i += 2;
      } else if (i + 3 < buf.length && buf[i + 2] === 0 && buf[i + 3] === 1) {
        starts.push({ start: i, len: 4 });
        i += 3;
      }
    }
  }
  const nals: Uint8Array[] = [];
  for (let idx = 0; idx < starts.length; idx++) {
    const dataStart = starts[idx].start + starts[idx].len;
    const dataEnd = idx + 1 < starts.length ? starts[idx + 1].start : buf.length;
    if (dataEnd > dataStart) {
      nals.push(buf.slice(dataStart, dataEnd));
    }
  }
  return nals;
}

/** Build an ISO/IEC 14496-15 AVCDecoderConfigurationRecord (avcC) from raw SPS + PPS NALs. */
function buildAVCCDescription(sps: Uint8Array, pps: Uint8Array): { codec: string; description: Uint8Array } {
  const profile = sps.length > 1 ? sps[1] : 0x42;
  const compat = sps.length > 2 ? sps[2] : 0xc0;
  const level = sps.length > 3 ? sps[3] : 0x1f;
  const codec = `avc1.${profile.toString(16).padStart(2, "0")}${compat.toString(16).padStart(2, "0")}${level.toString(16).padStart(2, "0")}`;

  const desc = new Uint8Array(11 + sps.length + pps.length);
  let o = 0;
  desc[o++] = 1; // configurationVersion
  desc[o++] = profile;
  desc[o++] = compat;
  desc[o++] = level;
  desc[o++] = 0xff; // 4-byte NALU length prefix (lengthSizeMinusOne = 3)
  desc[o++] = 0xe1; // 1 SPS
  desc[o++] = (sps.length >> 8) & 0xff;
  desc[o++] = sps.length & 0xff;
  desc.set(sps, o);
  o += sps.length;
  desc[o++] = 1; // 1 PPS
  desc[o++] = (pps.length >> 8) & 0xff;
  desc[o++] = pps.length & 0xff;
  desc.set(pps, o);
  return { codec, description: desc };
}

/** Convert Annex-B frame NALs into 4-byte big-endian length-prefixed AVCC sample bytes. */
function annexBToAVCCSample(buf: Uint8Array): Uint8Array {
  const nals = splitAnnexBNALs(buf).filter((n) => {
    const t = n[0] & 0x1f;
    return t !== 7 && t !== 8; // SPS/PPS live in avcC description
  });
  let total = 0;
  for (const n of nals) total += 4 + n.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const n of nals) {
    out[o++] = (n.length >>> 24) & 0xff;
    out[o++] = (n.length >>> 16) & 0xff;
    out[o++] = (n.length >>> 8) & 0xff;
    out[o++] = n.length & 0xff;
    out.set(n, o);
    o += n.length;
  }
  return out;
}

/** Find a byte sub-sequence inside a Uint8Array. */
function indexOfBytes(haystack: Uint8Array, needle: Uint8Array, from = 0): number {
  outer: for (let i = from; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

/**
 * Unified <canvas> live renderer:
 *  1. Immediately paints a single JPEG snapshot (<500ms) so the viewport is never blank.
 *  2. In H.264 mode: uses standard ISO-BMFF avcC description + VideoDecoder.isConfigSupported()
 *     (compatible with macOS Firefox VideoToolbox, Chrome, Edge, Safari) for smooth 25-30 fps video.
 *  3. In MJPEG mode (or automatic fallback): streams JPEG frames over authenticated fetch() +
 *     createImageBitmap() directly onto <canvas> — zero broken Firefox <img alt> states.
 */
function LiveDeviceCanvas({
  serial,
  engine,
  active,
  streamNonce,
  onFallbackToMjpeg,
  onFps,
  onDimensions,
  onFatalError,
}: {
  serial: string;
  engine: StreamEngine;
  active: boolean;
  streamNonce: number;
  onFallbackToMjpeg: (reason: string) => void;
  onFps: (fps: number) => void;
  onDimensions: (w: number, h: number) => void;
  onFatalError: (reason: string) => void;
}) {
  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);
  const cbRef = React.useRef({ onFallbackToMjpeg, onFps, onDimensions, onFatalError });
  cbRef.current = { onFallbackToMjpeg, onFps, onDimensions, onFatalError };

  React.useEffect(() => {
    if (!active || !serial) {
      cbRef.current.onFps(0);
      return;
    }
    let cancelled = false;
    const ac = new AbortController();
    let frameTimes: number[] = [];

    // Intentional local tick: derives FPS from local frame timestamps only, never fetches (FE-6 guard).
    const fpsTimer = window.setInterval(() => {
      const cutoff = performance.now() - 1000;
      frameTimes = frameTimes.filter((t) => t >= cutoff);
      cbRef.current.onFps(frameTimes.length);
    }, 500);

    function paintBitmap(bmp: ImageBitmap | VideoFrame) {
      try {
        const canvas = canvasRef.current;
        if (!canvas || cancelled) return;
        const w = "displayWidth" in bmp ? bmp.displayWidth || bmp.codedWidth : bmp.width;
        const h = "displayHeight" in bmp ? bmp.displayHeight || bmp.codedHeight : bmp.height;
        if (w > 0 && h > 0 && (canvas.width !== w || canvas.height !== h)) {
          canvas.width = w;
          canvas.height = h;
          cbRef.current.onDimensions(w, h);
        }
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
        }
        frameTimes.push(performance.now());
      } finally {
        bmp.close();
      }
    }

    // Step 1: paint an instant JPEG poster frame so the user sees the screen right away.
    async function paintInitialFrame() {
      try {
        const resp = await fetch(api.mobile.screenshotUrl(serial, "jpeg"), {
          signal: ac.signal,
          credentials: "include",
          headers: authHeaders(),
        });
        if (!resp.ok || cancelled) return;
        const blob = await resp.blob();
        if (cancelled || blob.size < 100) return;
        const bmp = await createImageBitmap(blob);
        paintBitmap(bmp);
      } catch {
        // Non-fatal: the main stream will paint shortly.
      }
    }

    function waitBackoff(ms: number): Promise<void> {
      return new Promise((resolve) => {
        if (cancelled || ac.signal.aborted) {
          resolve();
          return;
        }
        const onAbort = () => {
          window.clearTimeout(timer);
          resolve();
        };
        const timer = window.setTimeout(() => {
          ac.signal.removeEventListener("abort", onAbort);
          resolve();
        }, ms);
        ac.signal.addEventListener("abort", onAbort, { once: true });
      });
    }

    async function runMjpeg() {
      const soi = new Uint8Array([0xff, 0xd8, 0xff]);
      const eoi = new Uint8Array([0xff, 0xd9]);
      let consecutiveEofs = 0;

      while (!cancelled) {
        try {
          const resp = await fetch(api.mobile.streamUrl(serial), {
            signal: ac.signal,
            credentials: "include",
            headers: authHeaders(),
          });
          if (!resp.ok || !resp.body) {
            throw new Error(`HTTP ${resp.status}`);
          }
          const reader = resp.body.getReader();
          let buf = new Uint8Array(0);
          let decoding = false;
          let gotFrameInSession = false;

          while (!cancelled) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.length === 0) continue;

            const merged = new Uint8Array(buf.length + value.length);
            merged.set(buf, 0);
            merged.set(value, buf.length);
            buf = merged;

            // Extract complete JPEG frames (FF D8 FF ... FF D9)
            while (true) {
              const start = indexOfBytes(buf, soi, 0);
              if (start < 0) {
                if (buf.length > 4) buf = buf.slice(buf.length - 4);
                break;
              }
              const end = indexOfBytes(buf, eoi, start + 3);
              if (end < 0) {
                if (start > 0) buf = buf.slice(start);
                break;
              }
              const jpegBytes = buf.slice(start, end + 2);
              buf = buf.slice(end + 2);
              if (!decoding && jpegBytes.length > 200) {
                gotFrameInSession = true;
                decoding = true;
                createImageBitmap(new Blob([jpegBytes], { type: "image/jpeg" }))
                  .then((bmp) => paintBitmap(bmp))
                  .catch(() => {})
                  .finally(() => {
                    decoding = false;
                  });
              }
            }
          }

          // Clean EOF while still active: retry with backoff instead of freezing silently.
          if (cancelled) return;
          consecutiveEofs = gotFrameInSession ? 1 : consecutiveEofs + 1;
          if (consecutiveEofs > 3) {
            cbRef.current.onFatalError("MJPEG stream ended unexpectedly");
            return;
          }
          await waitBackoff(Math.min(1000 * 2 ** (consecutiveEofs - 1), 4000));
        } catch (err) {
          if (!cancelled && !(err instanceof DOMException && err.name === "AbortError")) {
            cbRef.current.onFatalError(err instanceof Error ? err.message : "MJPEG stream dropped");
          }
          return;
        }
      }
    }

    async function runH264() {
      if (
        typeof window === "undefined" ||
        typeof VideoDecoder === "undefined" ||
        typeof EncodedVideoChunk === "undefined"
      ) {
        cbRef.current.onFallbackToMjpeg("WebCodecs unavailable; using Canvas MJPEG");
        return;
      }

      let consecutiveEofs = 0;

      while (!cancelled) {
        let decoder: VideoDecoder | null = null;
        let configuredMode: "avcc" | "annexb" | null = null;
        let gotFirstFrame = false;

        const startupGuard = window.setTimeout(() => {
          if (!gotFirstFrame && !cancelled) {
            ac.abort();
            cbRef.current.onFallbackToMjpeg("H.264 startup timeout; using Canvas MJPEG");
          }
        }, 6000);

        try {
          decoder = new VideoDecoder({
            output: (frame) => {
              gotFirstFrame = true;
              paintBitmap(frame);
            },
            error: (err) => {
              if (!cancelled) {
                ac.abort();
                cbRef.current.onFallbackToMjpeg(
                  `H.264 decode fallback (${err?.message || "codec"}); using Canvas MJPEG`,
                );
              }
            },
          });

          const resp = await fetch(api.mobile.h264StreamUrl(serial), {
            signal: ac.signal,
            credentials: "include",
            headers: authHeaders(),
          });
          if (!resp.ok || !resp.body) {
            throw new Error(`HTTP ${resp.status}`);
          }
          const reader = resp.body.getReader();
          let buf = new Uint8Array(0);
          let tsUs = 0;

          while (!cancelled) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.length === 0) continue;

            const merged = new Uint8Array(buf.length + value.length);
            merged.set(buf, 0);
            merged.set(value, buf.length);
            buf = merged;

            while (buf.length >= 5) {
              const flags = buf[0];
              const len = ((buf[1] << 24) | (buf[2] << 16) | (buf[3] << 8) | buf[4]) >>> 0;
              if (len === 0 || len > 8 * 1024 * 1024) {
                throw new Error("invalid H.264 frame size");
              }
              if (buf.length < 5 + len) break;

              const payload = buf.slice(5, 5 + len);
              buf = buf.slice(5 + len);

              const isConfig = (flags & 0x02) !== 0;
              const isKey = (flags & 0x01) !== 0;

              if ((isConfig || isKey) && !configuredMode && decoder && decoder.state !== "closed") {
                const nals = splitAnnexBNALs(payload);
                const sps = nals.find((n) => (n[0] & 0x1f) === 7);
                const pps = nals.find((n) => (n[0] & 0x1f) === 8);
                if (sps && pps) {
                  const { codec, description } = buildAVCCDescription(sps, pps);
                  // 1) Try standard ISO-BMFF AVCC (supported by macOS Firefox VideoToolbox, Chrome, Safari)
                  const avccCfg: VideoDecoderConfig = {
                    codec,
                    description,
                    optimizeForLatency: true,
                  };
                  const supAvcc = await VideoDecoder.isConfigSupported(avccCfg).catch(() => ({ supported: false }));
                  if (supAvcc.supported && !cancelled && (decoder.state as string) !== "closed") {
                    decoder.configure(avccCfg);
                    configuredMode = "avcc";
                  } else {
                    // 2) Try Annex-B format
                    const annexCfg = {
                      codec,
                      optimizeForLatency: true,
                      avc: { format: "annexb" },
                    } as VideoDecoderConfig & { avc?: { format: "annexb" | "avc" } };
                    const supAnnex = await VideoDecoder.isConfigSupported(annexCfg).catch(() => ({ supported: false }));
                    if (supAnnex.supported && !cancelled && (decoder.state as string) !== "closed") {
                      decoder.configure(annexCfg);
                      configuredMode = "annexb";
                    } else {
                      ac.abort();
                      cbRef.current.onFallbackToMjpeg(`Browser lacks WebCodecs ${codec}; using Canvas MJPEG`);
                      return;
                    }
                  }
                }
                if (isConfig) continue;
              }

              if (isConfig || !configuredMode || !decoder || decoder.state !== "configured") continue;
              if (!gotFirstFrame && !isKey) continue;
              if (!isKey && decoder.decodeQueueSize > 5) continue;

              const sampleData = configuredMode === "avcc" ? annexBToAVCCSample(payload) : payload;
              if (sampleData.length === 0) continue;

              tsUs += 33333;
              decoder.decode(
                new EncodedVideoChunk({
                  type: isKey ? "key" : "delta",
                  timestamp: tsUs,
                  data: sampleData,
                }),
              );
            }
          }

          // Clean EOF while still active: if no frames ever arrived or retries are exhausted,
          // fall back to MJPEG instead of freezing on the last frame forever.
          if (cancelled) return;
          if (!gotFirstFrame) {
            cbRef.current.onFallbackToMjpeg("H.264 stream ended before first frame; using Canvas MJPEG");
            return;
          }
          consecutiveEofs += 1;
          if (consecutiveEofs > 2) {
            cbRef.current.onFallbackToMjpeg("H.264 stream ended; switched to Canvas MJPEG");
            return;
          }
        } catch (err) {
          if (!cancelled && !(err instanceof DOMException && err.name === "AbortError")) {
            const msg = err instanceof Error ? err.message : String(err);
            cbRef.current.onFallbackToMjpeg(`H.264 stream fallback (${msg}); using Canvas MJPEG`);
          }
          return;
        } finally {
          window.clearTimeout(startupGuard);
          if (decoder && decoder.state !== "closed") {
            try {
              decoder.close();
            } catch {
              // ignore close race
            }
          }
        }

        await waitBackoff(Math.min(1000 * 2 ** (consecutiveEofs - 1), 3000));
      }
    }

    void paintInitialFrame();
    if (engine === "h264") {
      void runH264();
    } else {
      void runMjpeg();
    }

    return () => {
      cancelled = true;
      window.clearInterval(fpsTimer);
      ac.abort();
      cbRef.current.onFps(0);
    };
  }, [serial, engine, active, streamNonce]);

  return <canvas ref={canvasRef} className="block h-full w-full object-contain" />;
}

export function DeviceTab({
  taskId,
  taskStatus,
  onTaskControlChanged,
}: {
  taskId: string;
  taskStatus?: string;
  onTaskControlChanged?: () => void;
}) {
  const [devices, setDevices] = React.useState<CloudDeviceEntry[]>([]);
  const [rawAdbDevices, setRawAdbDevices] = React.useState<string[]>([]);
  const [selectedId, setSelectedId] = React.useState<string>("");
  const [activeSerial, setActiveSerial] = React.useState<string>("");
  const [deviceInfo, setDeviceInfo] = React.useState<{
    width: number;
    height: number;
    http_proxy: string;
    foreground: string;
  } | null>(null);

  const [loadingFleet, setLoadingFleet] = React.useState(true);
  const [busyAction, setBusyAction] = React.useState<string>("");
  const [takeControl, setTakeControl] = React.useState(false);
  const [pausedByTakeControl, setPausedByTakeControl] = React.useState(false);

  const [streamEngine, setStreamEngine] = React.useState<StreamEngine>("webrtc");
  const [streamActive, setStreamActive] = React.useState(true);
  const [streamNonce, setStreamNonce] = React.useState(0);
  const [streamErrorMsg, setStreamErrorMsg] = React.useState("");
  const [measuredFps, setMeasuredFps] = React.useState(0);
  const [measuredRtt, setMeasuredRtt] = React.useState(0);
  const [streamDims, setStreamDims] = React.useState<{ w: number; h: number }>({ w: 9, h: 19 });
  const [rtcRotateDir, setRtcRotateDir] = React.useState<0 | 1>(0);
  const rtcHandleRef = React.useRef<WebRTCEngineHandle | null>(null);

  // Hideable right-side workbench drawer (Traffic Proxy | Apps & APK | Specs)
  const [showSidePanel, setShowSidePanel] = React.useState<boolean>(() => {
    if (typeof window === "undefined") return true;
    const saved = window.localStorage.getItem("obsidra_device_show_panel");
    return saved === null ? true : saved === "1";
  });
  const [sideTab, setSideTab] = React.useState<SidePanelTab>("traffic");

  const [tapMarks, setTapMarks] = React.useState<TapMark[]>([]);
  const [dragVector, setDragVector] = React.useState<DragVector | null>(null);
  const [hoverCoord, setHoverCoord] = React.useState<{ x: number; y: number } | null>(null);
  const [actions, setActions] = React.useState<ActionEntry[]>([]);

  // Live Traffic Proxy state
  const [exchanges, setExchanges] = React.useState<TrafficExchange[]>([]);
  const [trafficHost, setTrafficHost] = React.useState("");
  const [trafficQuery, setTrafficQuery] = React.useState("");
  const [trafficLive, setTrafficLive] = React.useState(true);
  const [selectedExchangeId, setSelectedExchangeId] = React.useState<string>("");
  const [exchangeDetail, setExchangeDetail] = React.useState<TrafficDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);

  // Installed Apps & APK Drag-and-Drop state
  const [installedApps, setInstalledApps] = React.useState<string[]>([]);
  const [appFilter, setAppFilter] = React.useState("");
  const [loadingApps, setLoadingApps] = React.useState(false);
  const [apkDragging, setApkDragging] = React.useState(false);
  const apkInputRef = React.useRef<HTMLInputElement | null>(null);

  const stageRef = React.useRef<HTMLDivElement | null>(null);
  const wheelAccumRef = React.useRef<{ dx: number; dy: number; x: number; y: number; timer: number | null }>({
    dx: 0,
    dy: 0,
    x: 540,
    y: 960,
    timer: null,
  });
  const pointerStartRef = React.useRef<{
    x: number;
    y: number;
    pctX: number;
    pctY: number;
    clientX: number;
    clientY: number;
    at: number;
  } | null>(null);

  React.useEffect(() => {
    try {
      window.localStorage.setItem("obsidra_device_show_panel", showSidePanel ? "1" : "0");
    } catch {
      // ignore
    }
  }, [showSidePanel]);

  const pushAction = React.useCallback((actor: "operator" | "system", text: string) => {
    const ts = new Date().toTimeString().slice(0, 8);
    setActions((prev) => [{ id: `${Date.now()}-${Math.random()}`, ts, actor, text }, ...prev].slice(0, 35));
  }, []);

  const loadFleet = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoadingFleet(true);
      try {
        const res = await api.mobile.devices();
        const list = res.host_device_agent?.cloud_devices ?? [];
        const adb = res.local_adb?.devices ?? [];
        setDevices(list);
        setRawAdbDevices(adb);
        setSelectedId((prev) => {
          if (prev && (list.some((d) => d.id === prev) || adb.includes(prev))) return prev;
          const own = list.find((d) => d.leased_by === taskId);
          if (own) return own.id;
          const conn = list.find((d) => d.connected && d.serial);
          if (conn) return conn.id;
          if (list.length > 0) return list[0].id;
          return adb[0] ?? "";
        });
      } catch (e) {
        if (!silent) toast.error(e instanceof Error ? e.message : "Failed to load mobile fleet");
      } finally {
        if (!silent) setLoadingFleet(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void loadFleet(false);
  }, [loadFleet]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await loadFleet(true);
    },
    { intervalMs: 8000, immediate: false },
  );

  const selectedCloud = React.useMemo(() => devices.find((d) => d.id === selectedId) ?? null, [devices, selectedId]);

  const resolvedSerial = React.useMemo(() => {
    if (selectedCloud) {
      return selectedCloud.connected && selectedCloud.serial ? selectedCloud.serial : "";
    }
    if (rawAdbDevices.includes(selectedId)) return selectedId;
    return "";
  }, [selectedCloud, selectedId, rawAdbDevices]);

  React.useEffect(() => {
    if (busyAction === "connect" && !resolvedSerial) return;
    setActiveSerial((prev) => {
      if (prev === resolvedSerial) return prev;
      setStreamErrorMsg("");
      return resolvedSerial;
    });
  }, [resolvedSerial, busyAction]);

  const refreshDeviceInfo = React.useCallback(async (serial: string) => {
    if (!serial) {
      setDeviceInfo(null);
      return;
    }
    try {
      const info = await api.mobile.deviceInfo(serial);
      const w = info.width || 1080;
      const h = info.height || 1920;
      setDeviceInfo({
        width: w,
        height: h,
        http_proxy: info.http_proxy || "",
        foreground: info.foreground || "",
      });
      setStreamDims({ w, h });
    } catch {
      // keep last known geometry
    }
  }, []);

  React.useEffect(() => {
    if (!activeSerial) {
      setDeviceInfo(null);
    }
  }, [activeSerial]);

  usePolling(
    async (signal) => {
      if (signal.aborted || !activeSerial) return;
      await refreshDeviceInfo(activeSerial);
    },
    { intervalMs: 10_000, enabled: !!activeSerial },
  );

  const loadTraffic = React.useCallback(async () => {
    try {
      const res = await api.traffic(1, 30, trafficHost.trim(), "", trafficQuery.trim());
      setExchanges(res.exchanges ?? []);
    } catch {
      // ignore transient poll errors
    }
  }, [trafficHost, trafficQuery]);

  React.useEffect(() => {
    if (!showSidePanel || sideTab !== "traffic") return;
    void loadTraffic();
  }, [showSidePanel, sideTab, loadTraffic]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await loadTraffic();
    },
    { intervalMs: 2500, immediate: false, enabled: showSidePanel && sideTab === "traffic" && trafficLive },
  );

  const loadApps = React.useCallback(async () => {
    if (!activeSerial) {
      setInstalledApps([]);
      return;
    }
    setLoadingApps(true);
    try {
      const res = await api.mobile.apps(activeSerial);
      setInstalledApps(res.packages ?? []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed listing apps");
    } finally {
      setLoadingApps(false);
    }
  }, [activeSerial]);

  React.useEffect(() => {
    if (showSidePanel && sideTab === "apps" && activeSerial) {
      void loadApps();
    }
  }, [showSidePanel, sideTab, activeSerial, loadApps]);

  React.useEffect(() => {
    if (!selectedExchangeId) {
      setExchangeDetail(null);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    api
      .trafficExchange(selectedExchangeId)
      .then((d) => {
        if (active) setExchangeDetail(d);
      })
      .catch(() => {
        if (active) setExchangeDetail(null);
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [selectedExchangeId]);

  // Shortcut: press "t" outside inputs/focused-phone to hide/show the Traffic/Apps side drawer.
  React.useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (document.activeElement === stageRef.current && takeControl) return;
      if (e.key === "t" || e.key === "T") {
        setShowSidePanel((v) => !v);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [takeControl]);

  const useWebRTC = streamEngine === "webrtc" && Boolean(selectedCloud?.id);

  // Attach native non-passive wheel listener ONLY in Canvas/ADB mode (WebRTC handles native mouse-wheel scrolling itself!).
  React.useEffect(() => {
    const el = stageRef.current;
    if (!el || !activeSerial || useWebRTC) return;

    function onWheel(e: WheelEvent) {
      if (!takeControl) return;
      e.preventDefault();
      const rect = el!.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const devW = deviceInfo?.width || 1080;
      const devH = deviceInfo?.height || 1920;
      const ax = Math.round(Math.max(0.15, Math.min(0.85, (e.clientX - rect.left) / rect.width)) * devW);
      const ay = Math.round(Math.max(0.2, Math.min(0.8, (e.clientY - rect.top) / rect.height)) * devH);

      const acc = wheelAccumRef.current;
      acc.x = ax;
      acc.y = ay;
      acc.dx += e.deltaX * 2.2;
      acc.dy += e.deltaY * 2.6;

      if (acc.timer === null) {
        acc.timer = window.setTimeout(() => {
          const dx = Math.round(acc.dx);
          const dy = Math.round(acc.dy);
          const x = acc.x;
          const y = acc.y;
          acc.dx = 0;
          acc.dy = 0;
          acc.timer = null;
          if (Math.abs(dx) < 15 && Math.abs(dy) < 15) return;
          void api.mobile
            .input({
              serial: activeSerial,
              action: "scroll",
              x,
              y,
              delta_x: Math.max(-900, Math.min(900, dx)),
              delta_y: Math.max(-1100, Math.min(1100, dy)),
              duration_ms: 170,
            })
            .then(() => pushAction("operator", `scroll (${dy > 0 ? "down" : "up"} ${Math.abs(dy)}px)`))
            .catch(() => {});
        }, 140);
      }
    }

    el.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      el.removeEventListener("wheel", onWheel);
      if (wheelAccumRef.current.timer !== null) {
        window.clearTimeout(wheelAccumRef.current.timer);
        wheelAccumRef.current.timer = null;
      }
    };
  }, [activeSerial, takeControl, deviceInfo, pushAction, useWebRTC]);

  // ---- Actions ----
  async function handleConnect() {
    setBusyAction("connect");
    try {
      const res = await api.mobile.ensure({
        task_id: taskId,
        device_id: selectedCloud?.id || undefined,
        prefer: "cloud",
        proxy_port: 8788,
      });
      if (!res.ok) throw new Error(res.error || "Connect failed");
      setActiveSerial(res.serial);
      setStreamEngine(selectedCloud?.id ? "webrtc" : "h264");
      setStreamActive(true);
      setStreamErrorMsg("");
      setStreamNonce((n) => n + 1);
      pushAction("system", `Connected ${res.device_id || res.serial} (${res.device_proxy || "proxy off"})`);
      toast.success(`Connected ${res.device_id || res.serial}`);
      await loadFleet(true);
      await refreshDeviceInfo(res.serial);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to connect cloud device");
    } finally {
      setBusyAction("");
    }
  }

  async function handleRelease() {
    if (!selectedCloud && !activeSerial) return;
    setBusyAction("release");
    try {
      await api.mobile.disconnect({ id: selectedCloud?.id, serial: activeSerial || undefined });
      pushAction("system", `Released ${selectedCloud?.id || activeSerial} (SSH tunnel closed)`);
      setActiveSerial("");
      setDeviceInfo(null);
      setTakeControl(false);
      toast.success("Device released cleanly");
      await loadFleet(true);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Release failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleSyncFleet() {
    setBusyAction("sync");
    try {
      const res = await api.mobile.syncFleet();
      pushAction("system", `Synced ${res.synced_count} cloud devices`);
      toast.success(`Synced ${res.synced_count} cloud devices`);
      await loadFleet(true);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Fleet sync failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleToggleProxy() {
    if (!activeSerial) return;
    setBusyAction("proxy");
    const enable = !deviceInfo?.http_proxy;
    try {
      const res = await api.mobile.deviceProxy(activeSerial, enable ? 8788 : 0);
      pushAction("operator", enable ? `Proxy ON (${res.http_proxy})` : "Proxy OFF");
      toast.success(enable ? `Proxy routed → ${res.http_proxy}` : "Proxy cleared");
      await refreshDeviceInfo(activeSerial);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Proxy toggle failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleToggleControl() {
    if (!takeControl) {
      setTakeControl(true);
      pushAction("operator", "Control armed (scroll, drag, long-press, keyboard, Cmd+V active)");
      stageRef.current?.focus();
      if (taskStatus === "running") {
        try {
          await api.controlTask(taskId, "pause", { keep_mobile_leases: true });
          setPausedByTakeControl(true);
          onTaskControlChanged?.();
          toast.info("Control armed — agent paused while keeping cloud device live");
        } catch {
          toast.info("Control armed");
        }
      }
    } else {
      setTakeControl(false);
      pushAction("operator", "Control handed back");
      if (pausedByTakeControl) {
        try {
          await api.controlTask(taskId, "resume");
          setPausedByTakeControl(false);
          onTaskControlChanged?.();
          toast.success("Task resumed");
        } catch {
          setPausedByTakeControl(false);
        }
      }
    }
  }

  async function handleSaveEvidence() {
    if (!activeSerial) return;
    setBusyAction("evidence");
    try {
      const res = await api.mobile.saveEvidence(activeSerial, taskId, "device-screen");
      pushAction("operator", `Saved ${res.path}`);
      toast.success(`Saved to Files: ${res.path}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Save evidence failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleApkUpload(file: File) {
    if (!activeSerial) {
      toast.error("Connect a device first");
      return;
    }
    setBusyAction("install-apk");
    pushAction("operator", `Installing ${file.name}…`);
    try {
      const res = await api.mobile.installApk(activeSerial, file);
      pushAction("system", `Installed ${res.filename} (${Math.round(res.bytes / 1024 / 1024)} MB)`);
      toast.success(`Installed ${res.filename}`);
      if (sideTab === "apps") void loadApps();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "APK install failed");
    } finally {
      setBusyAction("");
    }
  }

  async function handleAppAction(pkg: string, action: "launch" | "stop" | "clear" | "uninstall") {
    if (!activeSerial) return;
    setBusyAction(`app:${pkg}`);
    try {
      await api.mobile.appAction(activeSerial, pkg, action);
      pushAction("operator", `${action} ${pkg}`);
      toast.success(`${action}: ${pkg}`);
      if (action === "uninstall") void loadApps();
      window.setTimeout(() => void refreshDeviceInfo(activeSerial), 1200);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : `Failed to ${action} ${pkg}`);
    } finally {
      setBusyAction("");
    }
  }

  // ---- Interactive Coordinate, Long-Press, Swipe, Keyboard & Clipboard Paste ----
  function mapClientToDevice(clientX: number, clientY: number) {
    const el = stageRef.current;
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const normX = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const normY = Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
    const devW = deviceInfo?.width || 1080;
    const devH = deviceInfo?.height || 1920;
    return {
      x: Math.round(normX * devW),
      y: Math.round(normY * devH),
      pctX: normX * 100,
      pctY: normY * 100,
    };
  }

  function showTapMark(pctX: number, pctY: number, longPress = false) {
    const id = Date.now() + Math.random();
    setTapMarks((prev) => [...prev, { id, pctX, pctY, longPress }]);
    window.setTimeout(() => {
      setTapMarks((prev) => prev.filter((m) => m.id !== id));
    }, 480);
  }

  function handlePointerDown(e: React.PointerEvent<HTMLDivElement>) {
    if (!activeSerial) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' to interact with the device");
      return;
    }
    e.currentTarget.setPointerCapture(e.pointerId);
    e.currentTarget.focus();
    const pt = mapClientToDevice(e.clientX, e.clientY);
    if (!pt) return;
    pointerStartRef.current = { ...pt, clientX: e.clientX, clientY: e.clientY, at: Date.now() };
  }

  function handlePointerMove(e: React.PointerEvent<HTMLDivElement>) {
    if (!activeSerial || !takeControl) {
      if (hoverCoord) setHoverCoord(null);
      return;
    }
    const pt = mapClientToDevice(e.clientX, e.clientY);
    if (!pt) return;
    setHoverCoord({ x: pt.x, y: pt.y });
    const start = pointerStartRef.current;
    if (start && Math.hypot(e.clientX - start.clientX, e.clientY - start.clientY) >= 12) {
      setDragVector({ x1Pct: start.pctX, y1Pct: start.pctY, x2Pct: pt.pctX, y2Pct: pt.pctY });
    }
  }

  async function handlePointerUp(e: React.PointerEvent<HTMLDivElement>) {
    const start = pointerStartRef.current;
    pointerStartRef.current = null;
    setDragVector(null);
    if (!start || !activeSerial || !takeControl) return;
    const end = mapClientToDevice(e.clientX, e.clientY);
    if (!end) return;

    const dist = Math.hypot(e.clientX - start.clientX, e.clientY - start.clientY);
    const heldMs = Date.now() - start.at;

    try {
      if (dist < 12 && heldMs >= 480) {
        showTapMark(end.pctX, end.pctY, true);
        await api.mobile.input({
          serial: activeSerial,
          action: "longpress",
          x: end.x,
          y: end.y,
          duration_ms: Math.min(2000, heldMs),
        });
        pushAction("operator", `long-press (${end.x}, ${end.y})`);
      } else if (dist < 12) {
        showTapMark(end.pctX, end.pctY, false);
        await api.mobile.input({ serial: activeSerial, action: "tap", x: end.x, y: end.y });
        pushAction("operator", `tap (${end.x}, ${end.y})`);
      } else {
        showTapMark(end.pctX, end.pctY, false);
        const dur = Math.max(120, Math.min(1000, heldMs));
        await api.mobile.input({
          serial: activeSerial,
          action: "swipe",
          x: start.x,
          y: start.y,
          x2: end.x,
          y2: end.y,
          duration_ms: dur,
        });
        pushAction("operator", `swipe (${start.x},${start.y}) -> (${end.x},${end.y})`);
      }
      if (showSidePanel && sideTab === "traffic") window.setTimeout(() => void loadTraffic(), 650);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Input failed");
    }
  }

  async function handleStageKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if (!activeSerial || !takeControl) return;
    // Allow Cmd+V / Ctrl+V to trigger onPaste cleanly
    if ((e.metaKey || e.ctrlKey) && (e.key === "v" || e.key === "V")) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;

    if (e.key === "Enter") {
      e.preventDefault();
      await sendControlAction("key", "ENTER", "enter");
    } else if (e.key === "Backspace") {
      e.preventDefault();
      await sendControlAction("key", "DEL", "del");
    } else if (e.key === "Escape") {
      e.preventDefault();
      await sendControlAction("key", "BACK", "back");
    } else if (e.key === "Tab") {
      e.preventDefault();
      await sendControlAction("key", "TAB", "tab");
    } else if (e.key.length === 1 && e.key.charCodeAt(0) >= 32 && e.key.charCodeAt(0) <= 126) {
      e.preventDefault();
      try {
        await api.mobile.input({ serial: activeSerial, action: "text", text: e.key });
      } catch {
        // ignore single-key drop
      }
    }
  }

  async function handleStagePaste(e: React.ClipboardEvent<HTMLDivElement>) {
    if (!activeSerial || !takeControl) return;
    const raw = e.clipboardData?.getData("text/plain")?.trim();
    if (!raw) return;
    e.preventDefault();
    try {
      await api.mobile.input({ serial: activeSerial, action: "text", text: raw.slice(0, 512) });
      pushAction("operator", `pasted ${Math.min(raw.length, 512)} chars`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Paste failed");
    }
  }

  async function sendControlAction(action: "key" | "notifications" | "rotate", label: string, keycode?: string) {
    if (!activeSerial && !rtcHandleRef.current) return;
    if (!takeControl) {
      toast.info("Click 'Take Control' first");
      return;
    }
    // Fast native WebRTC DataChannel path (<25ms) when ArmcloudEngine is connected
    const rtc = rtcHandleRef.current;
    if (rtc && useWebRTC) {
      if (action === "key") {
        if (keycode === "back") {
          rtc.sendCommand("back");
          pushAction("operator", label);
          return;
        }
        if (keycode === "home") {
          rtc.sendCommand("home");
          pushAction("operator", label);
          return;
        }
        if (keycode === "recents") {
          rtc.sendCommand("menu");
          pushAction("operator", label);
          return;
        }
        if (keycode === "volup") {
          rtc.increaseVolume();
          pushAction("operator", label);
          return;
        }
        if (keycode === "voldown") {
          rtc.decreaseVolume();
          pushAction("operator", label);
          return;
        }
      } else if (action === "rotate") {
        const next: 0 | 1 = rtcRotateDir === 0 ? 1 : 0;
        rtc.setPhoneRotation(next);
        setRtcRotateDir(next);
        pushAction("operator", label);
        return;
      }
    }
    if (!activeSerial) return;
    try {
      await api.mobile.input({ serial: activeSerial, action, keycode });
      pushAction("operator", label);
      if (action === "rotate") {
        window.setTimeout(() => void refreshDeviceInfo(activeSerial), 700);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `${label} failed`);
    }
  }

  const handleH264Fallback = React.useCallback(
    (reason: string) => {
      setStreamEngine("mjpeg");
      pushAction("system", reason);
    },
    [pushAction],
  );

  const handleWebRTCTelemetry = React.useCallback((fps: number, rtt: number) => {
    setMeasuredFps(fps);
    setMeasuredRtt(rtt);
  }, []);

  const handleFatalStreamError = React.useCallback((reason: string) => {
    setStreamErrorMsg(reason);
  }, []);

  const sortedDevices = React.useMemo(() => {
    return [...devices].sort((a, b) => {
      const sa = a.leased_by === taskId ? 0 : a.connected ? 1 : 2;
      const sb = b.leased_by === taskId ? 0 : b.connected ? 1 : 2;
      if (sa !== sb) return sa - sb;
      return a.id.localeCompare(b.id);
    });
  }, [devices, taskId]);

  const filteredApps = React.useMemo(() => {
    const q = appFilter.trim().toLowerCase();
    if (!q) return installedApps;
    return installedApps.filter((p) => p.toLowerCase().includes(q));
  }, [installedApps, appFilter]);

  const aspectW = deviceInfo?.width || streamDims.w || 9;
  const aspectH = deviceInfo?.height || streamDims.h || 19;

  return (
    <div className="flex flex-col gap-3">
      {/* Slim Workspace Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <SmartphoneIcon className="size-4 shrink-0 text-muted-foreground" />
          <select
            aria-label="Select cloud device"
            className="h-8 max-w-[330px] rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            disabled={loadingFleet}
          >
            {sortedDevices.length === 0 && rawAdbDevices.length === 0 && (
              <option value="">No synced devices — click Sync</option>
            )}
            {sortedDevices.map((d) => {
              const tag =
                d.leased_by === taskId
                  ? "[This task]"
                  : d.leased_by
                    ? `[Task #${d.leased_by}]`
                    : d.connected
                      ? "[Live]"
                      : "[Idle]";
              const sim = d.meta?.phone_number ? ` · ${d.meta.phone_number}` : "";
              return (
                <option key={d.id} value={d.id}>
                  {`${tag} ${d.id} · Android ${d.android_version || "?"} · ${d.country_code || d.region || "Cloud"}${sim}`}
                </option>
              );
            })}
            {rawAdbDevices
              .filter((ser) => !devices.some((d) => d.serial === ser))
              .map((ser) => (
                <option key={ser} value={ser}>
                  [ADB] {ser}
                </option>
              ))}
          </select>

          <span
            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px] ${
              activeSerial
                ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-300 shadow-[0_0_12px_-2px_rgb(0_255_163/0.5)]"
                : "border-border bg-muted/40 text-muted-foreground"
            }`}
          >
            <span
              className={`size-1.5 rounded-full ${activeSerial ? "bg-emerald-400 shadow-[0_0_8px_rgb(0_255_163/0.9)]" : "bg-muted-foreground/60"}`}
            />
            {activeSerial || "Disconnected"}
          </span>

          {activeSerial && (
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 px-2 font-mono text-[11px]"
              onClick={handleToggleProxy}
              disabled={busyAction !== ""}
              title="Toggle recording proxy (adb reverse -> 127.0.0.1:8788)"
            >
              {deviceInfo?.http_proxy ? (
                <>
                  <ShieldCheckIcon className="size-3.5 text-emerald-400" />
                  {deviceInfo.http_proxy}
                </>
              ) : (
                <>
                  <ShieldOffIcon className="size-3.5 text-muted-foreground" />
                  Proxy off
                </>
              )}
            </Button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {!activeSerial ? (
            <Button
              size="sm"
              className="h-8 gap-1.5"
              onClick={handleConnect}
              disabled={busyAction !== "" || (!selectedCloud && devices.length === 0)}
            >
              {busyAction === "connect" ? <Spinner className="size-3.5" /> : <PlugIcon className="size-3.5" />}
              Connect
            </Button>
          ) : (
            <>
              <Button
                size="sm"
                variant={takeControl ? "default" : "outline"}
                className={`h-8 gap-1.5 ${
                  takeControl
                    ? "border-amber-400/60 bg-gradient-to-r from-amber-400 to-orange-500 text-zinc-950 shadow-[0_0_16px_-2px_rgb(255_154_61/0.7)] hover:from-amber-300 hover:to-orange-400"
                    : ""
                }`}
                onClick={handleToggleControl}
              >
                {takeControl ? <HandIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                {takeControl ? "Hand Back" : "Take Control"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-8 gap-1.5 text-rose-400 hover:text-rose-300"
                onClick={handleRelease}
                disabled={busyAction !== ""}
              >
                {busyAction === "release" ? <Spinner className="size-3.5" /> : <PowerOffIcon className="size-3.5" />}
                Release
              </Button>
            </>
          )}

          <Button
            size="sm"
            variant="ghost"
            className="h-8 gap-1 px-2 text-xs"
            onClick={handleSyncFleet}
            disabled={busyAction !== ""}
          >
            <RefreshCwIcon className={`size-3.5 ${busyAction === "sync" ? "animate-spin" : ""}`} />
            Sync ({devices.length})
          </Button>

          <Button
            size="sm"
            variant={showSidePanel ? "secondary" : "outline"}
            className="h-8 gap-1.5 px-2.5 text-xs"
            aria-expanded={showSidePanel}
            onClick={() => setShowSidePanel((v) => !v)}
            title="Show or hide Traffic Proxy & Apps panel (shortcut: T)"
          >
            {showSidePanel ? <PanelRightCloseIcon className="size-3.5" /> : <PanelRightOpenIcon className="size-3.5" />}
            {showSidePanel ? "Hide Panel" : "Traffic & Apps"}
          </Button>
        </div>
      </div>

      {/* Main Stage: Centered Focus Phone when Panel Hidden, 2-Pane Co-Pilot when Panel Open */}
      <div className={`grid grid-cols-1 gap-4 ${showSidePanel ? "lg:grid-cols-12" : "mx-auto w-full max-w-2xl"}`}>
        {/* Interactive Phone Stage + Vertical Hardware Control Rail */}
        <div
          className={`flex flex-col rounded-lg border bg-card ${
            takeControl && activeSerial ? "border-amber-500/50" : "border-border"
          } ${showSidePanel ? "lg:col-span-5 xl:col-span-5" : ""}`}
        >
          <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs font-medium">
                <span>
                  {selectedCloud?.meta?.manufacturer || selectedCloud?.meta?.model
                    ? `${selectedCloud.meta.manufacturer ?? ""} ${selectedCloud.meta.model ?? ""}`.trim()
                    : "Device Screen"}
                </span>
                {activeSerial && streamActive && (
                  <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {useWebRTC
                      ? measuredFps > 0
                        ? `WebRTC · ${measuredFps} fps${measuredRtt > 0 ? ` · ${measuredRtt}ms` : ""}`
                        : "WebRTC"
                      : streamEngine === "h264"
                        ? measuredFps > 0
                          ? `H.264 · ${measuredFps} fps`
                          : "H.264"
                        : measuredFps > 0
                          ? `Canvas · ${measuredFps} fps`
                          : "Canvas"}
                  </span>
                )}
              </div>
              {takeControl && activeSerial && (
                <p className="mt-0.5 font-mono text-[10px] text-amber-400">
                  {useWebRTC
                    ? "Native WebRTC active — scroll wheel, drag, long-press, keyboard & clipboard live"
                    : "Scroll wheel · drag · long-press · type or Cmd+V directly on screen"}
                </p>
              )}
            </div>

            {activeSerial && (
              <div className="flex items-center gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2 font-mono text-[10px]"
                  onClick={() => {
                    setStreamEngine((m) =>
                      m === "webrtc" ? "mjpeg" : selectedCloud?.id ? "webrtc" : m === "h264" ? "mjpeg" : "h264",
                    );
                    setStreamErrorMsg("");
                    setStreamNonce((n) => n + 1);
                  }}
                >
                  {useWebRTC ? "Canvas" : selectedCloud?.id ? "WebRTC" : streamEngine === "h264" ? "Canvas" : "H.264"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-1.5"
                  onClick={() => {
                    setStreamActive((v) => !v);
                    setStreamErrorMsg("");
                    setStreamNonce((n) => n + 1);
                  }}
                  title={streamActive ? "Pause stream (0 B/s)" : "Resume stream"}
                >
                  {streamActive ? <PauseIcon className="size-3.5" /> : <PlayIcon className="size-3.5" />}
                </Button>
              </div>
            )}
          </div>

          {/* Phone Chassis + Side Hardware Rail (Corellium / scrcpy ergonomics) */}
          <div className="flex flex-1 items-center justify-center gap-3 p-4">
            <div
              className={`relative w-full overflow-hidden rounded-[26px] border-[3px] bg-zinc-950 p-1.5 ${
                takeControl && activeSerial ? "border-amber-500/60" : "border-zinc-800"
              } ${showSidePanel ? "max-w-[330px]" : "max-w-[380px]"}`}
            >
              <div
                ref={stageRef}
                tabIndex={activeSerial && !useWebRTC ? 0 : -1}
                onKeyDown={useWebRTC ? undefined : handleStageKeyDown}
                onPaste={useWebRTC ? undefined : handleStagePaste}
                onPointerDown={useWebRTC ? undefined : handlePointerDown}
                onPointerMove={useWebRTC ? undefined : handlePointerMove}
                onPointerUp={useWebRTC ? undefined : handlePointerUp}
                onPointerLeave={
                  useWebRTC
                    ? undefined
                    : () => {
                        setHoverCoord(null);
                        setDragVector(null);
                      }
                }
                style={{ aspectRatio: `${aspectW} / ${aspectH}` }}
                className={`relative w-full max-h-[68vh] select-none overflow-hidden rounded-[20px] bg-black outline-none ${
                  takeControl && activeSerial && !useWebRTC ? "cursor-crosshair" : "cursor-default"
                }`}
              >
                {activeSerial && streamActive && !streamErrorMsg ? (
                  useWebRTC && selectedCloud?.id ? (
                    <VSPhoneWebRTCPlayer
                      padCode={selectedCloud.pad_code || selectedCloud.id}
                      active={streamActive}
                      streamNonce={streamNonce}
                      takeControl={takeControl}
                      engineHandleRef={rtcHandleRef}
                      onFallback={handleH264Fallback}
                      onTelemetry={handleWebRTCTelemetry}
                      onDimensions={(w, h) => setStreamDims({ w, h })}
                      onPromptControl={() => toast.info("Click 'Take Control' to scroll, tap, drag, and type directly")}
                    />
                  ) : (
                    <LiveDeviceCanvas
                      serial={activeSerial}
                      engine={streamEngine === "h264" ? "h264" : "mjpeg"}
                      active={streamActive}
                      streamNonce={streamNonce}
                      onFallbackToMjpeg={handleH264Fallback}
                      onFps={setMeasuredFps}
                      onDimensions={(w, h) => setStreamDims({ w, h })}
                      onFatalError={handleFatalStreamError}
                    />
                  )
                ) : (
                  <div className="flex h-full w-full flex-col items-center justify-center gap-3 p-6 text-center text-muted-foreground">
                    <SmartphoneIcon className="size-8 opacity-40" />
                    {!activeSerial ? (
                      <>
                        <p className="text-xs">Device disconnected. Connect a pad to start streaming.</p>
                        <Button size="sm" onClick={handleConnect} disabled={busyAction !== ""}>
                          {busyAction === "connect" ? <Spinner className="mr-1.5 size-3.5" /> : null}
                          Connect Pad
                        </Button>
                      </>
                    ) : streamErrorMsg ? (
                      <>
                        <p className="text-xs text-amber-400">{streamErrorMsg}</p>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setStreamErrorMsg("");
                            setStreamNonce((n) => n + 1);
                          }}
                        >
                          Reconnect Stream
                        </Button>
                      </>
                    ) : (
                      <p className="text-xs">Stream paused (0 B/s idle).</p>
                    )}
                  </div>
                )}

                {dragVector && (
                  <svg
                    aria-hidden="true"
                    viewBox="0 0 100 100"
                    preserveAspectRatio="none"
                    className="pointer-events-none absolute inset-0 h-full w-full"
                  >
                    <line
                      x1={dragVector.x1Pct}
                      y1={dragVector.y1Pct}
                      x2={dragVector.x2Pct}
                      y2={dragVector.y2Pct}
                      stroke="#f59e0b"
                      strokeWidth="0.9"
                      strokeDasharray="2 1.5"
                    />
                    <circle cx={dragVector.x1Pct} cy={dragVector.y1Pct} r="1.4" fill="#f59e0b" />
                    <circle cx={dragVector.x2Pct} cy={dragVector.y2Pct} r="1.8" fill="#fbbf24" />
                  </svg>
                )}

                {tapMarks.map((m) => (
                  <span
                    key={m.id}
                    style={{ left: `${m.pctX}%`, top: `${m.pctY}%` }}
                    className={`pointer-events-none absolute rounded-full border-2 border-amber-400 bg-amber-400/20 ${
                      m.longPress ? "-ml-4 -mt-4 size-8" : "-ml-3 -mt-3 size-6"
                    }`}
                  />
                ))}
              </div>
            </div>

            {/* Compact Hardware & OS Side Rail */}
            {activeSerial && (
              <div className="flex flex-col gap-1.5 rounded-lg border border-border bg-background/60 p-1.5">
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("key", "BACK", "back")}
                  title="Back (Esc)"
                >
                  <ArrowLeftIcon className="size-4" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("key", "HOME", "home")}
                  title="Home"
                >
                  <CircleIcon className="size-4" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("key", "RECENTS", "recents")}
                  title="App Switcher"
                >
                  <SquareIcon className="size-4" />
                </Button>
                <div className="my-0.5 h-px bg-border" />
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("notifications", "Notifications")}
                  title="Pull down notification shade"
                >
                  <BellIcon className="size-4" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("rotate", "Rotate")}
                  title="Toggle Portrait / Landscape rotation"
                >
                  <RotateCwIcon className="size-4" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("key", "VOL+", "volup")}
                  title="Volume Up"
                >
                  <Volume2Icon className="size-4" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("key", "VOL-", "voldown")}
                  title="Volume Down"
                >
                  <Volume1Icon className="size-4" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={() => void sendControlAction("key", "WAKE", "wake")}
                  title="Wake screen"
                >
                  <PowerIcon className="size-4" />
                </Button>
                <div className="my-0.5 h-px bg-border" />
                <Button
                  size="sm"
                  variant="ghost"
                  className="size-8 p-0"
                  onClick={handleSaveEvidence}
                  disabled={busyAction !== ""}
                  title="Save full-resolution PNG screenshot to Task Files"
                >
                  {busyAction === "evidence" ? <Spinner className="size-3.5" /> : <CameraIcon className="size-4" />}
                </Button>
              </div>
            )}
          </div>

          {/* Honest bottom status strip */}
          {activeSerial && (
            <div className="flex items-center justify-between gap-2 border-t border-border px-3 py-1.5 font-mono text-[10px] text-muted-foreground">
              <span className="truncate" title={deviceInfo?.foreground || ""}>
                {deviceInfo?.foreground || "Ready"}
              </span>
              <span className="shrink-0">
                {hoverCoord
                  ? `(${hoverCoord.x}, ${hoverCoord.y})`
                  : deviceInfo?.width
                    ? `${deviceInfo.width}×${deviceInfo.height}`
                    : ""}
              </span>
            </div>
          )}
        </div>

        {/* Hideable Right Side Workbench: Traffic Proxy (:8788) | Apps & APK | Specs & Log */}
        {showSidePanel && (
          <div className="flex flex-col rounded-lg border border-border bg-card lg:col-span-7 xl:col-span-7">
            {/* Compact Side Drawer Tabs */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2">
              <div className="flex items-center gap-1">
                <Button
                  size="sm"
                  variant={sideTab === "traffic" ? "secondary" : "ghost"}
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  onClick={() => setSideTab("traffic")}
                >
                  <ActivityIcon className="size-3.5 text-emerald-400" />
                  Traffic Proxy
                  {exchanges.length > 0 && (
                    <span className="font-mono text-[10px] text-muted-foreground">{exchanges.length}</span>
                  )}
                </Button>
                <Button
                  size="sm"
                  variant={sideTab === "apps" ? "secondary" : "ghost"}
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  onClick={() => setSideTab("apps")}
                >
                  <PackageIcon className="size-3.5" />
                  Apps &amp; APK
                </Button>
                <Button
                  size="sm"
                  variant={sideTab === "specs" ? "secondary" : "ghost"}
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  onClick={() => setSideTab("specs")}
                >
                  Specs &amp; Log
                </Button>
              </div>
              <span className="font-mono text-[10px] text-muted-foreground">Press T to hide</span>
            </div>

            {/* Tab 1: Live Traffic Proxy (:8788) */}
            {sideTab === "traffic" && (
              <div className="flex flex-1 flex-col gap-3 p-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Input
                    value={trafficHost}
                    onChange={(e) => setTrafficHost(e.target.value)}
                    placeholder="Filter host..."
                    className="h-7 w-44 font-mono text-xs"
                  />
                  <Input
                    value={trafficQuery}
                    onChange={(e) => setTrafficQuery(e.target.value)}
                    placeholder="Filter path / RPC..."
                    className="h-7 flex-1 min-w-[140px] font-mono text-xs"
                  />
                  <Button
                    size="sm"
                    variant={trafficLive ? "secondary" : "outline"}
                    className="h-7 px-2 font-mono text-[11px]"
                    onClick={() => setTrafficLive((v) => !v)}
                  >
                    {trafficLive ? "Live" : "Paused"}
                  </Button>
                  <Button size="sm" variant="ghost" className="h-7 px-1.5" onClick={() => void loadTraffic()}>
                    <RefreshCwIcon className="size-3.5" />
                  </Button>
                </div>

                <div className="max-h-[420px] flex-1 overflow-auto rounded-md border border-border">
                  {exchanges.length === 0 ? (
                    <div className="py-12 text-center font-mono text-xs text-muted-foreground">
                      No recorded exchanges match this filter. Enable Proxy and interact with the target app.
                    </div>
                  ) : (
                    <table className="w-full text-left font-mono text-xs">
                      <thead className="sticky top-0 bg-muted/90 text-[10px] uppercase text-muted-foreground">
                        <tr>
                          <th className="px-2.5 py-1.5">Time</th>
                          <th className="px-2 py-1.5">Method</th>
                          <th className="px-2 py-1.5">URL</th>
                          <th className="px-2.5 py-1.5 text-right">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/60">
                        {exchanges.map((ex) => {
                          const active = selectedExchangeId === ex.id;
                          return (
                            <tr
                              key={ex.id}
                              onClick={() => setSelectedExchangeId(active ? "" : ex.id)}
                              className={`cursor-pointer transition-colors hover:bg-muted/40 ${
                                active ? "bg-muted/60" : ""
                              }`}
                            >
                              <td className="whitespace-nowrap px-2.5 py-1.5 text-[11px] text-muted-foreground">
                                {shortTime(ex.ts)}
                              </td>
                              <td className="whitespace-nowrap px-2 py-1.5 font-semibold text-foreground">
                                {ex.method}
                              </td>
                              <td className="max-w-[360px] truncate px-2 py-1.5 text-muted-foreground" title={ex.url}>
                                {ex.url}
                              </td>
                              <td className="whitespace-nowrap px-2.5 py-1.5 text-right">
                                <span
                                  className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${statusTone(
                                    ex.status,
                                  )}`}
                                >
                                  {ex.status}
                                </span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>

                {selectedExchangeId && (
                  <div className="grid grid-cols-1 gap-2 rounded-md border border-border bg-muted/20 p-2.5 xl:grid-cols-2">
                    {loadingDetail ? (
                      <div className="col-span-2 flex items-center gap-2 py-4 font-mono text-xs text-muted-foreground">
                        <Spinner className="size-3.5" /> Loading exchange…
                      </div>
                    ) : exchangeDetail ? (
                      <>
                        <div className="min-w-0">
                          <div className="mb-1 flex items-center justify-between">
                            <span className="font-mono text-[10px] font-semibold uppercase text-muted-foreground">
                              Request
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[10px]"
                              onClick={() =>
                                void copyText(exchangeDetail.req).then((ok) => ok && toast.success("Request copied"))
                              }
                            >
                              <CopyIcon className="mr-1 size-3" /> Copy
                            </Button>
                          </div>
                          <ContentValue text={exchangeDetail.req} label="Captured request" />
                        </div>
                        <div className="min-w-0">
                          <div className="mb-1 flex items-center justify-between">
                            <span className="font-mono text-[10px] font-semibold uppercase text-muted-foreground">
                              Response
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[10px]"
                              onClick={() =>
                                void copyText(exchangeDetail.resp).then((ok) => ok && toast.success("Response copied"))
                              }
                            >
                              <CopyIcon className="mr-1 size-3" /> Copy
                            </Button>
                          </div>
                          <ContentValue text={exchangeDetail.resp} label="Captured response" />
                        </div>
                      </>
                    ) : (
                      <div className="col-span-2 py-2 font-mono text-xs text-muted-foreground">
                        Exchange body unavailable.
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Tab 2: Installed Apps Launcher + Drag-and-Drop APK Installer */}
            {sideTab === "apps" && (
              <div className="flex flex-1 flex-col gap-3 p-3">
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setApkDragging(true);
                  }}
                  onDragLeave={() => setApkDragging(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setApkDragging(false);
                    const file = e.dataTransfer.files?.[0];
                    if (file) void handleApkUpload(file);
                  }}
                  className={`flex items-center justify-between gap-3 rounded-md border border-dashed px-3 py-2.5 transition-colors ${
                    apkDragging ? "border-emerald-400 bg-emerald-500/10" : "border-border bg-muted/20"
                  }`}
                >
                  <div className="min-w-0 text-xs">
                    <div className="font-medium text-foreground">Install APK / XAPK</div>
                    <p className="text-[11px] text-muted-foreground">
                      Drop an .apk, .xapk, or .apks file here to push and install onto the connected pad.
                    </p>
                  </div>
                  <input
                    ref={apkInputRef}
                    type="file"
                    accept=".apk,.xapk,.apks"
                    className="hidden"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) void handleApkUpload(f);
                      e.target.value = "";
                    }}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 shrink-0 gap-1.5"
                    disabled={!activeSerial || busyAction !== ""}
                    onClick={() => apkInputRef.current?.click()}
                  >
                    {busyAction === "install-apk" ? (
                      <Spinner className="size-3.5" />
                    ) : (
                      <UploadIcon className="size-3.5" />
                    )}
                    Upload APK
                  </Button>
                </div>

                <div className="flex items-center gap-1.5">
                  <Input
                    value={appFilter}
                    onChange={(e) => setAppFilter(e.target.value)}
                    placeholder="Filter installed packages..."
                    className="h-7 flex-1 font-mono text-xs"
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-7 px-2"
                    disabled={!activeSerial || loadingApps}
                    onClick={() => void loadApps()}
                  >
                    <RefreshCwIcon className={`size-3.5 ${loadingApps ? "animate-spin" : ""}`} />
                  </Button>
                </div>

                <div className="max-h-[400px] flex-1 overflow-auto rounded-md border border-border">
                  {!activeSerial ? (
                    <div className="py-10 text-center font-mono text-xs text-muted-foreground">
                      Connect a device to inspect and launch installed apps.
                    </div>
                  ) : loadingApps ? (
                    <div className="flex items-center justify-center gap-2 py-10 font-mono text-xs text-muted-foreground">
                      <Spinner className="size-3.5" /> Listing packages…
                    </div>
                  ) : filteredApps.length === 0 ? (
                    <div className="py-10 text-center font-mono text-xs text-muted-foreground">
                      No matching third-party packages installed.
                    </div>
                  ) : (
                    <div className="divide-y divide-border/60">
                      {filteredApps.map((pkg) => (
                        <div key={pkg} className="flex items-center justify-between gap-2 px-3 py-2">
                          <span className="truncate font-mono text-xs text-foreground" title={pkg}>
                            {pkg}
                          </span>
                          <div className="flex shrink-0 items-center gap-1">
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-6 px-2 text-[11px]"
                              disabled={busyAction !== ""}
                              onClick={() => void handleAppAction(pkg, "launch")}
                            >
                              Launch
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[11px]"
                              disabled={busyAction !== ""}
                              onClick={() => void handleAppAction(pkg, "stop")}
                              title="Force stop"
                            >
                              <XCircleIcon className="size-3.5" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[11px]"
                              disabled={busyAction !== ""}
                              onClick={() => void handleAppAction(pkg, "clear")}
                              title="Clear app data"
                            >
                              Clear
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-rose-400 hover:text-rose-300"
                              disabled={busyAction !== ""}
                              onClick={() => void handleAppAction(pkg, "uninstall")}
                              title="Uninstall"
                            >
                              <Trash2Icon className="size-3.5" />
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Tab 3: Device Specs & Operator Action Log */}
            {sideTab === "specs" && (
              <div className="flex flex-1 flex-col gap-3 p-3">
                {selectedCloud ? (
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 rounded-md border border-border bg-muted/20 p-3 font-mono text-xs">
                    <div>
                      <dt className="text-[10px] text-muted-foreground">Pad ID</dt>
                      <dd className="truncate text-foreground">{selectedCloud.id}</dd>
                    </div>
                    <div>
                      <dt className="text-[10px] text-muted-foreground">Android / ABI</dt>
                      <dd className="text-foreground">
                        Android {selectedCloud.android_version || "?"} · {selectedCloud.meta?.abi || "arm64-v8a"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10px] text-muted-foreground">Region / Public IP</dt>
                      <dd className="truncate text-foreground">
                        {selectedCloud.region || selectedCloud.country_code || "Cloud"}
                        {selectedCloud.meta?.public_ip ? ` · ${selectedCloud.meta.public_ip}` : ""}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10px] text-muted-foreground">Virtual SIM</dt>
                      <dd className="text-foreground">{selectedCloud.meta?.phone_number || "Connect to read"}</dd>
                    </div>
                    <div>
                      <dt className="text-[10px] text-muted-foreground">Lease Owner</dt>
                      <dd className="text-foreground">
                        {selectedCloud.leased_by ? `Task #${selectedCloud.leased_by}` : "Available"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10px] text-muted-foreground">Stream Engine</dt>
                      <dd className="text-foreground">
                        {activeSerial
                          ? useWebRTC
                            ? "WebRTC (armcloud-rtc)"
                            : streamEngine === "h264"
                              ? "H.264 AVCC WebCodecs"
                              : "Canvas MJPEG"
                          : "Idle (0 B/s)"}
                      </dd>
                    </div>
                  </dl>
                ) : (
                  <p className="font-mono text-xs text-muted-foreground">No cloud device selected.</p>
                )}

                {selectedCloud ? (
                  <VSPhoneRootControls
                    padCode={selectedCloud.pad_code || selectedCloud.id}
                    adbPackages={installedApps}
                    onLogAction={(text) => pushAction("operator", text)}
                  />
                ) : null}

                <div className="flex-1 rounded-md border border-border bg-background/40 p-3">
                  <div className="mb-2 text-xs font-medium text-muted-foreground">Action Log</div>
                  {actions.length === 0 ? (
                    <p className="font-mono text-xs text-muted-foreground">
                      Arm Take Control to scroll, tap, long-press, drag, type, or Cmd+V directly on the phone.
                    </p>
                  ) : (
                    <div className="max-h-72 space-y-1.5 overflow-auto font-mono text-xs">
                      {actions.map((a) => (
                        <div key={a.id} className="flex items-center gap-2">
                          <span className="text-[10px] text-muted-foreground">{a.ts}</span>
                          <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 text-[10px]">
                            {a.actor}
                          </span>
                          <span className="truncate text-foreground">{a.text}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
