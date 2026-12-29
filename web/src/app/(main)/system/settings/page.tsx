"use client";

import * as React from "react";

import {
  CpuIcon,
  FlaskConicalIcon,
  GlobeIcon,
  KeyboardIcon,
  KeyRoundIcon,
  RadarIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { H1GatewaysCard } from "@/components/h1-gateways-card";
import { MailboxesCard } from "@/components/mailboxes-card";
import { PageHeader } from "@/components/page-header";
import { SMSCard } from "@/components/sms-card";
import { VSPhoneAuthCard } from "@/components/vsphone-auth-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { OOBSettings, Settings, SettingsPatch } from "@/lib/types";

type ReconKeyReadField =
  | "shodan_keys_set"
  | "virustotal_keys_set"
  | "securitytrails_key_set"
  | "urlscan_key_set"
  | "leakix_key_set"
  | "netlas_key_set"
  | "fofa_key_set";

type ReconKeyWriteField =
  | "shodan_api_keys"
  | "virustotal_api_keys"
  | "securitytrails_api_key"
  | "urlscan_api_key"
  | "leakix_api_key"
  | "netlas_api_key"
  | "fofa_api_key";

const RECON_KEY_PROVIDERS: ReadonlyArray<{
  id: string;
  label: string;
  readKey: ReconKeyReadField;
  writeKey: ReconKeyWriteField;
  placeholder: string;
  hint?: string;
}> = [
  {
    id: "shodan",
    label: "Shodan",
    readKey: "shodan_keys_set",
    writeKey: "shodan_api_keys",
    placeholder: "Key or comma-separated keys",
    hint: "Supports comma-separated keys for automatic rotation.",
  },
  {
    id: "virustotal",
    label: "VirusTotal",
    readKey: "virustotal_keys_set",
    writeKey: "virustotal_api_keys",
    placeholder: "Key or comma-separated keys",
    hint: "Supports comma-separated keys for automatic rotation.",
  },
  {
    id: "securitytrails",
    label: "SecurityTrails",
    readKey: "securitytrails_key_set",
    writeKey: "securitytrails_api_key",
    placeholder: "Enter SecurityTrails API key",
  },
  {
    id: "urlscan",
    label: "URLScan",
    readKey: "urlscan_key_set",
    writeKey: "urlscan_api_key",
    placeholder: "Enter URLScan API key",
  },
  {
    id: "leakix",
    label: "LeakIX",
    readKey: "leakix_key_set",
    writeKey: "leakix_api_key",
    placeholder: "Enter LeakIX API key",
  },
  {
    id: "netlas",
    label: "Netlas",
    readKey: "netlas_key_set",
    writeKey: "netlas_api_key",
    placeholder: "Enter Netlas API key",
  },
  {
    id: "fofa",
    label: "FOFA",
    readKey: "fofa_key_set",
    writeKey: "fofa_api_key",
    placeholder: "email:key",
    hint: "Format: email:key",
  },
];

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [accountAutoApprove, setAccountAutoApprove] = React.useState(false);
  const [browserAutoApprove, setBrowserAutoApprove] = React.useState(false);
  const [browserFlowHosts, setBrowserFlowHosts] = React.useState("");
  const [browserCollaboratorHost, setBrowserCollaboratorHost] = React.useState("");
  const [savingBrowserPolicy, setSavingBrowserPolicy] = React.useState(false);
  const [egressScopeMode, setEgressScopeMode] = React.useState("warn");
  const [savingEgressScopeMode, setSavingEgressScopeMode] = React.useState(false);
  const [hackeroneUsername, setHackeroneUsername] = React.useState("");
  const [savingHackeroneUsername, setSavingHackeroneUsername] = React.useState(false);
  const [reconKeySet, setReconKeySet] = React.useState<Record<ReconKeyReadField, boolean>>({
    shodan_keys_set: false,
    virustotal_keys_set: false,
    securitytrails_key_set: false,
    urlscan_key_set: false,
    leakix_key_set: false,
    netlas_key_set: false,
    fofa_key_set: false,
  });
  const [reconKeyInputs, setReconKeyInputs] = React.useState<Record<ReconKeyWriteField, string>>({
    shodan_api_keys: "",
    virustotal_api_keys: "",
    securitytrails_api_key: "",
    urlscan_api_key: "",
    leakix_api_key: "",
    netlas_api_key: "",
    fofa_api_key: "",
  });
  const [savingReconKey, setSavingReconKey] = React.useState<string | null>(null);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Where operating constraints get injected (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // Experimental: noa context compaction (off by default).
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // Frontend-only preference: not via /api/settings, read and written straight to localStorage.
  const sendMode = useChatSendMode();
  // Out-of-band collaborator (blind SSRF/XXE/RCE proof). Separate from /api/settings because a
  // partial update must leave the fields it does not name alone.
  const [oob, setOob] = React.useState<OOBSettings | null>(null);
  const [oobPublicURL, setOobPublicURL] = React.useState("");
  const [oobDNSAddr, setOobDNSAddr] = React.useState("");
  const [savingOob, setSavingOob] = React.useState(false);

  const applyOob = React.useCallback((next: OOBSettings) => {
    setOob(next);
    setOobPublicURL(next.public_url ?? "");
    setOobDNSAddr(next.dns?.addr ?? "");
  }, []);

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setAccountAutoApprove(!!s.account_auto_approve);
    setBrowserAutoApprove(!!s.browser_auto_approve);
    setBrowserFlowHosts(s.browser_flow_hosts ?? "");
    setBrowserCollaboratorHost(s.browser_collaborator_host ?? "");
    setEgressScopeMode(s.egress_scope_mode || "warn");
    setHackeroneUsername(s.hackerone_username ?? "");
    setReconKeySet({
      shodan_keys_set: !!s.shodan_keys_set,
      virustotal_keys_set: !!s.virustotal_keys_set,
      securitytrails_key_set: !!s.securitytrails_key_set,
      urlscan_key_set: !!s.urlscan_key_set,
      leakix_key_set: !!s.leakix_key_set,
      netlas_key_set: !!s.netlas_key_set,
      fofa_key_set: !!s.fofa_key_set,
    });
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("Concurrency must be an integer greater than 0");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("Work agent concurrency saved (applies to tasks started afterwards)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("Python interpreter settings saved");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => {
        setPyInterp(r.python_interpreter);
        toast.success(`Detected Python interpreter: ${r.python_interpreter}`);
      })
      .catch((e) => toast.error(`Detect failed: ${(e as Error).message}`))
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    api
      .oobSettings()
      .then(applyOob)
      .catch(() => undefined);
  }, [apply, applyOob]);

  const saveOobSettings = () => {
    setSavingOob(true);
    api
      .setOOBSettings({ public_url: oobPublicURL.trim(), dns_addr: oobDNSAddr.trim() })
      .then((next) => {
        applyOob(next);
        toast.success(
          next.dns.enabled ? "Out-of-band settings saved · DNS listener is running" : "Out-of-band settings saved",
        );
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingOob(false));
  };

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleAccountAutoApprove = (v: boolean) => {
    setAccountAutoApprove(v); // optimistic
    api
      .setSettings({ account_auto_approve: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? "Test-account provisioning, verification, and credential reveal run without asking (only deleting an account still asks)"
            : "Every test-account action asks again",
        );
      })
      .catch((e) => {
        setAccountAutoApprove(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  const toggleBrowserAutoApprove = (v: boolean) => {
    setBrowserAutoApprove(v); // optimistic
    api
      .setSettings({ browser_auto_approve: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? "Sensitive Playwright browser actions auto-approved on active task leases"
            : "Sensitive browser actions ask for approval again",
        );
      })
      .catch((e) => {
        setBrowserAutoApprove(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  const saveBrowserPolicy = () => {
    setSavingBrowserPolicy(true);
    api
      .setSettings({
        browser_flow_hosts: browserFlowHosts.trim(),
        browser_collaborator_host: browserCollaboratorHost.trim(),
      })
      .then((s) => {
        apply(s);
        toast.success("Browser flow policy saved");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingBrowserPolicy(false));
  };

  const saveEgressScopeMode = (mode: string) => {
    const prev = egressScopeMode;
    setEgressScopeMode(mode); // optimistic
    setSavingEgressScopeMode(true);
    api
      .setSettings({ egress_scope_mode: mode })
      .then((s) => {
        apply(s);
        toast.success(
          mode === "block"
            ? "Egress scope mode set to block (out-of-scope requests refused)"
            : "Egress scope mode set to warn (out-of-scope requests logged and allowed)",
        );
      })
      .catch((e) => {
        setEgressScopeMode(prev);
        toast.error(`Save failed: ${(e as Error).message}`);
      })
      .finally(() => setSavingEgressScopeMode(false));
  };

  const saveHackeroneUsername = () => {
    setSavingHackeroneUsername(true);
    const trimmed = hackeroneUsername.trim();
    api
      .setSettings({ hackerone_username: trimmed })
      .then((s) => {
        apply(s);
        toast.success(trimmed ? "HackerOne username saved" : "HackerOne username cleared");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingHackeroneUsername(false));
  };

  const saveReconKey = (providerLabel: string, writeKey: ReconKeyWriteField, value: string) => {
    const trimmed = value.trim();
    setSavingReconKey(writeKey);
    const patch: SettingsPatch = { [writeKey]: trimmed };
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        setReconKeyInputs((prev) => ({ ...prev, [writeKey]: "" }));
        toast.success(trimmed ? `${providerLabel} API key saved` : `${providerLabel} API key cleared`);
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingReconKey(null));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Agent traffic auto-binding enabled" : "Agent traffic auto-binding disabled");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? "noa context compaction enabled (applies to later runs)"
            : "noa context compaction disabled (back to built-in compaction)",
        );
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("Web search settings saved");
      })
      .catch((e) => {
        toast.error("Save failed: " + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("Brave API key saved");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("Tavily API key saved");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "Egress proxy saved" : "Egress proxy cleared (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "Global proxy saved" : "Global proxy cleared (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`Search test passed · ${r.backend} returned ${r.count} results`);
        else toast.error("Search test failed: " + (r.error || "unknown error"));
      })
      .catch((e) => toast.error("Search test failed: " + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader
        size="compact"
        eyebrow="System / Settings"
        title="System settings"
        accent="console"
        description="Runtime switches for this hunter instance"
      />

      {/* Columns rather than grid: the web search card is several times taller than the rest and
          changes height with the selected backend (the brave/tavily key inputs render
          conditionally). A grid would stretch every row to the tallest card and leave big empty
          gaps, while columns balance by content height. Spacing comes from mb, not gap: in a
          multi-column layout column-gap only covers columns, so children own their row spacing. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Traffic capture
            </CardTitle>
            <CardDescription>
              When on, all agent HTTP traffic is recorded in full through the recording proxy, and agents get the
              traffic_search / traffic_get tools and proxy config injected (the prompt mentions the proxy).
              <br />
              Off by default, nothing is recorded: agents get
              <b>no</b> proxy config or traffic tools, and the prompt <b>omits</b> proxy details. Toggling rebuilds
              agents immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture
                ? "On · recording traffic and injecting the proxy"
                : "Off · not recording or injecting the proxy"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent traffic auto-binding
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              Off by default. When on, the report agent triggered by a new finding checks existing HTTP
              requests/responses and links the matching traffic before writing the report.
              <b>Reading packets and the extra tool calls increase token usage.</b>
              <br />
              Over plain TCP, without capture, or with no matching traffic it still reports normally. This switch does
              not affect traffic capture, manual binding or viewing saved evidence. It applies to the next agent turn;
              once off, new automatic bindings are rejected immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "On · increases token usage" : "Off · manual binding still works"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Global proxy
            </CardTitle>
            <CardDescription>
              All agents' <b>target traffic</b> egresses through this proxy (hides the source IP / pivots). Supports{" "}
              <b>http / https / socks5</b>, optionally with <code>user:pass</code> auth. Empty = direct.
              <br />
              With <b>traffic capture</b> on it sits <b>upstream</b> of the recording proxy (traffic is still recorded
              in full, then egresses through it); with capture off it is injected into the agent's bash / WebFetch
              egress. Independent of the web search proxy and the LLM proxy.
              <br />
              <b>Note</b>: with capture <b>off</b>, socks5 depends on each CLI tool honoring <code>ALL_PROXY</code>{" "}
              (curl works, some tools ignore it). If you mainly use socks5, turn traffic capture on - that path dials
              through the MITM itself, so tools need no support and it works reliably.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              Proxy URL
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 or http://host:port (empty = direct)"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                Save
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim()
                ? "Set · all target traffic egresses through this proxy"
                : "Not set · target traffic connects directly"}
            </p>
          </CardContent>
        </Card>

        <H1GatewaysCard />
        <MailboxesCard />
        <SMSCard />
        <VSPhoneAuthCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Out-of-band collaborator
            </CardTitle>
            <CardDescription id="oob-description">
              A blind SSRF, XXE, command injection or template injection cannot be proven from the response: the proof
              is that the target called back. Agents mint a token with <code>oob_create</code>, embed the URL in the
              payload, and read the hit with <code>oob_hits</code>. A blind-class finding is <b>quarantined</b> until a
              callback is recorded against its token.
              <br />
              The <b>public URL</b> must be reachable from the internet (through the reverse proxy or a tunnel); without
              it tokens can be minted but no payload can call home. Tokens are 16 random bytes: an unknown token is
              answered exactly like a missing path, and a hit is always filed against the task that minted it.
              <br />
              The <b>DNS listener</b> is optional and catches payloads that resolve a name but cannot open HTTP (UNC
              paths, JNDI, external DTDs). It binds the given address and answers <b>A 127.0.0.1</b> for live tokens;
              point the callback zone&rsquo;s NS record at this host. Port 53 is commonly taken on a host by
              systemd-resolved, so leave it empty unless you have published it.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="oob-public-url" className="text-xs">
                Public callback URL
              </Label>
              <Input
                id="oob-public-url"
                placeholder="https://collab.example.com"
                value={oobPublicURL}
                disabled={!loaded || savingOob}
                aria-describedby="oob-description"
                onChange={(e) => setOobPublicURL(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                {oob?.public_url ? (
                  <>
                    Embedded as <code>{oob.public_url}/oob/&lt;token&gt;</code>.
                  </>
                ) : (
                  "Not configured: agents are told to report blind classes honestly instead of inventing a URL."
                )}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="oob-dns-addr" className="text-xs">
                DNS listen address <span className="text-muted-foreground">(empty = off)</span>
              </Label>
              <Input
                id="oob-dns-addr"
                placeholder=":53"
                value={oobDNSAddr}
                disabled={!loaded || savingOob}
                onChange={(e) => setOobDNSAddr(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                {oob?.dns?.enabled ? (
                  <>
                    Listening on <code>{oob.dns.addr}</code>
                    {oob.dns.zone ? (
                      <>
                        {" "}
                        · zone <code>{oob.dns.zone}</code> · payload name <code>{oob.dns.name_hint}</code>
                      </>
                    ) : null}
                    {oob.dns.ready ? null : " · add a public URL so payloads know the zone"}
                  </>
                ) : (
                  "Disabled. A DNS payload needs both a listener and a public URL."
                )}
              </p>
            </div>
            <div className="flex justify-end">
              <Button size="sm" onClick={saveOobSettings} disabled={!loaded || savingOob}>
                {savingOob ? "Saving" : "Save"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Operating constraint injection
            </CardTitle>
            <CardDescription>
              When on, each task's <b>operating constraints</b> (the allow/deny entries kept under Operating constraints
              in the task overview) are appended to the matching agent's system prompt to bound the exploration (e.g.
              "only the current port", "no brute force").
              <br />
              You can inject into the <b>planner</b> and the <b>worker</b> separately ; both are on by default. Changes
              apply immediately (read on the next turn), no agent rebuild needed. Once off, that agent no longer sees
              the constraints.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                Inject into planner{injectPlanner ? " · on" : " · off"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                Inject into worker{injectWorker ? " · on" : " · off"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" />
              Test-account provisioning approval
            </CardTitle>
            <CardDescription id="account-auto-approve-description">
              <b>obsidra_test_account</b> creates logins on the target and keeps their verification mail. Registering,
              importing, verifying, checking mail, and revealing credentials (<code>get</code> with{" "}
              <code>reveal=true</code>) normally wait for your approval on every call; with this on, an unattended task
              may run those inside the task&apos;s declared scope without stopping (off-scope hosts are still refused).
              <br />
              <b>Only deleting an account still prompts for approval.</b> The switch is read on every call, so it
              applies immediately, and every auto-allowed action is written to the approval history.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="account-auto-approve" className="text-sm font-normal text-muted-foreground">
              {accountAutoApprove
                ? "On · provisioning, verification & credential reveal run without asking"
                : "Off · every account action asks"}
            </Label>
            <Switch
              id="account-auto-approve"
              aria-describedby="account-auto-approve-description"
              checked={accountAutoApprove}
              disabled={!loaded}
              onCheckedChange={toggleAccountAutoApprove}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <GlobeIcon className="size-4" />
              Browser policy
            </CardTitle>
            <CardDescription id="browser-policy-description">
              Controls unattended Playwright browser actions and global redirect allowlists. When <b>auto-approve</b> is
              on, sensitive browser actions (form fill, script evaluation, typing) run without stopping for manual
              approval on held task leases.
              <br />
              <b>Flow hosts</b> (comma-separated bare hostnames, e.g. SSO providers) and the <b>collaborator host</b>{" "}
              allow redirects to be followed and observed without promoting those hosts into task scope.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="browser-auto-approve" className="text-sm font-normal text-muted-foreground">
                {browserAutoApprove
                  ? "On · sensitive browser actions run without asking"
                  : "Off · sensitive browser actions ask for approval"}
              </Label>
              <Switch
                id="browser-auto-approve"
                aria-describedby="browser-policy-description"
                checked={browserAutoApprove}
                disabled={!loaded}
                onCheckedChange={toggleBrowserAutoApprove}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="browser-flow-hosts" className="text-xs">
                Browser flow hosts <span className="text-muted-foreground">(comma-separated bare hostnames)</span>
              </Label>
              <Input
                id="browser-flow-hosts"
                autoComplete="off"
                placeholder="accounts.google.com, login.microsoftonline.com"
                value={browserFlowHosts}
                disabled={!loaded || savingBrowserPolicy}
                onChange={(e) => setBrowserFlowHosts(e.target.value)}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="browser-collaborator-host" className="text-xs">
                Browser collaborator host <span className="text-muted-foreground">(single bare hostname)</span>
              </Label>
              <Input
                id="browser-collaborator-host"
                autoComplete="off"
                placeholder="collab.example.com"
                value={browserCollaboratorHost}
                disabled={!loaded || savingBrowserPolicy}
                onChange={(e) => setBrowserCollaboratorHost(e.target.value)}
              />
            </div>

            <div className="flex justify-end">
              <Button size="sm" onClick={saveBrowserPolicy} disabled={!loaded || savingBrowserPolicy}>
                {savingBrowserPolicy ? "Saving..." : "Save"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4" />
              Program &amp; egress policy
            </CardTitle>
            <CardDescription>
              Controls how out-of-scope egress requests are handled and sets the default <b>HackerOne username</b>{" "}
              appended to program User-Agent headers when required by a bounty policy.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="egress-scope-mode" className="text-sm font-normal text-muted-foreground">
                Egress scope mode
              </Label>
              <Select
                value={egressScopeMode}
                disabled={!loaded || savingEgressScopeMode}
                onValueChange={saveEgressScopeMode}
              >
                <SelectTrigger id="egress-scope-mode" className="w-56 shrink-0">
                  <SelectValue placeholder="Select mode" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="warn">Warn (log &amp; allow · default)</SelectItem>
                  <SelectItem value="block">Block (refuse out-of-scope)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="hackerone-username" className="text-xs">
                HackerOne username <span className="text-muted-foreground">(optional)</span>
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="hackerone-username"
                  autoComplete="off"
                  placeholder="your_h1_handle"
                  value={hackeroneUsername}
                  disabled={!loaded || savingHackeroneUsername}
                  onChange={(e) => setHackeroneUsername(e.target.value)}
                />
                <Button type="button" onClick={saveHackeroneUsername} disabled={!loaded || savingHackeroneUsername}>
                  Save
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">
                Used when a bounty program&apos;s policy mandates a custom <code>User-Agent</code> researcher suffix.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadarIcon className="size-4" />
              Recon &amp; service intel API keys
            </CardTitle>
            <CardDescription>
              External passive intelligence keys consumed by the <code>service_intel</code> host tool. Keys are{" "}
              <b>write-only</b> and never returned to the browser; leaving an input empty preserves the stored value,
              and Clear removes it.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3.5">
            {RECON_KEY_PROVIDERS.map((provider) => {
              const isConfigured = reconKeySet[provider.readKey];
              const inputVal = reconKeyInputs[provider.writeKey];
              const isSaving = savingReconKey === provider.writeKey;
              return (
                <div key={provider.id} className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <Label htmlFor={`recon-key-${provider.id}`} className="text-xs font-medium">
                      {provider.label}
                    </Label>
                    {isConfigured && (
                      <Badge
                        variant="outline"
                        className="border-emerald-400/40 bg-emerald-500/12 text-[10px] text-emerald-600 shadow-[0_0_12px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300"
                      >
                        Configured
                      </Badge>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <Input
                      id={`recon-key-${provider.id}`}
                      type="password"
                      autoComplete="off"
                      placeholder={isConfigured ? "Configured (leave empty to keep)" : provider.placeholder}
                      value={inputVal}
                      disabled={!loaded || isSaving}
                      onChange={(e) =>
                        setReconKeyInputs((prev) => ({
                          ...prev,
                          [provider.writeKey]: e.target.value,
                        }))
                      }
                    />
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => saveReconKey(provider.label, provider.writeKey, inputVal)}
                      disabled={!loaded || isSaving || inputVal.trim() === ""}
                    >
                      Save
                    </Button>
                    {isConfigured && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => saveReconKey(provider.label, provider.writeKey, "")}
                        disabled={!loaded || isSaving}
                      >
                        Clear
                      </Button>
                    )}
                  </div>
                  {provider.hint && <p className="text-muted-foreground text-[11px]">{provider.hint}</p>}
                </div>
              );
            })}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              Experimental
            </CardTitle>
            <CardDescription>
              Mechanisms still being validated, off by default. They can change agent behavior or affect stability;
              enable them once you understand the impact.
              <br />
              <b>noa context compaction</b>: the model compacts long conversation history itself (SDK 0.4.0). With it
              on, the four agent types on the platform (<b>planner / worker / main agent / chat</b>) hand context to noa
              instead of the built-in compaction, and compacted originals are archived in the task working directory for
              later review. Changes apply immediately (to runs started afterwards), no agent rebuild needed; switching
              off restores the built-in compaction at once.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa context compaction{noaCompaction ? " · on" : " · off"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              Web search
            </CardTitle>
            <CardDescription>
              This is web search's <b>master switch and source config</b>. Only with it on can you enable
              <b>web_search</b> in <b>each agent's config</b> (returns titles/links/snippets only, no page fetch;
              WebFetch does the fetching). Web search does <b>not</b> go through the recording proxy and is independent
              of traffic capture.
              <br />
              Sources: <b>DuckDuckGo (ddgs)</b> (no key), <b>Brave (free tier)</b> (needs a Brave API key),{" "}
              <b>Tavily</b> (needs a Tavily API key) or <b>DeepSeek</b> (reuses the current LLM config). With the master
              switch off, no agent can use web search.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "Master switch on · enable it per agent config" : "Off · agents cannot enable web search"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">Search source</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="Select a source" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo (ddgs · free, no key)</SelectItem>
                    <SelectItem value="brave-free">Brave (free tier · needs key)</SelectItem>
                    <SelectItem value="tavily">Tavily (needs key)</SelectItem>
                    <SelectItem value="deepseek">DeepSeek (official)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek built-in web search</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  This source reuses the <b>currently active LLM config</b>, so it works{" "}
                  <b>only with official DeepSeek models</b>, and that config <b>must use the anthropic protocol</b>-
                  DeepSeek's OpenAI-protocol endpoint has no server-side search. This source may stop working after an
                  LLM config switch.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Unlike other sources, the search runs <b>on DeepSeek's servers</b>: each search costs an extra model
                  call (token cost), the request does <b>not</b> use the egress proxy above and is <b>not</b> recorded
                  as traffic; results carry <b>titles and links only</b>
                  (no snippets), so use WebFetch when you need the page itself.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  The system does not enforce those conditions; use the Test search button below to confirm it works.
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && (
                    <span className="ml-2 text-xs font-medium text-emerald-500 [text-shadow:0_0_10px_rgb(0_255_163/0.5)] dark:text-emerald-300">
                      Set
                    </span>
                  )}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "Set (leave empty to keep)" : "Enter Brave API key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500 [text-shadow:0_0_10px_rgb(255_154_61/0.4)]">
                    Brave is selected but no key is set yet - web search stays off until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && (
                    <span className="ml-2 text-xs font-medium text-emerald-500 [text-shadow:0_0_10px_rgb(0_255_163/0.5)] dark:text-emerald-300">
                      Set
                    </span>
                  )}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "Set (leave empty to keep)" : "Enter Tavily API key (tvly-...)"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500 [text-shadow:0_0_10px_rgb(255_154_61/0.4)]">
                    Tavily is selected but no key is set yet - web search stays off until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">Sign up and get an API key at https://tavily.com.</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  Egress proxy (optional)
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port or socks5://host:port (empty = direct)"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    Save
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  Separate egress proxy used only to reach the search endpoint (VPN/SOCKS and similar). Independent of
                  the recording MITM proxy; used when the network is otherwise unreachable.
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  Run one real search for "test" with the current config (source + proxy + key) to check it works.
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "Testing..." : "Test search"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Custom scripts · Python interpreter
            </CardTitle>
            <CardDescription>
              Custom <b>script</b> tools use it to run Python. It is detected at startup (python3 first); you can
              hard-code a venv or a specific version's absolute path here, and empty means detect at run time.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3 (empty = auto-detect)"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                Detect again
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              Work concurrency · work agents
            </CardTitle>
            <CardDescription>
              How many work agents run concurrently per task (default 3). Higher means more parallel probing and higher
              cost. Changes apply <b>to tasks started afterwards</b>; running tasks are unaffected.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              Chat send key
            </CardTitle>
            <CardDescription>
              The chat page and the task detail main-agent box share this setting; it applies immediately, no save
              needed.
              <br />
              This preference lives <b>in this browser only</b> and is not synced to the account; switching browsers or
              clearing site data resets it.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              Send with
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
