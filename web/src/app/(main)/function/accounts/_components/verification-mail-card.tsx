"use client";

import * as React from "react";

import { Loader2Icon, MailIcon, PlugZapIcon, SaveIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { MailProvider, MailSettingSource, MailSettings, MailSettingsPatch } from "@/lib/types";

const SOURCE_LABEL: Record<MailSettingSource, string> = {
  db: "saved",
  env: "env",
  file: "env file",
  default: "default",
};

const SOURCE_TITLE: Record<MailSettingSource, string> = {
  db: "Set in this page (the database override wins)",
  env: "Inherited from the process environment",
  file: "Read from the legacy env file; this page never writes it",
  default: "The built-in default, no layer configured it",
};

/** Which layer supplied one effective value. Hidden on narrow screens to keep the form readable. */
function SourceBadge({ source }: { source?: MailSettingSource }) {
  if (!source) return null;
  return (
    <Badge
      variant="outline"
      className="hidden h-4 px-1 font-mono font-normal text-[9px] text-muted-foreground sm:inline-flex"
      title={SOURCE_TITLE[source]}
    >
      {SOURCE_LABEL[source]}
    </Badge>
  );
}

function FieldHeader({ htmlFor, label, source }: { htmlFor: string; label: string; source?: MailSettingSource }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <Label htmlFor={htmlFor}>{label}</Label>
      <SourceBadge source={source} />
    </div>
  );
}

/**
 * Verification mail for accounts an agent creates: how it reads the mailbox that
 * receives the confirmation link. The effective config layers DB (here) over the
 * environment over the legacy env file; the legacy file is only read, never written.
 */
export function VerificationMailCard() {
  const [settings, setSettings] = React.useState<MailSettings | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [provider, setProvider] = React.useState<MailProvider>("manual");
  const [mailtmBase, setMailtmBase] = React.useState("");
  const [mailtmDomain, setMailtmDomain] = React.useState("");
  const [researcherAlias, setResearcherAlias] = React.useState(""); // base address derived aliases are built from
  const [researcherAliasBugcrowd, setResearcherAliasBugcrowd] = React.useState(""); // Bugcrowd forward-bot base
  const [imapHost, setImapHost] = React.useState("");
  const [imapPort, setImapPort] = React.useState("993");
  const [imapUser, setImapUser] = React.useState("");
  const [imapTLS, setImapTLS] = React.useState(true);
  // Write-only: the stored password is never sent to the browser, so this always starts empty.
  const [password, setPassword] = React.useState("");

  const apply = React.useCallback((next: MailSettings) => {
    setSettings(next);
    setProvider(next.provider);
    setMailtmBase(next.mailtm_base);
    setMailtmDomain(next.mailtm_domain);
    setResearcherAlias(next.researcher_alias ?? "");
    setResearcherAliasBugcrowd(next.researcher_alias_bugcrowd ?? "");
    setImapHost(next.imap_host);
    setImapPort(String(next.imap_port || 993));
    setImapUser(next.imap_user);
    setImapTLS(next.imap_tls);
    setPassword("");
    setLoadError("");
  }, []);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .mailSettings()
      .then(apply)
      .catch((cause: unknown) => setLoadError((cause as Error).message))
      .finally(() => setLoading(false));
  }, [apply]);

  React.useEffect(() => {
    load();
  }, [load]);

  // The visible fields, plus the password only when the operator typed a new one.
  const patch = React.useCallback((): MailSettingsPatch => {
    const body: MailSettingsPatch = {
      provider,
      mailtm_base: mailtmBase.trim(),
      mailtm_domain: mailtmDomain.trim(),
      imap_host: imapHost.trim(),
      imap_port: Number(imapPort) || 993,
      imap_user: imapUser.trim(),
      imap_tls: imapTLS,
      researcher_alias: researcherAlias.trim(),
      researcher_alias_bugcrowd: researcherAliasBugcrowd.trim(),
    };
    if (password) body.imap_password = password;
    return body;
  }, [
    provider,
    mailtmBase,
    mailtmDomain,
    imapHost,
    imapPort,
    imapUser,
    imapTLS,
    password,
    researcherAlias,
    researcherAliasBugcrowd,
  ]);

  async function save() {
    setSaving(true);
    try {
      apply(await api.saveMailSettings(patch()));
      toast.success("Verification-mail settings saved");
    } catch (cause) {
      toast.error(`Could not save the mail settings: ${(cause as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function test() {
    setTesting(true);
    try {
      const result = await api.testMailSettings(patch());
      toast.success(`${result.provider}: ${result.detail}`);
    } catch (cause) {
      toast.error(`Mail test failed: ${(cause as Error).message}`);
    } finally {
      setTesting(false);
    }
  }

  const gmailPreset = () => {
    setProvider("imap");
    setImapHost("imap.gmail.com");
    setImapPort("993");
    setImapTLS(true);
    setPassword("");
    toast.info("Gmail preset filled — enter the app password, then Save");
  };

  const busy = loading || saving || testing;
  const sources = settings?.sources;

  let body: React.ReactNode;
  if (loading && !settings) {
    body = (
      <div className="space-y-2">
        {[0, 1, 2].map((row) => (
          <Skeleton key={row} className="h-9 w-full" />
        ))}
      </div>
    );
  } else if (loadError && !settings) {
    body = (
      <div className="flex flex-col items-start gap-2">
        <p className="text-destructive text-sm">Could not load the mail settings: {loadError}</p>
        <Button size="sm" variant="outline" onClick={load}>
          Retry
        </Button>
      </div>
    );
  } else {
    body = (
      <div className="flex flex-col gap-4">
        {settings?.warning && (
          <p className="flex items-start gap-2 rounded-lg border border-amber-400/50 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 shadow-[0_0_18px_-6px_rgb(255_154_61/0.5)] dark:text-amber-300">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
            <span>{settings.warning}</span>
          </p>
        )}

        <div className="grid gap-1.5">
          <FieldHeader htmlFor="mail-provider" label="Provider" source={sources?.provider} />
          <Select value={provider} onValueChange={(value) => setProvider(value as MailProvider)}>
            <SelectTrigger id="mail-provider" className="w-full sm:w-64">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="manual">Manual (no mailbox)</SelectItem>
              <SelectItem value="mailtm">mail.tm (disposable inbox)</SelectItem>
              <SelectItem value="imap">IMAP (researcher alias backend)</SelectItem>
            </SelectContent>
          </Select>
          <p className="text-muted-foreground text-xs">
            This is the default provider for tasks that did not opt in; mail.tm is the normal choice. IMAP describes the
            mailbox the researcher-alias addresses arrive in. Accounts use it when their task opted in, or when the
            agent opts a single account in at registration because the program asks for the researcher identity.
          </p>
        </div>

        <div className="grid gap-1.5">
          <FieldHeader htmlFor="researcher-alias" label="Researcher alias base" source={sources?.researcher_alias} />
          <Input
            id="researcher-alias"
            value={researcherAlias}
            onChange={(event) => setResearcherAlias(event.target.value)}
            placeholder="bugdotexe@wearehackerone.com"
            className="font-mono"
          />
          <p className="text-muted-foreground text-xs">
            Only tasks created with the researcher-alias identity use this. Each account&apos;s address is derived from
            it with the task id, role and index, so accounts never share one address. Leave empty to keep the alias
            unusable; an untagged address is required.
          </p>
        </div>

        <div className="grid gap-1.5">
          <FieldHeader
            htmlFor="researcher-alias-bugcrowd"
            label="Bugcrowd alias base"
            source={sources?.researcher_alias_bugcrowd}
          />
          <Input
            id="researcher-alias-bugcrowd"
            value={researcherAliasBugcrowd}
            onChange={(event) => setResearcherAliasBugcrowd(event.target.value)}
            placeholder="bugdotexe@bugcrowdninja.com"
            className="font-mono"
          />
          <p className="text-muted-foreground text-xs">
            The Bugcrowd forward bot rewrites the recipient, so mail to these addresses is matched on the subject
            instead of the To: field. Leave empty until a Bugcrowd program actually asks for the alias.
          </p>
        </div>

        {provider === "mailtm" && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <FieldHeader htmlFor="mailtm-base" label="mail.tm API base" source={sources?.mailtm_base} />
              <Input
                id="mailtm-base"
                value={mailtmBase}
                onChange={(event) => setMailtmBase(event.target.value)}
                placeholder="https://api.mail.tm"
                className="font-mono"
              />
            </div>
            <div className="grid gap-1.5">
              <FieldHeader htmlFor="mailtm-domain" label="mail.tm domain" source={sources?.mailtm_domain} />
              <Input
                id="mailtm-domain"
                value={mailtmDomain}
                onChange={(event) => setMailtmDomain(event.target.value)}
                placeholder="(empty = the API picks one)"
                className="font-mono"
              />
            </div>
          </div>
        )}

        {provider === "imap" && (
          <>
            <p className="max-w-xl text-muted-foreground text-xs">
              Gmail requires 2FA and an app password; basic-auth IMAP no longer works. The preset fills the host, port
              and TLS and leaves the password empty.
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <FieldHeader htmlFor="imap-host" label="IMAP host" source={sources?.imap_host} />
                <Input
                  id="imap-host"
                  value={imapHost}
                  onChange={(event) => setImapHost(event.target.value)}
                  placeholder="imap.gmail.com"
                  className="font-mono"
                />
              </div>
              <div className="grid gap-1.5">
                <FieldHeader htmlFor="imap-port" label="IMAP port" source={sources?.imap_port} />
                <Input
                  id="imap-port"
                  inputMode="numeric"
                  value={imapPort}
                  onChange={(event) => setImapPort(event.target.value)}
                  placeholder="993"
                  className="font-mono"
                />
              </div>
            </div>
            <div className="grid gap-1.5">
              <FieldHeader htmlFor="imap-user" label="IMAP user" source={sources?.imap_user} />
              <Input
                id="imap-user"
                autoComplete="username"
                value={imapUser}
                onChange={(event) => setImapUser(event.target.value)}
                placeholder="you@gmail.com"
                className="font-mono"
              />
            </div>
            <div className="grid gap-1.5">
              <FieldHeader htmlFor="imap-password" label="IMAP password" source={sources?.imap_password} />
              <Input
                id="imap-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder={settings?.has_password ? "stored — leave empty to keep it" : "app password"}
              />
              <p className="text-[11px] text-muted-foreground">
                A stored password is never sent back to the browser. Leave this empty unless you are replacing it.
              </p>
            </div>
            <div className="flex items-center justify-between gap-4">
              <div>
                <Label htmlFor="imap-tls" className="font-normal text-sm">
                  TLS
                </Label>
                <p className="text-[11px] text-muted-foreground">
                  On for Gmail (993). Turn it off only for a local plaintext server.
                </p>
              </div>
              <Switch id="imap-tls" checked={imapTLS} onCheckedChange={setImapTLS} />
            </div>
          </>
        )}

        <div className="flex flex-wrap items-center gap-2 border-t pt-4">
          <Button size="sm" onClick={() => void save()} disabled={busy}>
            {saving ? <Loader2Icon className="animate-spin" aria-hidden="true" /> : <SaveIcon aria-hidden="true" />}
            Save
          </Button>
          <Button size="sm" variant="outline" onClick={() => void test()} disabled={busy}>
            {testing ? <Loader2Icon className="animate-spin" aria-hidden="true" /> : <PlugZapIcon aria-hidden="true" />}
            Test
          </Button>
          {settings?.has_password && (
            <Badge variant="outline" className="font-normal">
              password stored
            </Badge>
          )}
        </div>
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <MailIcon className="size-4 text-muted-foreground" aria-hidden="true" />
          Verification mail
        </CardTitle>
        <CardDescription>
          How agents read the mailbox that receives an account&apos;s confirmation link. Saved values apply immediately
          and win over the environment and the legacy env file, which is never rewritten.
        </CardDescription>
        <CardAction>
          <Button size="xs" variant="outline" onClick={gmailPreset} disabled={busy}>
            Gmail preset
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}
