"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError } from "@/lib/api/client";
import * as mfaApi from "@/lib/api/mfa";
import { disableMfaSchema, totpCodeSchema } from "@/lib/validation/mfa.schema";
import { useAuth } from "@/providers/auth-provider";

const STATUS_KEY = ["mfa", "status"] as const;

function errorMessage(err: unknown, fallback: string) {
  return err instanceof ApiError ? err.message : fallback;
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  async function copy() {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      toast.success("Recovery codes copied");
    } catch {
      toast.error("Could not copy; select the codes and copy them manually");
    }
  }
  return (
    <div className="space-y-3">
      <p className="text-sm">
        Save these recovery codes somewhere safe. Each works once if you lose your authenticator, and
        they will not be shown again.
      </p>
      <ul className="grid grid-cols-2 gap-1 rounded-sm border border-hairline p-3 font-mono text-[12px]">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="flex gap-2">
        <Button type="button" variant="outline" onClick={copy}>
          Copy codes
        </Button>
        <Button type="button" onClick={onDone}>
          I have saved them
        </Button>
      </div>
    </div>
  );
}

export default function SecurityPage() {
  const { user, refreshUser } = useAuth();
  const queryClient = useQueryClient();
  const { data: status } = useQuery({ queryKey: STATUS_KEY, queryFn: mfaApi.getMfaStatus });

  const [enrollment, setEnrollment] = useState<mfaApi.MfaEnrollment | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [password, setPassword] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [regenCode, setRegenCode] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  async function afterChange() {
    await queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    await refreshUser().catch(() => undefined);
  }

  const enroll = useMutation({
    mutationFn: mfaApi.enrollMfa,
    onSuccess: (data) => {
      setEnrollment(data);
      setFormError(null);
    },
    onError: (err) => toast.error(errorMessage(err, "Could not start enrolment")),
  });

  const activate = useMutation({
    mutationFn: (value: string) => mfaApi.activateMfa(value),
    onSuccess: async (data) => {
      setCodes(data.recovery_codes);
      setEnrollment(null);
      setCode("");
      setFormError(null);
      await afterChange();
    },
    onError: (err) => setFormError(errorMessage(err, "Could not verify the code")),
  });

  const disable = useMutation({
    mutationFn: (v: { password: string; code: string }) => mfaApi.disableMfa(v.password, { code: v.code }),
    onSuccess: async () => {
      setPassword("");
      setDisableCode("");
      setFormError(null);
      toast.success("MFA disabled");
      await afterChange();
    },
    onError: (err) => setFormError(errorMessage(err, "Could not disable MFA")),
  });

  const regenerate = useMutation({
    mutationFn: (value: string) => mfaApi.regenerateRecoveryCodes(value),
    onSuccess: async (data) => {
      setCodes(data.recovery_codes);
      setRegenCode("");
      setFormError(null);
      await afterChange();
    },
    onError: (err) => setFormError(errorMessage(err, "Could not regenerate codes")),
  });

  if (!user) return null;
  const enabled = status?.enabled ?? false;

  function submitActivate() {
    const parsed = totpCodeSchema.safeParse(code);
    if (!parsed.success) return setFormError(parsed.error.issues[0].message);
    activate.mutate(parsed.data);
  }

  function submitDisable() {
    const parsed = disableMfaSchema.safeParse({ password, code: disableCode });
    if (!parsed.success) return setFormError(parsed.error.issues[0].message);
    disable.mutate({ password: parsed.data.password, code: parsed.data.code });
  }

  function submitRegenerate() {
    const parsed = totpCodeSchema.safeParse(regenCode);
    if (!parsed.success) return setFormError(parsed.error.issues[0].message);
    regenerate.mutate(parsed.data);
  }

  return (
    <div className="max-w-md space-y-6">
      <div>
        <h2 className="text-lg font-semibold">Security</h2>
        <p className="text-sm text-muted-foreground">
          Two-step sign-in with an authenticator app. It protects portal sign-in only.
        </p>
      </div>

      {status?.enrollment_required && !enabled && (
        <p role="status" className="font-mono text-[11px] text-severity-medium">
          This workspace asks admins to enable MFA. Set it up below.
        </p>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            Authenticator app
            <Badge variant={enabled ? "default" : "outline"}>{enabled ? "On" : "Off"}</Badge>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {formError && (
            <p role="alert" className="font-mono text-[11px] text-destructive">
              {formError}
            </p>
          )}

          {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />}

          {!codes && !enabled && !enrollment && (
            <Button type="button" onClick={() => enroll.mutate()} disabled={enroll.isPending}>
              {enroll.isPending ? "Starting…" : "Set up MFA"}
            </Button>
          )}

          {!codes && !enabled && enrollment && (
            <div className="space-y-3">
              <p className="text-sm">
                Add this account to your authenticator app by entering the key below (or open the
                setup link on a device that has the app), then enter the 6-digit code it shows.
              </p>
              <div className="space-y-1">
                <Label className="legend text-muted-foreground">Setup key</Label>
                <p className="break-all rounded-sm border border-hairline p-2 font-mono text-[12px]">
                  {enrollment.secret}
                </p>
              </div>
              <div className="space-y-1">
                <Label className="legend text-muted-foreground">Setup link</Label>
                <p className="break-all rounded-sm border border-hairline p-2 font-mono text-[11px] text-muted-foreground">
                  {enrollment.otpauth_uri}
                </p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="mfa-code" className="legend text-muted-foreground">
                  6-digit code
                </Label>
                <Input
                  id="mfa-code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={7}
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                />
              </div>
              <Button type="button" onClick={submitActivate} disabled={activate.isPending}>
                {activate.isPending ? "Verifying…" : "Turn on MFA"}
              </Button>
            </div>
          )}

          {!codes && enabled && (
            <div className="space-y-6">
              <p className="text-sm text-muted-foreground">
                {status?.recovery_codes_remaining ?? 0} recovery code
                {(status?.recovery_codes_remaining ?? 0) === 1 ? "" : "s"} left.
              </p>

              <div className="space-y-2">
                <Label htmlFor="regen-code" className="legend text-muted-foreground">
                  New recovery codes (enter a current 6-digit code)
                </Label>
                <Input
                  id="regen-code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={7}
                  value={regenCode}
                  onChange={(e) => setRegenCode(e.target.value)}
                />
                <Button type="button" variant="outline" onClick={submitRegenerate} disabled={regenerate.isPending}>
                  Regenerate recovery codes
                </Button>
              </div>

              <div className="space-y-2 border-t border-hairline pt-4">
                <Label htmlFor="disable-password" className="legend text-muted-foreground">
                  Turn off MFA (password and a current 6-digit code)
                </Label>
                <Input
                  id="disable-password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <Input
                  aria-label="6-digit code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={7}
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                />
                <Button type="button" variant="destructive" onClick={submitDisable} disabled={disable.isPending}>
                  Turn off MFA
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <p className="text-xs text-muted-foreground">
        Lost your device and recovery codes? A portal admin can reset your MFA from the Users page.
      </p>
    </div>
  );
}
