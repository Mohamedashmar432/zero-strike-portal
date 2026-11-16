"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { Clock, OctagonAlert } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, NetworkError } from "@/lib/api/client";
import { safeNextPath } from "@/lib/safe-redirect";
import { loginSchema, type LoginInput } from "@/lib/validation/auth.schema";
import { recoveryCodeSchema, totpCodeSchema } from "@/lib/validation/mfa.schema";
import { useAuth } from "@/providers/auth-provider";

function LoginForm() {
  const params = useSearchParams();
  const next = safeNextPath(params.get("next"));
  // Set by apiFetch when a request came back 401 after the refresh failed (lib/api/client.ts).
  const expired = params.get("expired") === "1";
  const { login, completeMfa, isAuthenticating, user, isRestoringSession } = useAuth();
  const router = useRouter();
  // One session per browser: a tab that opens /login while signed in goes back to the app rather
  // than offering a second, parallel sign-in. Signing in as someone else means signing out first.
  useEffect(() => {
    if (!isRestoringSession && !isAuthenticating && user) router.replace(next ?? "/dashboard");
  }, [user, isRestoringSession, isAuthenticating, next, router]);
  // A toast is dismissable and easy to miss — a failed sign-in needs feedback
  // that stays on screen next to the form until you act on it.
  const [formError, setFormError] = useState<string | null>(null);
  const [awaitingApproval, setAwaitingApproval] = useState(false);
  // Set once the password was accepted but a second factor is still needed (no session exists yet).
  const [mfa, setMfa] = useState<{ token: string; remember: boolean } | null>(null);
  const [useRecovery, setUseRecovery] = useState(false);
  const [factor, setFactor] = useState("");
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginInput>({ resolver: zodResolver(loginSchema) });

  async function onSubmit(values: LoginInput) {
    setFormError(null);
    setAwaitingApproval(false);
    try {
      const challenge = await login(values.email, values.password, values.rememberMe ?? false);
      if (challenge) {
        setMfa({ token: challenge.mfaToken, remember: values.rememberMe ?? false });
        return;
      }
      // `next` brings a user back to what sent them here (the OAuth consent page); only a plain
      // same-origin path is honoured, anything else falls back to the dashboard.
      router.push(next ?? "/dashboard");
    } catch (err) {
      // Three genuinely different failures. Collapsing them into "Login failed"
      // sends people hunting for a password problem when the backend is simply
      // not running on the port NEXT_PUBLIC_API_BASE_URL points at.
      const message =
        err instanceof NetworkError
          ? err.message
          : err instanceof ApiError
            ? err.status === 401
              ? "Invalid email or password."
              : err.message
            : "Sign-in failed for an unexpected reason.";
      setFormError(message);
      setAwaitingApproval(err instanceof ApiError && err.status === 403);
      if (!(err instanceof ApiError && err.status === 403)) toast.error(message);
    }
  }

  async function onSubmitFactor(e: React.FormEvent) {
    e.preventDefault();
    if (!mfa) return;
    setFormError(null);
    const parsed = useRecovery
      ? recoveryCodeSchema.safeParse({ recovery_code: factor })
      : totpCodeSchema.safeParse(factor);
    if (!parsed.success) {
      setFormError(parsed.error.issues[0].message);
      return;
    }
    try {
      await completeMfa(
        mfa.token,
        useRecovery ? { recoveryCode: factor.trim() } : { code: totpCodeSchema.parse(factor) },
        mfa.remember,
      );
      router.push(next ?? "/dashboard");
    } catch (err) {
      const expired = err instanceof ApiError && err.status === 401 && /expired/i.test(err.message);
      if (expired) setMfa(null);
      setFormError(
        err instanceof ApiError
          ? expired
            ? "That sign-in expired. Enter your password again."
            : err.message
          : "Verification failed for an unexpected reason.",
      );
    }
  }

  if (mfa) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Verify it is you</CardTitle>
          <CardDescription className="text-[13px]">
            {useRecovery
              ? "Enter one of your recovery codes. Each works once."
              : "Enter the 6-digit code from your authenticator app."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={onSubmitFactor} className="space-y-4">
            {formError && (
              <p role="alert" className="font-mono text-[11px] text-severity-critical">
                {formError}
              </p>
            )}
            <div className="space-y-1.5">
              <Label htmlFor="mfa-factor" className="legend text-muted-foreground">
                {useRecovery ? "Recovery code" : "Code"}
              </Label>
              <Input
                id="mfa-factor"
                autoFocus
                autoComplete="one-time-code"
                inputMode={useRecovery ? "text" : "numeric"}
                value={factor}
                onChange={(e) => setFactor(e.target.value)}
              />
            </div>
            <Button type="submit" size="lg" className="w-full" disabled={isAuthenticating}>
              {isAuthenticating ? "Verifying…" : "Verify"}
            </Button>
            <div className="flex justify-between font-mono text-[11px] text-muted-foreground">
              <button
                type="button"
                className="underline underline-offset-4 hover:text-signal"
                onClick={() => {
                  setUseRecovery((v) => !v);
                  setFactor("");
                  setFormError(null);
                }}
              >
                {useRecovery ? "Use authenticator code" : "Use a recovery code"}
              </button>
              <button
                type="button"
                className="underline underline-offset-4 hover:text-signal"
                onClick={() => {
                  setMfa(null);
                  setFactor("");
                  setFormError(null);
                }}
              >
                Back
              </button>
            </div>
          </form>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Authenticate</CardTitle>
        <CardDescription className="text-[13px]">
          Access your projects, scans and findings.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          {expired && !formError && (
            <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
              <Clock className="size-4 shrink-0" />
              Your session expired. Sign in again to continue where you left off.
            </p>
          )}
          {formError && (
            <div
              role="alert"
              className={
                awaitingApproval
                  ? "flex items-start gap-2 rounded-sm border-l-2 border-severity-medium bg-severity-medium-tint px-2.5 py-2"
                  : "flex items-start gap-2 rounded-sm border-l-2 border-severity-critical bg-severity-critical-tint px-2.5 py-2"
              }
            >
              {awaitingApproval ? (
                <Clock className="mt-px size-3.5 shrink-0 text-severity-medium" aria-hidden="true" />
              ) : (
                <OctagonAlert
                  className="mt-px size-3.5 shrink-0 text-severity-critical"
                  aria-hidden="true"
                />
              )}
              <p
                className={
                  awaitingApproval
                    ? "font-mono text-[11px] leading-relaxed text-severity-medium"
                    : "font-mono text-[11px] leading-relaxed text-severity-critical"
                }
              >
                {formError}
              </p>
            </div>
          )}
          <div className="space-y-1.5">
            <Label htmlFor="email" className="legend text-muted-foreground">
              Email
            </Label>
            <Input id="email" type="email" autoComplete="email" {...register("email")} />
            {errors.email && (
              <p className="font-mono text-[11px] text-destructive">{errors.email.message}</p>
            )}
          </div>
          <div className="space-y-1.5">
            <div className="flex items-baseline justify-between">
              <Label htmlFor="password" className="legend text-muted-foreground">
                Password
              </Label>
              <Link
                href="/forgot-password"
                className="font-mono text-[11px] text-muted-foreground underline-offset-4 transition-colors hover:text-signal hover:underline"
              >
                Forgot?
              </Link>
            </div>
            <Input id="password" type="password" autoComplete="current-password" {...register("password")} />
            {errors.password && (
              <p className="font-mono text-[11px] text-destructive">{errors.password.message}</p>
            )}
          </div>
          <label
            htmlFor="remember-me"
            className="flex cursor-pointer items-center gap-2 font-mono text-[11px] text-muted-foreground"
          >
            <input
              id="remember-me"
              type="checkbox"
              aria-label="Remember me for 7 days"
              className="size-3.5 accent-signal"
              {...register("rememberMe")}
            />
            Remember me for 7 days
          </label>
          <Button type="submit" size="lg" className="w-full" disabled={isAuthenticating}>
            {isAuthenticating ? "Signing in…" : "Sign in"}
          </Button>
        </form>
        <p className="mt-5 border-t border-hairline pt-4 text-center font-mono text-[11px] text-muted-foreground">
          No account?{" "}
          <Link
            href={`/register${next ? `?next=${encodeURIComponent(next)}` : ""}`}
            className="text-foreground underline underline-offset-4 transition-colors hover:text-signal"
          >
            Register
          </Link>
        </p>
      </CardContent>
    </Card>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={null}>
      <LoginForm />
    </Suspense>
  );
}
