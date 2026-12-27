import { AuthAlert, AuthShell } from "@/components/auth-shell";
import { apiGet, apiPost } from "@/utils/api-client";
import { buildAuthPath, navigate, useRouterLocation } from "@/utils/router";
import { SignInIcon } from "@phosphor-icons/react";
import {
  AuthContextDataSchema,
  LoginInputSchema,
  LoginResultDataSchema,
  type AuthContextData,
} from "@shared/schemas/auth";
import { Button, ButtonVariants, Field, FieldLabel, getButtonClasses, Input, Separator } from "@ui/index";
import { useEffect, useState, type MouseEvent, type ReactElement, type SubmitEvent } from "react";
import * as v from "valibot";

interface LoadedAuthContext {
  readonly key: string;
  readonly data: AuthContextData;
}

function resolveQueryError(errorParam: string | null): string | null {
  switch (errorParam) {
    case "github_failed":
      return "GitHub authentication failed. Please try again.";
    case "github_not_configured":
      return "GitHub login is not enabled on this instance.";
    case "google_failed":
      return "Google authentication failed. Please try again.";
    case "google_not_configured":
      return "Google login is not enabled on this instance.";
    case "account_locked":
      return "This account has been locked. Please contact support.";
    case "signups_disabled":
      return "Registrations are currently closed.";
    case "logins_disabled":
      return "Logins are currently disabled.";
    case "account_conflict":
      return "An account with this email already exists. Please sign in with your password or original sign-in method.";
    case "email_not_verified":
      return "Email verification is required before signing in.";
    case "too_many_requests":
      return "Too many attempts in a short period. Please wait a moment and try again.";
    default:
      return null;
  }
}

function resolveQuerySuccess(successParam: string | null): string | null {
  switch (successParam) {
    case "password_reset":
      return "Password reset successful. You can now sign in.";
    case "password_changed":
      return "Password changed successfully. Please sign in again.";
    case "email_verified":
      return "Email verified successfully. You can now sign in.";
    case "2fa_enabled":
      return "Two-Factor Authentication was successfully enabled.";
    case "2fa_disabled":
      return "Two-Factor Authentication was successfully disabled.";
    default:
      return null;
  }
}

export function LoginPage(): ReactElement {
  const location = useRouterLocation();
  const params = new URLSearchParams(location.search);
  const appId = params.get("app_id")?.trim() || null;
  const rawRedirect = params.get("redirect") || "/";
  const contextKey = `${appId ?? ""}:${rawRedirect}`;
  const queryError = resolveQueryError(params.get("error"));
  const querySuccess = resolveQuerySuccess(params.get("success"));

  const [loadedContext, setLoadedContext] = useState<LoadedAuthContext | null>(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const loadContext = async (): Promise<void> => {
      const qsParams = new URLSearchParams({ redirect: rawRedirect });
      if (appId) {
        qsParams.set("app_id", appId);
      }
      const result = await apiGet(`/api/auth/context?${qsParams.toString()}`, AuthContextDataSchema);
      if (!cancelled && result.ok) {
        setLoadedContext({ key: contextKey, data: result.data });
      }
    };
    void loadContext();
    return () => {
      cancelled = true;
    };
  }, [appId, rawRedirect, contextKey]);

  const context = loadedContext?.key === contextKey ? loadedContext.data : null;
  const effectiveAppId = context ? context.appId : appId;
  const effectiveTargetName = context?.targetAppName ?? appId;
  const effectiveRedirect = context?.redirect ?? rawRedirect;
  const activeError = formError ?? queryError;

  const handleSpaNavigation = (event: MouseEvent<HTMLAnchorElement>, path: string): void => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    navigate(path);
  };

  const submitLogin = async (): Promise<void> => {
    setFormError(null);
    const parsed = v.safeParse(LoginInputSchema, {
      email,
      password,
      appId: effectiveAppId ?? undefined,
      redirect: effectiveRedirect,
    });

    if (!parsed.success) {
      setFormError(parsed.issues[0]?.message ?? "Please check your credentials.");
      return;
    }

    setIsSubmitting(true);
    const res = await apiPost("/api/auth/login", parsed.output, LoginResultDataSchema);
    setIsSubmitting(false);

    if (!res.ok) {
      setFormError(res.message);
      return;
    }

    switch (res.data.status) {
      case "authenticated":
        navigate(res.data.redirect);
        break;
      case "requires_2fa":
        navigate(buildAuthPath("/2fa/verify", res.data.appId, res.data.redirect));
        break;
      case "verification_required":
        navigate(buildAuthPath("/verify-pending", res.data.appId, res.data.redirect));
        break;
      default: {
        const _exhaustive: never = res.data;
        throw new Error(`Unhandled login status: ${JSON.stringify(_exhaustive)}`);
      }
    }
  };

  const handleSubmit = (event: SubmitEvent<HTMLFormElement>): void => {
    event.preventDefault();
    void submitLogin();
  };

  const loginsDisabled = context !== null && !context.allowLogins;
  const showOAuth = Boolean(context && !loginsDisabled && (context.providers.google || context.providers.github));
  const oauthLinkClassName = getButtonClasses({ variant: ButtonVariants.Secondary, className: "flex-1" });
  const forgotPasswordPath = buildAuthPath("/forgot-password", effectiveAppId, effectiveRedirect);
  const magicLinkPath = buildAuthPath("/magic-link", effectiveAppId, effectiveRedirect);
  const registerPath = buildAuthPath("/register", effectiveAppId, effectiveRedirect);

  return (
    <AuthShell
      appName={context?.appName}
      title="Sign in"
      subtitle={
        effectiveTargetName ? (
          <>
            Continue to <span className="font-ui text-text-primary">{effectiveTargetName}</span>
          </>
        ) : (
          "Sign in to your account"
        )
      }
    >
      {querySuccess ? <AuthAlert tone="success">{querySuccess}</AuthAlert> : null}
      {activeError ? <AuthAlert tone="danger">{activeError}</AuthAlert> : null}
      {loginsDisabled && activeError !== "Logins are currently disabled." ? (
        <AuthAlert tone="danger">Logins are currently disabled.</AuthAlert>
      ) : null}

      {showOAuth && context ? (
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-2.5 sm:flex-row">
            {context.providers.google ? (
              <a href={buildAuthPath("/auth/google", effectiveAppId, effectiveRedirect)} className={oauthLinkClassName}>
                <svg aria-hidden="true" className="size-4.5 shrink-0">
                  <use href="/icons.svg#google-icon" />
                </svg>
                <span>Google</span>
              </a>
            ) : null}

            {context.providers.github ? (
              <a href={buildAuthPath("/auth/github", effectiveAppId, effectiveRedirect)} className={oauthLinkClassName}>
                <svg aria-hidden="true" className="size-4.5 shrink-0">
                  <use href="/icons.svg#github-icon" />
                </svg>
                <span>GitHub</span>
              </a>
            ) : null}
          </div>

          <div className="relative flex items-center gap-3">
            <Separator className="flex-1" />
            <span className="font-mono text-xs tracking-mono text-text-muted uppercase">or</span>
            <Separator className="flex-1" />
          </div>
        </div>
      ) : null}

      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <Field>
          <FieldLabel htmlFor="login-email">Email address</FieldLabel>
          <Input
            id="login-email"
            type="email"
            autoComplete="email"
            placeholder="name@example.com"
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
            required
          />
        </Field>

        <Field>
          <div className="flex items-center justify-between gap-2">
            <FieldLabel htmlFor="login-password">Password</FieldLabel>
            <a
              href={forgotPasswordPath}
              onClick={(event) => {
                handleSpaNavigation(event, forgotPasswordPath);
              }}
              className="inline-flex min-h-hit items-center rounded-control px-1 font-sans text-sm font-ui text-text-secondary focus-ring hover:text-text-primary hover:underline"
            >
              Forgot password?
            </a>
          </div>
          <Input
            id="login-password"
            type="password"
            autoComplete="current-password"
            placeholder="••••••••"
            value={password}
            onChange={(event) => {
              setPassword(event.target.value);
            }}
            required
          />
        </Field>

        <Button
          type="submit"
          variant={ButtonVariants.Primary}
          disabled={isSubmitting || loginsDisabled}
          className="w-full"
        >
          <SignInIcon aria-hidden="true" className="size-4.5" />
          <span>{isSubmitting ? "Signing in..." : "Sign in"}</span>
        </Button>
      </form>

      {!loginsDisabled || context?.allowSignups === true ? (
        <div className="flex flex-col gap-2 text-center font-sans text-sm text-text-secondary">
          {!loginsDisabled ? (
            <p>
              Or{" "}
              <a
                href={magicLinkPath}
                onClick={(event) => {
                  handleSpaNavigation(event, magicLinkPath);
                }}
                className="inline-flex min-h-hit items-center rounded-control px-1 font-ui text-text-primary focus-ring hover:underline"
              >
                sign in with a Magic Link
              </a>
            </p>
          ) : null}

          {context?.allowSignups === true ? (
            <p>
              Don&apos;t have an account?{" "}
              <a
                href={registerPath}
                onClick={(event) => {
                  handleSpaNavigation(event, registerPath);
                }}
                className="inline-flex min-h-hit items-center rounded-control px-1 font-ui text-text-primary focus-ring hover:underline"
              >
                Sign up
              </a>
            </p>
          ) : null}
        </div>
      ) : null}
    </AuthShell>
  );
}
