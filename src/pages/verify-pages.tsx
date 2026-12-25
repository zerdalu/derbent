import { AuthAlert, AuthShell } from "@/components/auth-shell";
import { apiPost } from "@/utils/api-client";
import { buildAuthPath, extractUrlToken, navigate, scrubUrlToken, useRouterLocation } from "@/utils/router";
import { CheckCircleIcon, EnvelopeSimpleIcon } from "@phosphor-icons/react";
import { VerifyEmailInputSchema, VerifyEmailResultDataSchema } from "@shared/schemas/auth";
import { Button, ButtonVariants, Field, FieldLabel, Input } from "@ui/index";
import { useEffect, useState, type ReactElement, type SubmitEvent } from "react";
import * as v from "valibot";

export function VerifyPendingPage(): ReactElement {
  const location = useRouterLocation();
  const params = new URLSearchParams(location.search);
  const appId = params.get("app_id")?.trim() || null;
  const redirect = params.get("redirect") || "/";
  const loginPath = buildAuthPath("/login", appId, redirect);

  return (
    <AuthShell title="Check your inbox" subtitle="We've sent a verification link to your email address.">
      <div className="flex flex-col items-center gap-4 text-center">
        <div className="inline-flex size-control-lg items-center justify-center rounded-control border border-border-default bg-surface-sunken text-accent-primary">
          <EnvelopeSimpleIcon aria-hidden="true" className="size-4.5" />
        </div>

        <p className="font-sans text-sm leading-relaxed text-text-secondary">
          Click the verification link in your inbox to activate your account. The link will expire in{" "}
          <span className="font-mono font-ui text-text-primary tabular-nums">15</span> minutes.
        </p>

        <Button
          type="button"
          variant={ButtonVariants.Secondary}
          className="w-full"
          onClick={() => {
            navigate(loginPath);
          }}
        >
          Return to sign in
        </Button>
      </div>
    </AuthShell>
  );
}

export function VerifyEmailPage(): ReactElement {
  const location = useRouterLocation();
  const params = new URLSearchParams(location.search);
  const appId = params.get("app_id")?.trim() || null;
  const redirect = params.get("redirect") || "/";
  const loginPath = buildAuthPath("/login", appId, redirect);

  const [capturedToken] = useState<string>(() => extractUrlToken(location.search, "token"));
  const [requiresPassword, setRequiresPassword] = useState(false);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Scrub the one-time verification token from the browser URL bar and session history
  useEffect(() => {
    scrubUrlToken("token");
  }, []);

  const submitVerification = async (withPassword: boolean): Promise<void> => {
    if (!capturedToken) {
      return;
    }

    setError(null);

    const payload = withPassword ? { token: capturedToken, password, confirmPassword } : { token: capturedToken };
    const parsed = v.safeParse(VerifyEmailInputSchema, payload);
    if (!parsed.success) {
      setError(parsed.issues[0]?.message ?? "Please check your verification details.");
      return;
    }

    setIsSubmitting(true);
    const result = await apiPost("/api/auth/verify-email", parsed.output, VerifyEmailResultDataSchema);
    setIsSubmitting(false);

    if (!result.ok) {
      setError(result.message);
      return;
    }

    switch (result.data.status) {
      case "verified":
        setRequiresPassword(false);
        setInfoMessage(null);
        setSuccessMessage(result.data.message);
        return;
      case "password_required":
        setRequiresPassword(true);
        setInfoMessage(result.data.message);
        return;
      default: {
        const _exhaustive: never = result.data;
        throw new Error(`Unhandled verify status: ${JSON.stringify(_exhaustive)}`);
      }
    }
  };

  const handlePasswordSubmit = (event: SubmitEvent<HTMLFormElement>): void => {
    event.preventDefault();
    void submitVerification(true);
  };

  const isMissingToken = capturedToken.length === 0;
  const isVerified = successMessage !== null;

  return (
    <AuthShell title="Email verification" subtitle="Confirm to activate your email address.">
      {isMissingToken ? <AuthAlert tone="danger">No verification token was provided.</AuthAlert> : null}
      {infoMessage && !isVerified ? <AuthAlert tone="info">{infoMessage}</AuthAlert> : null}
      {successMessage ? <AuthAlert tone="success">{successMessage}</AuthAlert> : null}
      {error ? <AuthAlert tone="danger">{error}</AuthAlert> : null}

      {!isMissingToken && !isVerified && !requiresPassword ? (
        <Button
          type="button"
          variant={ButtonVariants.Primary}
          disabled={isSubmitting}
          className="w-full"
          onClick={() => {
            void submitVerification(false);
          }}
        >
          <CheckCircleIcon aria-hidden="true" className="size-4.5" />
          <span>{isSubmitting ? "Verifying..." : "Verify Email Address"}</span>
        </Button>
      ) : null}

      {!isMissingToken && !isVerified && requiresPassword ? (
        <form onSubmit={handlePasswordSubmit} className="flex flex-col gap-4">
          <Field>
            <FieldLabel htmlFor="verify-password">Password</FieldLabel>
            <Input
              id="verify-password"
              type="password"
              autoComplete="new-password"
              placeholder="Minimum 8 characters"
              value={password}
              onChange={(event) => {
                setPassword(event.target.value);
              }}
              minLength={8}
              maxLength={128}
              required
            />
          </Field>

          <Field>
            <FieldLabel htmlFor="verify-confirm-password">Confirm password</FieldLabel>
            <Input
              id="verify-confirm-password"
              type="password"
              autoComplete="new-password"
              placeholder="••••••••"
              value={confirmPassword}
              onChange={(event) => {
                setConfirmPassword(event.target.value);
              }}
              minLength={8}
              maxLength={128}
              required
            />
          </Field>

          <Button type="submit" variant={ButtonVariants.Primary} disabled={isSubmitting} className="w-full">
            <CheckCircleIcon aria-hidden="true" className="size-4.5" />
            <span>{isSubmitting ? "Verifying..." : "Set Password & Verify"}</span>
          </Button>
        </form>
      ) : null}

      <Button
        type="button"
        variant={isVerified ? ButtonVariants.Primary : ButtonVariants.Secondary}
        className="w-full"
        onClick={() => {
          navigate(loginPath);
        }}
      >
        Continue to sign in
      </Button>
    </AuthShell>
  );
}
