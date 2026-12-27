import { AuthAlert, AuthShell } from "@/components/auth-shell";
import { apiPost } from "@/utils/api-client";
import { buildAuthPath, extractUrlToken, navigate, scrubUrlToken, useRouterLocation } from "@/utils/router";
import { MagicWandIcon, SignInIcon } from "@phosphor-icons/react";
import {
  LoginResultDataSchema,
  MagicLinkPreviewDataSchema,
  MagicLinkRequestInputSchema,
  SuccessMessageDataSchema,
} from "@shared/schemas/auth";
import { Button, ButtonVariants, Field, FieldLabel, Input } from "@ui/index";
import { useEffect, useState, type MouseEvent, type ReactElement, type SubmitEvent } from "react";
import * as v from "valibot";

type MagicLinkPreviewState =
  | { readonly kind: "idle" }
  | { readonly kind: "loaded"; readonly maskedEmail: string }
  | { readonly kind: "error"; readonly message: string };

export function MagicLinkPage(): ReactElement {
  const location = useRouterLocation();
  const params = new URLSearchParams(location.search);
  const appId = params.get("app_id")?.trim() || null;
  const redirect = params.get("redirect") || "/";
  const loginPath = buildAuthPath("/login", appId, redirect);

  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleBackClick = (event: MouseEvent<HTMLAnchorElement>): void => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    navigate(loginPath);
  };

  const submitRequest = async (): Promise<void> => {
    setError(null);
    const parsed = v.safeParse(MagicLinkRequestInputSchema, {
      email,
      appId: appId ?? undefined,
      redirect,
    });
    if (!parsed.success) {
      setError(parsed.issues[0]?.message ?? "Please enter a valid email address.");
      return;
    }

    setIsSubmitting(true);
    const res = await apiPost("/api/auth/magic-link/request", parsed.output, SuccessMessageDataSchema);
    setIsSubmitting(false);

    if (!res.ok) {
      setError(res.message);
      return;
    }

    setSuccessMessage(res.data.message);
  };

  const handleSubmit = (event: SubmitEvent<HTMLFormElement>): void => {
    event.preventDefault();
    void submitRequest();
  };

  if (successMessage) {
    return (
      <AuthShell title="Check your inbox" subtitle="A one-time sign-in link is on the way.">
        <AuthAlert tone="success">{successMessage}</AuthAlert>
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
      </AuthShell>
    );
  }

  return (
    <AuthShell
      title="Magic link sign in"
      subtitle="Enter your email and we'll send you a secure link to sign in instantly."
    >
      {error ? <AuthAlert tone="danger">{error}</AuthAlert> : null}

      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <Field>
          <FieldLabel htmlFor="magic-email">Email address</FieldLabel>
          <Input
            id="magic-email"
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

        <Button type="submit" variant={ButtonVariants.Primary} disabled={isSubmitting} className="w-full">
          <MagicWandIcon aria-hidden="true" className="size-4.5" />
          <span>{isSubmitting ? "Sending..." : "Send Magic Link"}</span>
        </Button>
      </form>

      <p className="text-center font-sans text-sm text-text-secondary">
        <a
          href={loginPath}
          onClick={handleBackClick}
          className="inline-flex min-h-hit items-center rounded-control px-1 font-ui text-text-primary focus-ring hover:underline"
        >
          Back to password sign in
        </a>
      </p>
    </AuthShell>
  );
}

export function VerifyMagicLinkPage(): ReactElement {
  const location = useRouterLocation();
  const params = new URLSearchParams(location.search);
  const appId = params.get("app_id")?.trim() || null;
  const redirect = params.get("redirect") || "/";
  const loginPath = buildAuthPath("/login", appId, redirect);

  const [capturedToken] = useState<string>(() => extractUrlToken(location.search, "token"));
  const [previewState, setPreviewState] = useState<MagicLinkPreviewState>({ kind: "idle" });
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Scrub the one-time token from the browser URL bar and session history, and preview target account
  useEffect(() => {
    scrubUrlToken("token");
    if (!capturedToken) {
      return;
    }

    let cancelled = false;
    const loadPreview = async (): Promise<void> => {
      const res = await apiPost("/api/auth/magic-link/preview", { token: capturedToken }, MagicLinkPreviewDataSchema);
      if (cancelled) {
        return;
      }
      if (!res.ok) {
        setPreviewState({ kind: "error", message: res.message });
        return;
      }
      setPreviewState({ kind: "loaded", maskedEmail: res.data.maskedEmail });
    };
    void loadPreview();
    return () => {
      cancelled = true;
    };
  }, [capturedToken]);

  const handleConfirm = async (): Promise<void> => {
    if (!capturedToken) {
      return;
    }

    setError(null);
    setIsSubmitting(true);
    const result = await apiPost(
      "/api/auth/magic-link/verify",
      { token: capturedToken, appId: appId ?? undefined, redirect },
      LoginResultDataSchema,
    );
    setIsSubmitting(false);

    if (!result.ok) {
      setError(result.message);
      return;
    }

    switch (result.data.status) {
      case "authenticated":
        navigate(result.data.redirect, { replace: true });
        return;
      case "requires_2fa":
        navigate(buildAuthPath("/2fa/verify", result.data.appId, result.data.redirect), { replace: true });
        return;
      case "verification_required":
        navigate(buildAuthPath("/verify-pending", result.data.appId, result.data.redirect), {
          replace: true,
        });
        return;
      default: {
        const _exhaustive: never = result.data;
        throw new Error(`Unhandled magic link status: ${JSON.stringify(_exhaustive)}`);
      }
    }
  };

  const isMissingToken = capturedToken.length === 0;
  const activeError = error ?? (previewState.kind === "error" ? previewState.message : null);
  const canConfirm = !isMissingToken && previewState.kind !== "error";

  return (
    <AuthShell title="Magic link sign in" subtitle="Confirm to complete your one-time sign-in.">
      {isMissingToken ? <AuthAlert tone="danger">No magic link token was provided.</AuthAlert> : null}
      {previewState.kind === "loaded" ? (
        <AuthAlert tone="info">
          Signing in as <span className="font-mono font-ui">{previewState.maskedEmail}</span>
        </AuthAlert>
      ) : null}
      {activeError ? <AuthAlert tone="danger">{activeError}</AuthAlert> : null}

      {canConfirm ? (
        <Button
          type="button"
          variant={ButtonVariants.Primary}
          disabled={isSubmitting}
          className="w-full"
          onClick={() => {
            void handleConfirm();
          }}
        >
          <SignInIcon aria-hidden="true" className="size-4.5" />
          <span>{isSubmitting ? "Signing in..." : "Continue to sign in"}</span>
        </Button>
      ) : null}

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
    </AuthShell>
  );
}
