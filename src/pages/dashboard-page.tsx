import { AppIcon } from "@/components/app-icon";
import { AuthAlert, AuthShell } from "@/components/auth-shell";
import { apiGet, apiPost } from "@/utils/api-client";
import { navigate, useRouterLocation } from "@/utils/router";
import {
  ArrowUpRightIcon,
  DotsThreeIcon,
  KeyIcon,
  ShieldCheckIcon,
  SignInIcon,
  SignOutIcon,
  UserIcon,
  UserPlusIcon,
} from "@phosphor-icons/react";
import {
  DashboardDataSchema,
  RedirectResultDataSchema,
  type AppViewConfig,
  type DashboardData,
} from "@shared/schemas/auth";
import {
  Badge,
  BadgeVariants,
  Button,
  ButtonSizes,
  ButtonVariants,
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  getButtonClasses,
  Menu,
  MenuContent,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
  Separator,
  toastManager,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@ui/index";
import { cn } from "cn";
import { useEffect, useState, type ReactElement } from "react";

function resolveSuccessMessage(successParam: string | null): string | null {
  switch (successParam) {
    case "2fa_enabled":
      return "Two-Factor Authentication was successfully enabled.";
    case "2fa_disabled":
      return "Two-Factor Authentication was successfully disabled.";
    case "password_changed":
      return "Password changed successfully.";
    case "password_reset":
      return "Password reset successful.";
    default:
      return null;
  }
}

interface ServiceRowProps {
  readonly app: AppViewConfig;
  readonly isSignedIn: boolean;
}

function ServiceRow({ app, isSignedIn }: ServiceRowProps): ReactElement {
  const isAvailable = app.allowLogins;

  return (
    <div
      className={cn(
        "flex items-center justify-between gap-3 py-3.5 transition-opacity duration-control ease-ui",
        isAvailable ? "opacity-100" : "opacity-70",
      )}
    >
      <div className="flex min-w-0 items-center gap-3.5">
        <div
          className={cn(
            "relative flex size-11 shrink-0 items-center justify-center rounded-control border transition-control duration-control ease-ui",
            isSignedIn && isAvailable
              ? "border-accent-border bg-surface-sunken text-text-primary shadow-recessed-capsule"
              : "border-border-default bg-surface-sunken/60 text-text-secondary",
          )}
        >
          <AppIcon iconSvg={app.icon} className="size-5" />
          {isSignedIn && isAvailable ? (
            <span
              aria-hidden="true"
              className="absolute -top-1 -right-1 size-2 rounded-track bg-connector-active shadow-photonic-bar"
            />
          ) : null}
        </div>

        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="truncate font-display text-base font-heading tracking-heading text-text-primary">
              {app.name}
            </span>
            {!isAvailable ? <Badge variant={BadgeVariants.Default}>Unavailable</Badge> : null}
          </div>
          {app.description ? <p className="truncate font-sans text-sm text-text-secondary">{app.description}</p> : null}
        </div>
      </div>

      {isAvailable ? (
        <div className="flex shrink-0 items-center">
          <Tooltip>
            <TooltipTrigger
              render={
                <a
                  href={app.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={`Open ${app.name}`}
                  className={getButtonClasses({
                    variant: ButtonVariants.Secondary,
                    size: ButtonSizes.IconMd,
                  })}
                />
              }
            >
              <ArrowUpRightIcon aria-hidden="true" className="size-4.5" />
            </TooltipTrigger>
            <TooltipContent>Open {app.name}</TooltipContent>
          </Tooltip>
        </div>
      ) : null}
    </div>
  );
}

export function DashboardPage(): ReactElement {
  const location = useRouterLocation();
  const params = new URLSearchParams(location.search);
  const successMessage = resolveSuccessMessage(params.get("success"));

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isActionBusy, setIsActionBusy] = useState(false);
  const [confirmLogoutAllOpen, setConfirmLogoutAllOpen] = useState(false);

  const fetchDashboard = async (): Promise<void> => {
    const res = await apiGet("/api/auth/dashboard", DashboardDataSchema);
    setIsLoading(false);
    if (!res.ok) {
      setError(res.message);
      return;
    }
    setError(null);
    setDashboard(res.data);
  };

  useEffect(() => {
    let cancelled = false;
    const load = async (): Promise<void> => {
      const res = await apiGet("/api/auth/dashboard", DashboardDataSchema);
      if (cancelled) {
        return;
      }
      setIsLoading(false);
      if (!res.ok) {
        setError(res.message);
        return;
      }
      setError(null);
      setDashboard(res.data);
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleLogout = async (endpoint: string, toastTitle: string, toastDescription: string): Promise<void> => {
    setIsActionBusy(true);
    setError(null);
    const res = await apiPost(endpoint, { redirect: "/" }, RedirectResultDataSchema);
    if (!res.ok) {
      setIsActionBusy(false);
      setError(res.message);
      return;
    }
    await fetchDashboard();
    setIsActionBusy(false);
    toastManager.add({
      title: toastTitle,
      description: toastDescription,
      type: "success",
    });
  };

  const session = dashboard?.session ?? null;
  const visibleApps = dashboard?.apps ?? [];
  const hasVisibleApps = visibleApps.length > 0;
  const hasPassword = session?.hasPassword !== false;

  return (
    <AuthShell
      appName={dashboard?.appName}
      title="Identity & Access"
      subtitle={
        hasVisibleApps
          ? "Manage your account and connected applications."
          : "Manage your account security and active sessions."
      }
      loading={isLoading}
      loadingLabel="Loading session status"
    >
      {successMessage ? <AuthAlert tone="success">{successMessage}</AuthAlert> : null}
      {error ? <AuthAlert tone="danger">{error}</AuthAlert> : null}

      {dashboard ? (
        <>
          {session ? (
            <div className="flex items-center justify-between gap-3 py-1">
              <div className="flex min-w-0 items-center gap-3.5">
                <div className="relative flex size-11 shrink-0 items-center justify-center rounded-control border border-accent-border bg-surface-sunken text-text-primary shadow-recessed-capsule">
                  <UserIcon aria-hidden="true" className="size-5" />
                  <span
                    aria-hidden="true"
                    className="absolute -top-1 -right-1 size-2 rounded-track bg-connector-active shadow-photonic-bar"
                  />
                </div>

                <div className="min-w-0">
                  <p className="truncate font-display text-base font-heading tracking-heading text-text-primary">
                    {session.email}
                  </p>
                  <p className="font-mono text-xs tracking-mono text-text-secondary uppercase">Signed in</p>
                </div>
              </div>

              <Menu>
                <MenuTrigger
                  render={
                    <Button
                      type="button"
                      variant={ButtonVariants.Secondary}
                      size={ButtonSizes.IconMd}
                      aria-label="Account actions"
                      disabled={isActionBusy}
                    />
                  }
                >
                  <DotsThreeIcon weight="bold" aria-hidden="true" className="size-4.5" />
                </MenuTrigger>
                <MenuContent align="end">
                  {hasPassword ? (
                    <MenuItem
                      onClick={() => {
                        navigate("/change-password");
                      }}
                    >
                      <span className="flex items-center gap-2">
                        <KeyIcon aria-hidden="true" className="size-4.5 text-text-muted" />
                        <span>Change Password</span>
                      </span>
                    </MenuItem>
                  ) : null}
                  <MenuItem
                    onClick={() => {
                      navigate("/2fa/setup");
                    }}
                  >
                    <span className="flex items-center gap-2">
                      <ShieldCheckIcon aria-hidden="true" className="size-4.5 text-text-muted" />
                      <span>2FA Settings</span>
                    </span>
                  </MenuItem>
                  <MenuSeparator />
                  <MenuItem
                    onClick={() => {
                      setConfirmLogoutAllOpen(true);
                    }}
                  >
                    <span className="flex items-center gap-2">
                      <SignOutIcon aria-hidden="true" className="size-4.5 text-text-muted" />
                      <span>Sign Out All Devices</span>
                    </span>
                  </MenuItem>
                  <MenuItem
                    danger
                    onClick={() => {
                      void handleLogout("/api/auth/logout", "Signed out", "Your session has been ended.");
                    }}
                  >
                    <span className="flex items-center gap-2">
                      <SignOutIcon aria-hidden="true" className="size-4.5" />
                      <span>Sign Out</span>
                    </span>
                  </MenuItem>
                </MenuContent>
              </Menu>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              {!dashboard.allowLogins ? <AuthAlert tone="danger">Logins are currently disabled.</AuthAlert> : null}
              <div className="flex flex-col gap-2.5 sm:flex-row">
                <Button
                  type="button"
                  variant={ButtonVariants.Primary}
                  disabled={!dashboard.allowLogins}
                  className="flex-1"
                  onClick={() => {
                    navigate("/login");
                  }}
                >
                  <SignInIcon aria-hidden="true" className="size-4.5" />
                  <span>Sign in</span>
                </Button>
                {dashboard.allowSignups ? (
                  <Button
                    type="button"
                    variant={ButtonVariants.Secondary}
                    className="flex-1"
                    onClick={() => {
                      navigate("/register");
                    }}
                  >
                    <UserPlusIcon aria-hidden="true" className="size-4.5" />
                    <span>Create account</span>
                  </Button>
                ) : null}
              </div>
            </div>
          )}

          {hasVisibleApps ? (
            <>
              <Separator />
              <section aria-label="Connected services" className="flex flex-col divide-y divide-border-subtle">
                {visibleApps.map((app) => (
                  <ServiceRow key={app.id} app={app} isSignedIn={session !== null} />
                ))}
              </section>
            </>
          ) : null}
        </>
      ) : null}

      <Dialog open={confirmLogoutAllOpen} onOpenChange={setConfirmLogoutAllOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Sign out all devices?</DialogTitle>
            <DialogDescription>
              This revokes every active session for your account across all devices and applications.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <DialogClose render={<Button type="button" variant={ButtonVariants.Secondary} size={ButtonSizes.Sm} />}>
              Cancel
            </DialogClose>
            <Button
              type="button"
              variant={ButtonVariants.Danger}
              size={ButtonSizes.Sm}
              disabled={isActionBusy}
              onClick={() => {
                setConfirmLogoutAllOpen(false);
                void handleLogout(
                  "/api/auth/logout-all",
                  "All devices signed out",
                  "Revoked all active sessions for your account.",
                );
              }}
            >
              Confirm Sign Out
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </AuthShell>
  );
}
