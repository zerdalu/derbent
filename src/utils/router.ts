import { useSyncExternalStore } from "react";
import { flushSync } from "react-dom";

export interface RouterLocation {
  readonly pathname: string;
  readonly search: string;
}

export interface NavigateOptions {
  readonly replace?: boolean;
}

const listeners = new Set<() => void>();
let isPopstateRegistered = false;

function notifyListeners(): void {
  for (const listener of listeners) {
    listener();
  }
}

function runWithViewTransition(update: () => void): void {
  if (typeof window === "undefined" || typeof document === "undefined") {
    update();
    return;
  }

  const prefersReducedMotion =
    typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (
    !prefersReducedMotion &&
    "startViewTransition" in document &&
    typeof document.startViewTransition === "function"
  ) {
    document.startViewTransition(() => {
      flushSync(() => {
        update();
      });
    });
    return;
  }

  update();
}

function ensurePopstateListener(): void {
  if (typeof window === "undefined" || isPopstateRegistered) {
    return;
  }
  isPopstateRegistered = true;
  window.addEventListener("popstate", () => {
    runWithViewTransition(() => {
      notifyListeners();
    });
  });
}

function subscribe(listener: () => void): () => void {
  ensurePopstateListener();
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

let cachedHref = "";
let cachedSnapshot: RouterLocation = { pathname: "/", search: "" };

function getSnapshot(): RouterLocation {
  if (typeof window === "undefined") {
    return cachedSnapshot;
  }

  const pathname = window.location.pathname || "/";
  const nextHref = `${pathname}${window.location.search}`;
  if (nextHref !== cachedHref) {
    cachedHref = nextHref;
    cachedSnapshot = {
      pathname,
      search: window.location.search,
    };
  }

  return cachedSnapshot;
}

export function stripSearchParam(search: string, paramName: string): string {
  const params = new URLSearchParams(search);
  params.delete(paramName);
  return params.toString();
}

export function scrubSearchParam(paramName: string): void {
  if (typeof window === "undefined") {
    return;
  }

  const currentParams = new URLSearchParams(window.location.search);
  if (!currentParams.has(paramName)) {
    return;
  }

  currentParams.delete(paramName);
  const nextSearch = currentParams.toString();
  const normalizedSearch = nextSearch ? `?${nextSearch}` : "";
  const pathname = window.location.pathname || "/";
  const nextUrl = `${pathname}${normalizedSearch}`;

  window.history.replaceState(null, "", nextUrl);
  cachedHref = nextUrl;
  cachedSnapshot = {
    pathname,
    search: normalizedSearch,
  };
  notifyListeners();
}

export function extractUrlToken(search: string, paramName = "token"): string {
  if (typeof window !== "undefined") {
    const rawHash = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
    if (rawHash) {
      const hashToken = new URLSearchParams(rawHash).get(paramName)?.trim();
      if (hashToken) {
        return hashToken;
      }
    }
  }

  return new URLSearchParams(search).get(paramName)?.trim() ?? "";
}

export function scrubUrlToken(paramName = "token"): void {
  if (typeof window === "undefined") {
    return;
  }

  const currentParams = new URLSearchParams(window.location.search);
  const hadSearchToken = currentParams.has(paramName);
  if (hadSearchToken) {
    currentParams.delete(paramName);
  }

  const rawHash = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
  const hashParams = new URLSearchParams(rawHash);
  const hadHashToken = hashParams.has(paramName);
  if (hadHashToken) {
    hashParams.delete(paramName);
  }

  if (!hadSearchToken && !hadHashToken) {
    return;
  }

  const nextSearch = currentParams.toString();
  const normalizedSearch = nextSearch ? `?${nextSearch}` : "";
  const nextHash = hashParams.toString();
  const normalizedHash = nextHash ? `#${nextHash}` : "";
  const pathname = window.location.pathname || "/";
  const nextUrl = `${pathname}${normalizedSearch}${normalizedHash}`;

  window.history.replaceState(null, "", nextUrl);
  cachedHref = `${pathname}${normalizedSearch}`;
  cachedSnapshot = {
    pathname,
    search: normalizedSearch,
  };
  notifyListeners();
}

export function navigate(to: string, options: NavigateOptions = {}): void {
  if (typeof window === "undefined") {
    return;
  }

  if (/^https?:\/\//i.test(to)) {
    if (options.replace) {
      window.location.replace(to);
    } else {
      window.location.assign(to);
    }
    return;
  }

  const currentHref = `${window.location.pathname || "/"}${window.location.search}`;
  if (to === currentHref) {
    return;
  }

  runWithViewTransition(() => {
    if (options.replace) {
      window.history.replaceState(null, "", to);
    } else {
      window.history.pushState(null, "", to);
    }
    notifyListeners();
  });
  window.scrollTo({ top: 0, behavior: "auto" });
}

export function useRouterLocation(): RouterLocation {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function buildAuthQuery(appId: string | null | undefined, redirect: string): string {
  const params = new URLSearchParams();
  const normalizedAppId = appId?.trim();
  if (normalizedAppId) {
    params.set("app_id", normalizedAppId);
  }
  if (redirect && redirect !== "/") {
    params.set("redirect", redirect);
  }
  return params.toString();
}

export function buildAuthPath(pathname: string, appId: string | null | undefined, redirect = "/"): string {
  const qs = buildAuthQuery(appId, redirect);
  return qs ? `${pathname}?${qs}` : pathname;
}
