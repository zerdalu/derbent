const MAX_REDIRECT_LENGTH = 2048;

function hasControlCharacter(input: string): boolean {
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if ((code >= 0 && code <= 31) || code === 127) {
      return true;
    }
  }
  return false;
}

function matchesBlockedDerbentPrefix(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  return lower === "/auth" || lower.startsWith("/auth/") || lower === "/api" || lower.startsWith("/api/");
}

function isDisallowedDerbentPath(relativePath: string): boolean {
  try {
    const parsed = new URL(relativePath, "https://derbent.invalid");
    if (parsed.origin !== "https://derbent.invalid") {
      return true;
    }

    if (matchesBlockedDerbentPrefix(parsed.pathname)) {
      return true;
    }

    const decodedPathname = decodeURIComponent(parsed.pathname);
    if (decodedPathname.startsWith("//") || decodedPathname.includes("\\") || hasControlCharacter(decodedPathname)) {
      return true;
    }

    const renormalized = new URL(
      decodedPathname.startsWith("/") ? decodedPathname : `/${decodedPathname}`,
      "https://derbent.invalid",
    );
    if (renormalized.origin !== "https://derbent.invalid") {
      return true;
    }

    return matchesBlockedDerbentPrefix(renormalized.pathname);
  } catch {
    return true;
  }
}

/**
 * Validates and sanitizes a redirect target to prevent open redirect vulnerabilities
 * and chaining into Derbent's own /auth and /api endpoints.
 * Allowed absolute URLs pointing back to `ownBaseUrl` are normalized to relative paths.
 */
export function sanitizeRedirect(
  rawRedirect: unknown,
  allowedOrigins: readonly string[] = [],
  ownBaseUrl?: string,
): string {
  if (typeof rawRedirect !== "string") {
    return "/";
  }

  const trimmed = rawRedirect.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_REDIRECT_LENGTH || hasControlCharacter(trimmed)) {
    return "/";
  }

  // Safe relative path: starts with a single '/' and not '//' or '/\'
  if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.startsWith("/\\")) {
    return isDisallowedDerbentPath(trimmed) ? "/" : trimmed;
  }

  // Absolute URL: require explicit http:// or https:// scheme, reject embedded credentials,
  // validate origin against allowlist, and return the canonical serialized URL (or relative path for own origin)
  if (!/^https?:\/\//i.test(trimmed)) {
    return "/";
  }

  let ownOrigin: string | null = null;
  if (ownBaseUrl?.trim()) {
    try {
      ownOrigin = new URL(ownBaseUrl.trim()).origin;
    } catch {
      ownOrigin = null;
    }
  }

  try {
    const parsedUrl = new URL(trimmed);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      return "/";
    }

    if (parsedUrl.username || parsedUrl.password) {
      return "/";
    }

    const isOriginAllowed = allowedOrigins.some((allowed) => {
      try {
        return parsedUrl.origin === new URL(allowed).origin;
      } catch {
        return false;
      }
    });

    if (!isOriginAllowed) {
      return "/";
    }

    if (ownOrigin !== null && parsedUrl.origin === ownOrigin) {
      const relativeTarget = `${parsedUrl.pathname}${parsedUrl.search}${parsedUrl.hash}`;
      if (
        !relativeTarget.startsWith("/") ||
        relativeTarget.startsWith("//") ||
        relativeTarget.startsWith("/\\") ||
        isDisallowedDerbentPath(relativeTarget)
      ) {
        return "/";
      }
      return relativeTarget;
    }

    return parsedUrl.toString();
  } catch {
    return "/";
  }
}
