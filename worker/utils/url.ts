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

function isDisallowedRelativeRedirectPath(relativePath: string): boolean {
  try {
    const normalizedPath = new URL(relativePath, "https://derbent.invalid").pathname.toLowerCase();
    return (
      normalizedPath === "/auth" ||
      normalizedPath.startsWith("/auth/") ||
      normalizedPath === "/api" ||
      normalizedPath.startsWith("/api/")
    );
  } catch {
    return true;
  }
}

/**
 * Validates and sanitizes a redirect target to prevent open redirect vulnerabilities
 * and chaining into internal auth/API initiation endpoints.
 */
export function sanitizeRedirect(rawRedirect: unknown, allowedOrigins: readonly string[] = []): string {
  if (typeof rawRedirect !== "string") {
    return "/";
  }

  const trimmed = rawRedirect.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_REDIRECT_LENGTH || hasControlCharacter(trimmed)) {
    return "/";
  }

  // Safe relative path: starts with a single '/' and not '//' or '/\'
  if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.startsWith("/\\")) {
    return isDisallowedRelativeRedirectPath(trimmed) ? "/" : trimmed;
  }

  // Absolute URL: require explicit http:// or https:// scheme, reject embedded credentials,
  // validate origin against allowlist, and return the canonical serialized URL
  if (!/^https?:\/\//i.test(trimmed)) {
    return "/";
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

    return isOriginAllowed ? parsedUrl.toString() : "/";
  } catch {
    return "/";
  }
}
