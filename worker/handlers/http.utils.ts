import type { Session } from "@shared/schemas/auth";
import type { ApiResponse } from "@shared/types/api-response";
import type { HonoEnv } from "@worker/types/hono-env";
import { parseCookieHeaderAll, SESSION_COOKIE_NAME } from "@worker/utils/cookie";
import { getClientInfo } from "@worker/utils/runtime";
import type { Context } from "hono";

export interface ActiveSessionContext {
  readonly session: Session;
  readonly sessionId: string;
}

export function parsePositiveInt(raw: string | undefined, fallback: number, max?: number): number {
  const parsed = Number.parseInt(raw ?? "", 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    return fallback;
  }
  return max !== undefined ? Math.min(parsed, max) : parsed;
}

export function validationError(c: Context<HonoEnv>, message: string): Response {
  const response: ApiResponse<never> = {
    success: false,
    error: {
      code: "VALIDATION_ERROR",
      message,
    },
  };
  return c.json(response, 400);
}

export async function getActiveSession(
  c: Context<HonoEnv>,
  allowDisabledApp = false,
): Promise<ActiveSessionContext | null> {
  const authService = c.get("authService");
  const logger = c.get("logger");
  const { ip, userAgent } = getClientInfo(c);
  if (!userAgent) {
    return null;
  }

  const cookieHeader = c.req.header("Cookie") ?? "";

  const cookieValues = parseCookieHeaderAll(cookieHeader, SESSION_COOKIE_NAME);
  for (const cookieVal of cookieValues) {
    try {
      const session = await authService.verifySession(cookieVal, null, ip, userAgent, {
        allowDisabledApp,
      });
      return { session, sessionId: cookieVal };
    } catch (error: unknown) {
      if (error instanceof Error) {
        logger.debug(`Session verification skipped: ${error.message}`);
      }
    }
  }

  return null;
}
