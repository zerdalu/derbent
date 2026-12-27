import { JsonObjectSchema, type JsonObject } from "@shared/types/json";
import * as v from "valibot";

export const EmailSchema = v.pipe(
  v.string("Email is required."),
  v.maxLength(320, "Email address is too long."),
  v.transform((value) => value.trim().toLowerCase()),
  v.minLength(1, "Email is required."),
  v.maxLength(254, "Email address is too long."),
  v.email("Please enter a valid email address."),
);

export const PasswordSchema = v.pipe(
  v.string("Password is required."),
  v.minLength(8, "Password must be at least 8 characters long."),
  v.maxLength(128, "Password must not exceed 128 characters."),
);

export const TotpCodeSchema = v.pipe(
  v.string("Code is required."),
  v.maxLength(16, "Code must be a 6-digit number."),
  v.transform((value) => value.trim()),
  v.regex(/^[0-9]{6}$/, "Code must be a 6-digit number."),
);

export const AppIdFieldSchema = v.optional(
  v.pipe(
    v.nullable(v.pipe(v.string(), v.maxLength(128, "Application ID is too long."))),
    v.transform((value) => {
      const trimmed = value?.trim() ?? "";
      return trimmed.length > 0 ? trimmed : undefined;
    }),
    v.check((value) => value === undefined || value.length <= 64, "Application ID is too long."),
  ),
);

export const RedirectFieldSchema = v.optional(v.pipe(v.string(), v.maxLength(2048, "Redirect URL is too long.")), "/");

export const LoginInputSchema = v.object({
  email: EmailSchema,
  password: PasswordSchema,
  appId: AppIdFieldSchema,
  redirect: RedirectFieldSchema,
});
export type LoginInput = v.InferOutput<typeof LoginInputSchema>;

export const RegisterInputSchema = v.pipe(
  v.object({
    email: EmailSchema,
    password: PasswordSchema,
    confirmPassword: v.pipe(
      v.string("Please confirm your password."),
      v.maxLength(128, "Password must not exceed 128 characters."),
    ),
    appId: AppIdFieldSchema,
    redirect: RedirectFieldSchema,
  }),
  v.check((input) => input.password === input.confirmPassword, "Passwords do not match."),
);
export type RegisterInput = v.InferOutput<typeof RegisterInputSchema>;

export const ForgotPasswordInputSchema = v.object({
  email: EmailSchema,
});
export type ForgotPasswordInput = v.InferOutput<typeof ForgotPasswordInputSchema>;

export const ResetPasswordInputSchema = v.pipe(
  v.object({
    token: v.pipe(
      v.string("Reset token is required."),
      v.minLength(1, "Reset token is required."),
      v.maxLength(128, "Reset token is invalid."),
    ),
    password: PasswordSchema,
    confirmPassword: v.pipe(
      v.string("Please confirm your password."),
      v.maxLength(128, "Password must not exceed 128 characters."),
    ),
  }),
  v.check((input) => input.password === input.confirmPassword, "Passwords do not match."),
);
export type ResetPasswordInput = v.InferOutput<typeof ResetPasswordInputSchema>;

export const ChangePasswordInputSchema = v.pipe(
  v.object({
    currentPassword: v.pipe(
      v.string("Current password is required."),
      v.minLength(1, "Current password is required."),
      v.maxLength(128, "Password must not exceed 128 characters."),
    ),
    newPassword: PasswordSchema,
    confirmNewPassword: v.pipe(
      v.string("Please confirm your new password."),
      v.maxLength(128, "Password must not exceed 128 characters."),
    ),
  }),
  v.check((input) => input.newPassword === input.confirmNewPassword, "New passwords do not match."),
);
export type ChangePasswordInput = v.InferOutput<typeof ChangePasswordInputSchema>;

export const MagicLinkRequestInputSchema = v.object({
  email: EmailSchema,
  appId: AppIdFieldSchema,
  redirect: RedirectFieldSchema,
});
export type MagicLinkRequestInput = v.InferOutput<typeof MagicLinkRequestInputSchema>;

export const VerifyEmailInputSchema = v.pipe(
  v.object({
    token: v.pipe(
      v.string("Verification token is required."),
      v.minLength(1, "Verification token is required."),
      v.maxLength(128, "Verification token is invalid."),
    ),
    password: v.optional(PasswordSchema),
    confirmPassword: v.optional(v.pipe(v.string(), v.maxLength(128, "Password must not exceed 128 characters."))),
  }),
  v.check(
    (input) => input.password === undefined || input.password === input.confirmPassword,
    "Passwords do not match.",
  ),
);
export type VerifyEmailInput = v.InferOutput<typeof VerifyEmailInputSchema>;

export const MagicLinkPreviewInputSchema = v.object({
  token: v.pipe(
    v.string("Magic link token is required."),
    v.minLength(1, "Magic link token is required."),
    v.maxLength(128, "Magic link token is invalid."),
  ),
});
export type MagicLinkPreviewInput = v.InferOutput<typeof MagicLinkPreviewInputSchema>;

export const MagicLinkPreviewDataSchema = v.object({
  maskedEmail: v.string(),
});
export type MagicLinkPreviewData = v.InferOutput<typeof MagicLinkPreviewDataSchema>;

export const VerifyMagicLinkInputSchema = v.object({
  token: v.pipe(
    v.string("Magic link token is required."),
    v.minLength(1, "Magic link token is required."),
    v.maxLength(128, "Magic link token is invalid."),
  ),
  appId: AppIdFieldSchema,
  redirect: RedirectFieldSchema,
});
export type VerifyMagicLinkInput = v.InferOutput<typeof VerifyMagicLinkInputSchema>;

export const TwoFactorVerifyInputSchema = v.object({
  code: TotpCodeSchema,
  appId: AppIdFieldSchema,
  redirect: RedirectFieldSchema,
});
export type TwoFactorVerifyInput = v.InferOutput<typeof TwoFactorVerifyInputSchema>;

export const TwoFactorCodeInputSchema = v.object({
  code: TotpCodeSchema,
});
export type TwoFactorCodeInput = v.InferOutput<typeof TwoFactorCodeInputSchema>;

export const TwoFactorEnableInputSchema = v.object({
  code: TotpCodeSchema,
  currentPassword: v.optional(
    v.pipe(
      v.string("Current password must be a string."),
      v.maxLength(128, "Password must not exceed 128 characters."),
    ),
  ),
});
export type TwoFactorEnableInput = v.InferOutput<typeof TwoFactorEnableInputSchema>;

export const TwoFactorDisableInputSchema = TwoFactorEnableInputSchema;
export type TwoFactorDisableInput = v.InferOutput<typeof TwoFactorDisableInputSchema>;

export const AppActionInputSchema = v.object({
  appId: AppIdFieldSchema,
  redirect: RedirectFieldSchema,
});
export type AppActionInput = v.InferOutput<typeof AppActionInputSchema>;

export const SessionSchema = v.object({
  userId: v.string(),
  email: v.string(),
  createdAt: v.number(),
  ip: v.string(),
  userAgent: v.string(),
  tokenVersion: v.number(),
  data: JsonObjectSchema,
});

export type Session<T = JsonObject> = Omit<v.InferOutput<typeof SessionSchema>, "data"> & {
  readonly data: T;
};

export const AppViewConfigSchema = v.object({
  id: v.string(),
  name: v.string(),
  description: v.string(),
  icon: v.nullable(v.string()),
  url: v.string(),
  allowSignups: v.boolean(),
  allowLogins: v.boolean(),
});
export type AppViewConfig = v.InferOutput<typeof AppViewConfigSchema>;

export const PublicSessionSummarySchema = v.object({
  userId: v.string(),
  email: v.string(),
  createdAt: v.number(),
  hasPassword: v.optional(v.boolean(), true),
});
export type PublicSessionSummary = v.InferOutput<typeof PublicSessionSummarySchema>;

export const DashboardDataSchema = v.object({
  appName: v.string(),
  allowLogins: v.boolean(),
  allowSignups: v.boolean(),
  session: v.nullable(PublicSessionSummarySchema),
  apps: v.array(AppViewConfigSchema),
});
export type DashboardData = v.InferOutput<typeof DashboardDataSchema>;

export const AuthContextDataSchema = v.object({
  appName: v.string(),
  appId: v.nullable(v.string()),
  targetAppName: v.string(),
  redirect: v.string(),
  allowSignups: v.boolean(),
  allowLogins: v.boolean(),
  providers: v.object({
    github: v.boolean(),
    google: v.boolean(),
  }),
});
export type AuthContextData = v.InferOutput<typeof AuthContextDataSchema>;

export const LoginResultDataSchema = v.variant("status", [
  v.object({
    status: v.literal("authenticated"),
    redirect: v.string(),
  }),
  v.object({
    status: v.literal("requires_2fa"),
    appId: v.nullable(v.string()),
    redirect: v.string(),
  }),
  v.object({
    status: v.literal("verification_required"),
    appId: v.nullable(v.string()),
    redirect: v.string(),
  }),
]);
export type LoginResultData = v.InferOutput<typeof LoginResultDataSchema>;

export const RedirectResultDataSchema = v.object({
  redirect: v.string(),
});
export type RedirectResultData = v.InferOutput<typeof RedirectResultDataSchema>;

export const SuccessMessageDataSchema = v.object({
  message: v.string(),
});
export type SuccessMessageData = v.InferOutput<typeof SuccessMessageDataSchema>;

export const VerifyEmailResultDataSchema = v.variant("status", [
  v.object({
    status: v.literal("verified"),
    message: v.string(),
  }),
  v.object({
    status: v.literal("password_required"),
    message: v.string(),
  }),
]);
export type VerifyEmailResultData = v.InferOutput<typeof VerifyEmailResultDataSchema>;

export const TwoFactorSetupStateDataSchema = v.variant("enabled", [
  v.object({
    enabled: v.literal(true),
    hasPassword: v.optional(v.boolean(), true),
  }),
  v.object({
    enabled: v.literal(false),
    secret: v.string(),
    otpauthUrl: v.string(),
    email: v.string(),
    hasPassword: v.optional(v.boolean(), true),
  }),
]);
export type TwoFactorSetupStateData = v.InferOutput<typeof TwoFactorSetupStateDataSchema>;

export const HealthDataSchema = v.object({
  status: v.string(),
  service: v.string(),
});
export type HealthData = v.InferOutput<typeof HealthDataSchema>;

export type RpcVerifyResult =
  | { readonly ok: true; readonly session: Session }
  | { readonly ok: false; readonly status: 400 | 401 | 403 | 500; readonly code: string; readonly message: string };

export type RpcLogoutResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly status: 400 | 401 | 403 | 500; readonly code: string; readonly message: string };
