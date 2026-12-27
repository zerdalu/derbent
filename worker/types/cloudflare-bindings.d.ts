export {};

declare global {
  interface CloudflareBindings extends Omit<Env, "ALLOW_SIGNUPS" | "ALLOW_LOGINS"> {
    readonly ALLOW_SIGNUPS: string;
    readonly ALLOW_LOGINS: string;
  }
}
