import { timingSafeEqual } from "node:crypto";
import * as v from "valibot";

const EncryptedPayloadSchema = v.object({
  v: v.optional(v.number()),
  iv: v.string(),
  data: v.string(),
});

const MIN_PBKDF2_ITERATIONS = 100000;
const MAX_WORKERS_PBKDF2_ITERATIONS = 100000;
const HKDF_SALT = new TextEncoder().encode("derbent:hkdf-salt:v2");

const KV_CONFIG_KEY_PURPOSE_V1 = "derbent:kv-config:v1";
const DB_SECRET_KEY_PURPOSE_V1 = "derbent:db-secret:v1";
const TOTP_SECRET_KEY_PURPOSE_V1 = "derbent:totp-secret:v1";

const KV_CONFIG_KEY_PURPOSE_V2 = "derbent:kv-config:v2";
const DB_SECRET_KEY_PURPOSE_V2 = "derbent:db-secret:v2";
const TOTP_SECRET_KEY_PURPOSE_V2 = "derbent:totp-secret:v2";

const ENCRYPTED_SECRET_PREFIX_V1 = "enc:v1:";
const ENCRYPTED_SECRET_PREFIX_V2 = "enc:v2:";
const ENCRYPTED_SECRET_PREFIX_V3 = "enc:v3:";

/**
 * Compares two strings in constant time to prevent timing side-channel attacks.
 * Both strings are pre-hashed with SHA-256 to guarantee identical byte lengths.
 */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const hashA = await crypto.subtle.digest("SHA-256", encoder.encode(a));
  const hashB = await crypto.subtle.digest("SHA-256", encoder.encode(b));
  const bufA = new Uint8Array(hashA);
  const bufB = new Uint8Array(hashB);

  return timingSafeEqual(bufA, bufB);
}

/**
 * Produces a full SHA-256 hex digest of a bearer token so one-time tokens
 * are never stored in plaintext at rest in D1.
 */
export async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Produces a short, non-reversible SHA-256 reference for a session token so audit logs
 * can correlate session events without exposing the bearer token itself.
 */
export async function hashSessionRef(sessionId: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sessionId));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < 6; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Generates an RFC 7636 PKCE code verifier (43 base64url characters from 32 random bytes).
 */
export function generatePkceVerifier(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return bufferToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Computes the RFC 7636 S256 PKCE code challenge for a given verifier.
 */
export async function computePkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return bufferToBase64(digest).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function hashPassword(password: string, iterations: number): Promise<string> {
  const effectiveIterations = Math.min(
    Math.max(Math.trunc(iterations), MIN_PBKDF2_ITERATIONS),
    MAX_WORKERS_PBKDF2_ITERATIONS,
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );

  const hashBuffer = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: effectiveIterations,
      hash: "SHA-256",
    },
    keyMaterial,
    256,
  );

  const saltBase64 = bufferToBase64(salt);
  const hashBase64 = bufferToBase64(hashBuffer);

  return `pbkdf2_sha256:${effectiveIterations}:${saltBase64}:${hashBase64}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split(":");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") {
    return false;
  }

  const iterations = Number.parseInt(parts[1] ?? "0", 10);
  if (!Number.isSafeInteger(iterations) || iterations <= 0 || iterations > MAX_WORKERS_PBKDF2_ITERATIONS) {
    return false;
  }

  const saltBase64 = parts[2] ?? "";
  const hashBase64 = parts[3] ?? "";
  if (!saltBase64 || !hashBase64) {
    return false;
  }

  let salt: Uint8Array<ArrayBuffer>;
  try {
    salt = base64ToBuffer(saltBase64);
  } catch {
    return false;
  }

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );

  const hashBuffer = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    256,
  );

  const computedHashBase64 = bufferToBase64(hashBuffer);
  return constantTimeEqual(computedHashBase64, hashBase64);
}

export function needsRehash(storedHash: string, targetIterations: number): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") {
    return true;
  }

  const iterations = Number.parseInt(parts[1] ?? "0", 10);
  const clampedTarget = Math.min(targetIterations, MAX_WORKERS_PBKDF2_ITERATIONS);
  return !Number.isSafeInteger(iterations) || iterations < clampedTarget;
}

export function bufferToBase64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    const byte = bytes[i];
    if (byte !== undefined) {
      binary += String.fromCharCode(byte);
    }
  }
  return btoa(binary);
}

export function base64ToBuffer(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function encodeBase64UrlUtf8(plainText: string): string {
  const bytes = new TextEncoder().encode(plainText);
  return bufferToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64UrlUtf8(encoded: string): string {
  const normalized = encoded.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLength = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(paddingLength);
  const bytes = base64ToBuffer(padded);
  return new TextDecoder().decode(bytes);
}

function parseKeyRing(secretKeyRing: string | undefined): readonly string[] {
  if (!secretKeyRing) {
    return [];
  }
  return secretKeyRing
    .split(",")
    .map((key) => key.trim())
    .filter((key) => key.length > 0);
}

async function getHkdfAesKey(secretKey: string, purpose: string): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", encoder.encode(secretKey), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: encoder.encode(purpose),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function getLegacySha256AesKey(secretKey: string, purpose: string): Promise<CryptoKey> {
  const keyMaterial = new TextEncoder().encode(`${purpose}:${secretKey}`);
  const hash = await crypto.subtle.digest("SHA-256", keyMaterial);
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptAesGcmV2Json(
  plainText: string,
  secretKeyRing: string | undefined,
  purpose: string,
  includeVersionField = false,
  aad?: string,
): Promise<string> {
  const primaryKey = parseKeyRing(secretKeyRing)[0];
  if (!primaryKey) {
    throw new Error("Missing DERBENT_ENCRYPTION_KEY required for encryption");
  }

  const key = await getHkdfAesKey(primaryKey, purpose);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encodedText = new TextEncoder().encode(plainText);
  const algorithm =
    aad !== undefined
      ? { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) }
      : { name: "AES-GCM", iv };
  const cipherBuffer = await crypto.subtle.encrypt(algorithm, key, encodedText);

  if (includeVersionField) {
    return JSON.stringify({
      v: 2,
      iv: bufferToBase64(iv),
      data: bufferToBase64(cipherBuffer),
    });
  }

  return JSON.stringify({
    iv: bufferToBase64(iv),
    data: bufferToBase64(cipherBuffer),
  });
}

async function decryptAesGcmJsonWithKeyRing(
  encryptedJson: string,
  secretKeyRing: string | undefined,
  purpose: string,
  mode: "hkdf" | "legacy-sha256" | "auto-json-version",
  aad?: string,
): Promise<string> {
  const keys = parseKeyRing(secretKeyRing);
  if (keys.length === 0) {
    throw new Error("Missing DERBENT_ENCRYPTION_KEY required for decryption");
  }

  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(encryptedJson);
  } catch {
    throw new Error("Invalid JSON format for encrypted string");
  }

  const parsed = v.safeParse(EncryptedPayloadSchema, rawParsed);
  if (!parsed.success) {
    throw new Error("Invalid encrypted JSON structure");
  }

  const iv = base64ToBuffer(parsed.output.iv);
  const cipherData = base64ToBuffer(parsed.output.data);
  const useHkdf = mode === "hkdf" || (mode === "auto-json-version" && parsed.output.v === 2);
  const algorithm =
    aad !== undefined
      ? { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) }
      : { name: "AES-GCM", iv };

  let lastError: unknown = null;
  for (const candidateSecret of keys) {
    try {
      const key = useHkdf
        ? await getHkdfAesKey(candidateSecret, purpose)
        : await getLegacySha256AesKey(candidateSecret, purpose);
      const decryptedBuffer = await crypto.subtle.decrypt(algorithm, key, cipherData);
      return new TextDecoder().decode(decryptedBuffer);
    } catch (error: unknown) {
      lastError = error;
    }
  }

  throw lastError instanceof Error ? lastError : new Error("Failed to decrypt payload with configured key ring");
}

export async function encryptKV(plainText: string, secretKey: string): Promise<string> {
  return encryptAesGcmV2Json(plainText, secretKey, KV_CONFIG_KEY_PURPOSE_V2, true);
}

export async function decryptKV(encryptedJson: string, secretKey: string): Promise<string> {
  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(encryptedJson);
  } catch {
    throw new Error("Invalid JSON format for encrypted string");
  }

  const parsed = v.safeParse(EncryptedPayloadSchema, rawParsed);
  if (!parsed.success) {
    throw new Error("Invalid encrypted JSON structure");
  }

  if (parsed.output.v === 2) {
    return decryptAesGcmJsonWithKeyRing(encryptedJson, secretKey, KV_CONFIG_KEY_PURPOSE_V2, "hkdf");
  }
  return decryptAesGcmJsonWithKeyRing(encryptedJson, secretKey, KV_CONFIG_KEY_PURPOSE_V1, "legacy-sha256");
}

export async function encryptSecret(plainText: string, secretKey: string, settingKey?: string): Promise<string> {
  const aad = settingKey ? `setting:${settingKey}` : undefined;
  const encryptedJson = await encryptAesGcmV2Json(plainText, secretKey, DB_SECRET_KEY_PURPOSE_V2, false, aad);
  const prefix = aad !== undefined ? ENCRYPTED_SECRET_PREFIX_V3 : ENCRYPTED_SECRET_PREFIX_V2;
  return `${prefix}${encryptedJson}`;
}

export async function decryptSecret(storedValue: string, secretKey: string, settingKey?: string): Promise<string> {
  if (storedValue.startsWith(ENCRYPTED_SECRET_PREFIX_V3)) {
    if (!settingKey) {
      throw new Error("Missing setting key AAD required for v3 secret decryption");
    }
    const payload = storedValue.slice(ENCRYPTED_SECRET_PREFIX_V3.length);
    return decryptAesGcmJsonWithKeyRing(payload, secretKey, DB_SECRET_KEY_PURPOSE_V2, "hkdf", `setting:${settingKey}`);
  }
  if (storedValue.startsWith(ENCRYPTED_SECRET_PREFIX_V2)) {
    const payload = storedValue.slice(ENCRYPTED_SECRET_PREFIX_V2.length);
    return decryptAesGcmJsonWithKeyRing(payload, secretKey, DB_SECRET_KEY_PURPOSE_V2, "hkdf");
  }
  if (storedValue.startsWith(ENCRYPTED_SECRET_PREFIX_V1)) {
    const payload = storedValue.slice(ENCRYPTED_SECRET_PREFIX_V1.length);
    return decryptAesGcmJsonWithKeyRing(payload, secretKey, DB_SECRET_KEY_PURPOSE_V1, "legacy-sha256");
  }
  throw new Error("Refusing to read unencrypted secret payload");
}

export async function encryptTotpSecret(plainText: string, secretKey?: string, userId?: string): Promise<string> {
  const aad = userId ? `totp:${userId}` : undefined;
  const encryptedJson = await encryptAesGcmV2Json(plainText, secretKey, TOTP_SECRET_KEY_PURPOSE_V2, false, aad);
  const prefix = aad !== undefined ? ENCRYPTED_SECRET_PREFIX_V3 : ENCRYPTED_SECRET_PREFIX_V2;
  return `${prefix}${encryptedJson}`;
}

export async function decryptTotpSecret(storedValue: string, secretKey?: string, userId?: string): Promise<string> {
  if (storedValue.startsWith(ENCRYPTED_SECRET_PREFIX_V3)) {
    if (!userId) {
      throw new Error("Missing user ID AAD required for v3 TOTP decryption");
    }
    const payload = storedValue.slice(ENCRYPTED_SECRET_PREFIX_V3.length);
    return decryptAesGcmJsonWithKeyRing(payload, secretKey, TOTP_SECRET_KEY_PURPOSE_V2, "hkdf", `totp:${userId}`);
  }
  if (storedValue.startsWith(ENCRYPTED_SECRET_PREFIX_V2)) {
    const payload = storedValue.slice(ENCRYPTED_SECRET_PREFIX_V2.length);
    return decryptAesGcmJsonWithKeyRing(payload, secretKey, TOTP_SECRET_KEY_PURPOSE_V2, "hkdf");
  }
  if (storedValue.startsWith(ENCRYPTED_SECRET_PREFIX_V1)) {
    const payload = storedValue.slice(ENCRYPTED_SECRET_PREFIX_V1.length);
    return decryptAesGcmJsonWithKeyRing(payload, secretKey, TOTP_SECRET_KEY_PURPOSE_V1, "legacy-sha256");
  }
  throw new Error("Refusing to read unencrypted TOTP secret payload");
}
