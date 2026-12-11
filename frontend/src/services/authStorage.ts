import type { AuthenticatedUser } from "../types/domain";

const TOKEN_KEY = "mpg_access_token";
const USER_KEY = "mpg_user";
const DEVICE_ID_KEY = "mpg_device_id";
const EXPLICIT_LOGOUT_KEY = "pg_explicitly_logged_out";

export function isExplicitlyLoggedOut(): boolean {
  try {
    return localStorage.getItem(EXPLICIT_LOGOUT_KEY) === "1";
  } catch {
    return false;
  }
}

export function setExplicitlyLoggedOut(flag: boolean): void {
  try {
    if (flag) {
      localStorage.setItem(EXPLICIT_LOGOUT_KEY, "1");
    } else {
      localStorage.removeItem(EXPLICIT_LOGOUT_KEY);
    }
  } catch {
    // Ignore
  }
}

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function isValidStoredUser(value: unknown): value is AuthenticatedUser {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<AuthenticatedUser>;
  return (
    typeof candidate.id === "string" &&
    candidate.id.trim().length > 0 &&
    typeof candidate.role === "string" &&
    candidate.role.trim().length > 0
  );
}

export function getStoredUser(): AuthenticatedUser | null {
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return isValidStoredUser(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function saveAuthSession(token: string, user: AuthenticatedUser): void {
  setExplicitlyLoggedOut(false);
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearAuthSession(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function getOrCreateDeviceIdentifier(): string {
  let id = localStorage.getItem(DEVICE_ID_KEY);
  if (!id) {
    id = `web-${crypto.randomUUID()}`;
    localStorage.setItem(DEVICE_ID_KEY, id);
  }
  return id;
}

export async function computeDeviceFingerprint(): Promise<string> {
  const deviceId = getOrCreateDeviceIdentifier();
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  const screenInfo =
    typeof screen !== "undefined" ? `${screen.width}x${screen.height}x${screen.colorDepth}` : "0x0";
  const raw = [
    deviceId,
    navigator.platform || "unknown",
    navigator.language || "en",
    tz,
    screenInfo,
    String(navigator.hardwareConcurrency || 0),
  ].join("|");
  const bytes = new TextEncoder().encode(raw);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
