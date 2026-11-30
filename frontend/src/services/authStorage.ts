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
