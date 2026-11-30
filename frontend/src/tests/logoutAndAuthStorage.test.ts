import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearAuthSession,
  getStoredToken,
  getStoredUser,
  isExplicitlyLoggedOut,
  saveAuthSession,
  setExplicitlyLoggedOut,
} from "../services/authStorage";

describe("Explicit Sign Out & Session Restoration Safety", () => {
  beforeEach(() => {
    const store = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
      removeItem: (k: string) => {
        store.delete(k);
      },
    });
  });

  it("prevents stale auto-login after explicit logout and clears flag on fresh login", () => {
    saveAuthSession("tok-123", {
      id: "u1",
      username: "admin",
      full_name: "Admin",
      email: null,
      role: "ADMIN",
      status: "ACTIVE",
      recipient_code: null,
      vessel_or_unit: null,
      last_login_at: null,
    });
    expect(isExplicitlyLoggedOut()).toBe(false);
    expect(getStoredToken()).toBe("tok-123");
    expect(getStoredUser()?.id).toBe("u1");

    setExplicitlyLoggedOut(true);
    clearAuthSession();
    expect(isExplicitlyLoggedOut()).toBe(true);
    expect(getStoredToken()).toBeNull();
    expect(getStoredUser()).toBeNull();

    saveAuthSession("tok-456", {
      id: "u2",
      username: "rec",
      full_name: "Recipient",
      email: null,
      role: "RECIPIENT",
      status: "ACTIVE",
      recipient_code: "RCP-100",
      vessel_or_unit: null,
      last_login_at: null,
    });
    expect(isExplicitlyLoggedOut()).toBe(false);
    expect(getStoredToken()).toBe("tok-456");
  });
});
