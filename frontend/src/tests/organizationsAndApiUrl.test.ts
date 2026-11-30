import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  authApi,
  getApiBaseUrl,
  parseOrganizationsPayload,
} from "../services/api";
import { getStoredUser, isValidStoredUser } from "../services/authStorage";

describe("Organizations API Parsing & Mobile URL Safety", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("parses direct array and wrapped organizations payloads", () => {
    const direct = parseOrganizationsPayload([
      { id: "org-1", organization_name: "Alpha Org", industry_type: "Corporate" },
    ]);
    expect(direct).toHaveLength(1);
    expect(direct[0].organization_name).toBe("Alpha Org");

    const wrapped = parseOrganizationsPayload({
      organizations: [{ id: "org-2", organization_name: "Beta Org", industry_type: "Legal" }],
    });
    expect(wrapped).toHaveLength(1);
    expect(wrapped[0].id).toBe("org-2");
  });

  it("rejects non-array / empty object payloads instead of crashing .filter()", () => {
    expect(() => parseOrganizationsPayload({})).toThrow(ApiError);
    expect(() => parseOrganizationsPayload({ detail: "err" })).toThrow(ApiError);
    expect(() => parseOrganizationsPayload("<html></html>")).toThrow(ApiError);
  });

  it("rejects text/html Capacitor fallback response on /auth/organizations", async () => {
    vi.stubGlobal("localStorage", {
      getItem: () => null,
      setItem: () => undefined,
      removeItem: () => undefined,
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("<!doctype html><html></html>", {
        status: 200,
        headers: { "Content-Type": "text/html" },
      })
    );

    await expect(authApi.listOrganizations()).rejects.toThrow(ApiError);
  });

  it("preserves /api/v1 default in browser web mode", () => {
    expect(getApiBaseUrl()).toBe("/api/v1");
  });

  it("rejects empty or malformed stored user objects at startup", () => {
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => (k === "mpg_user" ? "{}" : null),
      setItem: () => undefined,
      removeItem: () => undefined,
    });
    expect(isValidStoredUser({})).toBe(false);
    expect(isValidStoredUser({ id: "u1", role: "RECIPIENT" })).toBe(true);
    expect(getStoredUser()).toBeNull();
  });
});
