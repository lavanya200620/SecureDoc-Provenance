import { describe, expect, it, vi } from "vitest";
import { adminApi } from "../services/api";

describe("Document upload FormData handling", () => {
  it("sends multipart FormData with file and title without overriding Content-Type to application/json", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: "doc-1", document_code: "DOC-001", title: "Test Doc" }), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      })
    );
    vi.stubGlobal("localStorage", {
      getItem: () => "test-jwt-token",
      setItem: () => {},
      removeItem: () => {},
    });
    vi.stubGlobal("fetch", fetchMock);

    const formData = new FormData();
    formData.append("file", new File(["hello"], "test.txt", { type: "text/plain" }));
    formData.append("title", "Test Doc");

    await adminApi.uploadDocument(formData);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0];
    expect(init.body).toBeInstanceOf(FormData);
    const headers = init.headers as Headers;
    expect(headers.get("Content-Type")).toBeNull();
    expect(headers.get("Authorization")).toBe("Bearer test-jwt-token");

    vi.unstubAllGlobals();
  });
});
