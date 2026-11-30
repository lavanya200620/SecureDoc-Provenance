import { beforeEach, describe, expect, it, vi } from "vitest";

const sqliteMocks = vi.hoisted(() => {
  const connMock = {
    isDBOpen: vi.fn(async () => ({ result: true })),
    open: vi.fn(async () => undefined),
    close: vi.fn(async () => undefined),
    execute: vi.fn(async () => ({ changes: { changes: 0 } })),
    run: vi.fn(async () => ({ changes: { changes: 1 } })),
    query: vi.fn(async () => ({ values: [] as Array<{ v: string }> })),
  };
  return {
    connMock,
    isConnection: vi.fn(async () => ({ result: false })),
    retrieveConnection: vi.fn(async () => connMock),
    createConnection: vi.fn(async () => connMock),
    checkConnectionsConsistency: vi.fn(async () => ({ result: true })),
  };
});

vi.mock("@capacitor/core", () => ({
  Capacitor: {
    isNativePlatform: () => true,
    isPluginAvailable: (name: string) => name === "CapacitorSQLite",
  },
}));

vi.mock("@capacitor-community/sqlite", () => ({
  CapacitorSQLite: {},
  SQLiteConnection: class {
    isConnection = sqliteMocks.isConnection;
    retrieveConnection = sqliteMocks.retrieveConnection;
    createConnection = sqliteMocks.createConnection;
    checkConnectionsConsistency = sqliteMocks.checkConnectionsConsistency;
  },
}));

import {
  getSharedSqliteKvConnection,
  offlineStore,
  resetSqliteConnectionStateForTests,
} from "../storage/offlineStore";

describe("SQLite Shared Connection Manager (provenance_guard_offline)", () => {
  beforeEach(() => {
    resetSqliteConnectionStateForTests();
    vi.clearAllMocks();
    sqliteMocks.isConnection.mockResolvedValue({ result: false });
    sqliteMocks.connMock.isDBOpen.mockResolvedValue({ result: false });
  });

  it("creates connection once on initial open and reuses it on repeated calls", async () => {
    const c1 = await getSharedSqliteKvConnection();
    sqliteMocks.connMock.isDBOpen.mockResolvedValue({ result: true });
    const c2 = await getSharedSqliteKvConnection();

    expect(c1).toBe(c2);
    expect(sqliteMocks.createConnection).toHaveBeenCalledTimes(1);
    expect(sqliteMocks.connMock.open).toHaveBeenCalledTimes(1);
    expect(sqliteMocks.connMock.close).not.toHaveBeenCalled();
  });

  it("retrieves existing native connection instead of calling createConnection after WebView reload", async () => {
    sqliteMocks.isConnection.mockResolvedValue({ result: true });
    sqliteMocks.connMock.isDBOpen.mockResolvedValue({ result: true });

    const conn = await getSharedSqliteKvConnection();
    expect(conn).toBe(sqliteMocks.connMock);
    expect(sqliteMocks.retrieveConnection).toHaveBeenCalledWith("provenance_guard_offline", false);
    expect(sqliteMocks.createConnection).not.toHaveBeenCalled();
    expect(sqliteMocks.connMock.open).not.toHaveBeenCalled();
  });

  it("deduplicates simultaneous initialization calls", async () => {
    const [a, b, c] = await Promise.all([
      getSharedSqliteKvConnection(),
      getSharedSqliteKvConnection(),
      getSharedSqliteKvConnection(),
    ]);

    expect(a).toBe(b);
    expect(b).toBe(c);
    expect(sqliteMocks.createConnection).toHaveBeenCalledTimes(1);
  });

  it("serializes download history save and multiple successive queries without closing shared connection", async () => {
    sqliteMocks.connMock.isDBOpen.mockResolvedValue({ result: true });
    const record = {
      id: "dl-1",
      ownerKey: "REC001",
      roleFolder: "Recipient" as const,
      categoryFolder: "Decrypted" as const,
      documentId: "doc-1",
      documentCode: "DOC-001",
      documentTitle: "Confidential Report",
      filename: "report.pdf",
      fileExtension: "PDF",
      mimeType: "application/pdf",
      byteSize: 2048,
      storageLocation: "Download/ProvenanceGuard/Recipient/Decrypted/",
      relativePath: "Download/ProvenanceGuard/Recipient/Decrypted/report.pdf",
      status: "SAVED" as const,
      downloadedAt: new Date().toISOString(),
    };

    sqliteMocks.connMock.query.mockResolvedValue({
      values: [{ v: JSON.stringify(record) }],
    });

    await Promise.all([
      offlineStore.saveDownloadRecord(record),
      offlineStore.listDownloadRecords("REC001"),
      offlineStore.deleteDownloadRecord("dl-2"),
    ]);

    const history = await offlineStore.listDownloadRecords("REC001");
    expect(history).toHaveLength(1);
    expect(history[0].filename).toBe("report.pdf");
    expect(sqliteMocks.connMock.close).not.toHaveBeenCalled();
  });

  it("recovers cleanly if native connection was closed on Android resume", async () => {
    sqliteMocks.connMock.isDBOpen.mockResolvedValue({ result: true });
    sqliteMocks.connMock.query
      .mockRejectedValueOnce(new Error("Database provenance_guard_offline is not opened"))
      .mockResolvedValueOnce({ values: [] });

    const list = await offlineStore.listDownloadRecords("REC001");
    expect(list).toEqual([]);
    expect(sqliteMocks.checkConnectionsConsistency).toHaveBeenCalledTimes(2);
  });
});
