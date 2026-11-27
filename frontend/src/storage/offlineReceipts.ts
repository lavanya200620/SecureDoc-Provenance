import type { DecryptionReceiptCreate } from "../types/domain";

export interface OfflineReceiptRecord {
  receipt: DecryptionReceiptCreate;
  documentCode: string;
  syncStatus: "QUEUED_OFFLINE" | "SYNCED_VERIFIED" | "REJECTED";
  errorMessage?: string;
}

function queueKey(recipientCode: string): string {
  return `mpg_offline_receipts_${recipientCode}`;
}

function seqKey(deviceIdentifier: string): string {
  return `mpg_device_seq_${deviceIdentifier}`;
}

export function allocateNextDeviceSequence(deviceIdentifier: string): number {
  const current = Number(localStorage.getItem(seqKey(deviceIdentifier)) ?? "0");
  const next = Number.isFinite(current) && current >= 0 ? current + 1 : 1;
  localStorage.setItem(seqKey(deviceIdentifier), String(next));
  return next;
}

export function loadOfflineReceipts(recipientCode: string): OfflineReceiptRecord[] {
  const raw = localStorage.getItem(queueKey(recipientCode));
  if (!raw) return [];
  try {
    return JSON.parse(raw) as OfflineReceiptRecord[];
  } catch {
    return [];
  }
}

export function saveOfflineReceipts(
  recipientCode: string,
  records: OfflineReceiptRecord[]
): void {
  localStorage.setItem(queueKey(recipientCode), JSON.stringify(records));
}

export function appendOfflineReceipt(
  recipientCode: string,
  record: OfflineReceiptRecord
): OfflineReceiptRecord[] {
  const existing = loadOfflineReceipts(recipientCode);
  const updated = [record, ...existing];
  saveOfflineReceipts(recipientCode, updated);
  return updated;
}
