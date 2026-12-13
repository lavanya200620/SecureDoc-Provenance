const IST_FORMATTER = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Asia/Kolkata",
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: true,
});

const IST_SHORT_FORMATTER = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Asia/Kolkata",
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: true,
});

const IST_INPUT_FORMATTER = new Intl.DateTimeFormat("en-CA", {
  timeZone: "Asia/Kolkata",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

export function parseUtcDate(value?: string | Date | null): Date | null {
  if (!value) return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  const raw = String(value).trim();
  if (!raw) return null;
  // Treat timezone-naive ISO timestamps from backend SQLite as UTC rather than browser local time.
  const hasExplicitZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw);
  const normalized =
    !hasExplicitZone && /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(raw)
      ? `${raw.replace(" ", "T")}Z`
      : raw;
  const dt = new Date(normalized);
  return Number.isNaN(dt.getTime()) ? null : dt;
}

export function formatIst(value?: string | Date | null): string {
  if (!value) return "—";
  const dt = parseUtcDate(value);
  if (!dt) return String(value);
  return `${IST_FORMATTER.format(dt)} IST`.replace(/\bam\b/i, "AM").replace(/\bpm\b/i, "PM");
}

export function formatIstShort(value?: string | Date | null): string {
  if (!value) return "—";
  const dt = parseUtcDate(value);
  if (!dt) return String(value);
  return `${IST_SHORT_FORMATTER.format(dt)} IST`.replace(/\bam\b/i, "AM").replace(/\bpm\b/i, "PM");
}

export function istInputToUtcIso(istLocalValue: string): string | null {
  const trimmed = istLocalValue.trim();
  if (!trimmed) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(trimmed);
  if (!match) return null;
  const [, y, m, d, hh, mm, ss = "00"] = match;
  const dt = new Date(`${y}-${m}-${d}T${hh}:${mm}:${ss}+05:30`);
  if (Number.isNaN(dt.getTime())) return null;
  return dt.toISOString();
}

export function utcIsoToIstInput(value?: string | Date | null): string {
  const dt = parseUtcDate(value);
  if (!dt) return "";
  const parts = IST_INPUT_FORMATTER.formatToParts(dt);
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "";
  const hour = get("hour") === "24" ? "00" : get("hour");
  return `${get("year")}-${get("month")}-${get("day")}T${hour}:${get("minute")}`;
}

export function formatRemainingValidity(
  expiresAt?: string | Date | null,
  nowMs: number = Date.now()
): string {
  if (!expiresAt) return "Pending Admin Expiry";
  const dt = parseUtcDate(expiresAt);
  if (!dt) return "Invalid expiry";
  const diffMs = dt.getTime() - nowMs;
  if (diffMs <= 0) return "Expired";
  const totalMinutes = Math.floor(diffMs / 60000);
  const days = Math.floor(totalMinutes / (60 * 24));
  const hours = Math.floor((totalMinutes % (60 * 24)) / 60);
  const mins = totalMinutes % 60;
  if (days > 0) return `${days}d ${hours}h remaining`;
  if (hours > 0) return `${hours}h ${mins}m remaining`;
  if (mins > 0) return `${mins}m remaining`;
  return "< 1m remaining";
}
