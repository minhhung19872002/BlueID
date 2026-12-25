// Dates and times shown to a person are in their own time zone and hour cycle (lesson 11).

export interface DisplayPrefs {
  locale: string;
  timeZone: string;
  hourCycle: "h12" | "h23" | null;
}

export function formatDateTime(iso: string | null, p: DisplayPrefs): string {
  if (!iso) {
    return "—";
  }
  return new Intl.DateTimeFormat(p.locale, {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: p.timeZone,
    ...(p.hourCycle ? { hourCycle: p.hourCycle } : {}),
  }).format(new Date(iso));
}

/** A day without the time, in the person's own time zone. */
export function formatDate(iso: string | null, p: DisplayPrefs): string {
  return iso ? new Intl.DateTimeFormat(p.locale, { dateStyle: "medium", timeZone: p.timeZone }).format(new Date(iso)) : "—";
}

/** An instant as the value of a datetime-local field, in the person's own time zone (the browser's may be another one). */
export function toDateTimeInput(iso: string, timeZone: string): string {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
  }).formatToParts(new Date(iso));
  const of = (type: string) => parts.find((x) => x.type === type)?.value ?? "";
  // Four digits: while a year is typed the field holds 0002, 0020, 0202 …, and "2-11-25" would empty it.
  return `${of("year").padStart(4, "0")}-${of("month")}-${of("day")}T${of("hour")}:${of("minute")}`;
}

/** The instant a person means by the value of a datetime-local field, read in their own time zone. */
export function fromDateTimeInput(value: string, timeZone: string): string {
  const wanted = Date.parse(`${value}Z`);
  let at = wanted;
  // The offset depends on the instant itself: a second round settles the hours around a change of the clocks.
  for (let i = 0; i < 2; i++) {
    at += wanted - Date.parse(`${toDateTimeInput(new Date(at).toISOString(), timeZone)}Z`);
  }
  return new Date(at).toISOString();
}

/** Gigabytes with one digit after the point, in the person's number format. */
export function formatGigabytes(bytes: number | null, p: DisplayPrefs): string {
  return bytes === null ? "—" : new Intl.NumberFormat(p.locale, { style: "unit", unit: "gigabyte", maximumFractionDigits: 1 }).format(bytes / 2 ** 30);
}

/** IANA zones the browser knows (Intl.supportedValuesOf), with UTC first. */
export function timeZones(): string[] {
  const all = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? [];
  return ["UTC", ...all.filter((z) => z !== "UTC")];
}
