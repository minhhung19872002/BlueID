import { describe, expect, it } from "vitest";
import { formatDate, formatDateTime, fromDateTimeInput, toDateTimeInput } from "./format";
import { deviceName, failureText, streamProblem } from "./readable";
import { fromB64u, toB64u } from "./webauthn";
import en from "./i18n/locales/en.json";
import vi from "./i18n/locales/vi.json";

describe("formatDateTime", () => {
  it("uses the user's time zone and hour cycle", () => {
    const iso = "2026-11-25T01:30:00Z";
    expect(formatDateTime(iso, { locale: "en-GB", timeZone: "Asia/Ho_Chi_Minh", hourCycle: "h23" })).toContain("08:30");
    expect(formatDateTime(iso, { locale: "en-US", timeZone: "America/New_York", hourCycle: "h12" })).toMatch(/8:30\s?PM/);
  });

  it("shows a dash for missing values", () => {
    expect(formatDateTime(null, { locale: "en", timeZone: "UTC", hourCycle: null })).toBe("—");
  });
});

describe("date and time fields", () => {
  it("read and write the person's own time zone, whatever the browser's is", () => {
    expect(toDateTimeInput("2026-11-25T18:30:00Z", "Asia/Ho_Chi_Minh")).toBe("2026-11-26T01:30");
    expect(fromDateTimeInput("2026-11-26T01:30", "Asia/Ho_Chi_Minh")).toBe("2026-11-25T18:30:00.000Z");
    expect(toDateTimeInput("2026-11-25T17:00:00Z", "Asia/Ho_Chi_Minh")).toBe("2026-11-26T00:00");
    expect(formatDate("2026-11-25T18:30:00Z", { locale: "en-GB", timeZone: "Asia/Ho_Chi_Minh", hourCycle: null })).toBe("26 Nov 2026");
  });

  it("keep a year that is still being typed", () => {
    for (const local of ["0002-11-25T10:30", "0202-11-25T10:30"]) {
      expect(toDateTimeInput(fromDateTimeInput(local, "Asia/Ho_Chi_Minh"), "Asia/Ho_Chi_Minh")).toBe(local);
    }
  });

  it("agree around a change of the clocks", () => {
    // New York: 2026-03-08 02:00 → 03:00, 2026-11-01 02:00 → 01:00.
    for (const local of ["2026-03-08T01:30", "2026-03-08T03:30", "2026-03-07T23:00", "2026-11-01T00:30", "2026-11-01T02:30", "2026-07-01T12:00"]) {
      expect(toDateTimeInput(fromDateTimeInput(local, "America/New_York"), "America/New_York")).toBe(local);
    }
  });
});

describe("no page formats dates on its own", () => {
  it("goes through format.ts", () => {
    const pages = import.meta.glob("./**/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
    expect(Object.keys(pages).length).toBeGreaterThan(20);
    expect(Object.entries(pages).filter(([, text]) => /toLocale(Date|Time)?String\(/.test(text)).map(([name]) => name)).toEqual([]);
  });
});

describe("streamProblem", () => {
  it("puts the server's short answers into words", () => {
    const t = ((key: string, o?: { status?: string }) => key + (o?.status ?? "")) as never;
    expect(streamProblem(t, "timeout")).toBe("settings.stream_timeout");
    expect(streamProblem(t, "HTTP 503")).toBe("settings.stream_refused503");
    expect(streamProblem(t, "unreachable: ConnectionError")).toBe("settings.stream_unreachable");
  });
});

function keys(o: object, prefix = ""): string[] {
  return Object.entries(o).flatMap(([k, v]) => (typeof v === "object" && v !== null ? keys(v as object, `${prefix}${k}.`) : [`${prefix}${k}`]));
}

describe("translations", () => {
  it("vi has exactly the en keys, at every level", () => {
    expect(keys(vi).sort()).toEqual(keys(en).sort());
  });
});

describe("what people read instead of technical strings (BUG-201)", () => {
  const t = ((k: string, o?: Record<string, string>) => {
    const v = k.split(".").reduce<unknown>((x, p) => (x as Record<string, unknown> | undefined)?.[p], en) as string | undefined;
    return (v ?? o?.defaultValue ?? k).replace(/\{\{(\w+)\}\}/g, (_, n: string) => o?.[n] ?? "");
  }) as unknown as Parameters<typeof deviceName>[0];

  it.each([
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36", "Chrome on Windows"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0", "Edge on Windows"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", "Safari on iOS"],
    ["Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Mobile Safari/537.36", "Chrome on Android"],
    ["Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux"],
    ["BlueDrive-Desktop/1.4", "BlueDrive-Desktop/1.4"],
  ])("%s", (ua, name) => expect(deviceName(t, ua)).toBe(name));

  it("says why in words and keeps a code it does not know", () => {
    expect(failureText(t, "bad_password")).toBe("wrong password");
    expect(failureText(t, "passkey_challenge_reused")).toBe("passkey not accepted");
    expect(failureText(t, "oidc_nonce")).toBe("oidc_nonce");
  });
});

describe("base64url for WebAuthn", () => {
  it("round-trips bytes without padding and with the URL alphabet", () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0x00, 0x3e, 0x3f]);
    const s = toB64u(bytes.buffer);
    expect(s).toBe("-_8APj8");
    expect(new Uint8Array(fromB64u(s))).toEqual(bytes);
  });
});
