import { describe, expect, it } from "vitest";
import { formatDateTime } from "./format";
import { deviceName, failureText } from "./readable";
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
