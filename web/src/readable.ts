import type { TFunction } from "i18next";

/** "Chrome on Windows" from a user agent, named as in BlueID's mails (SecurityNotices.Device); null when nothing in it is known. */
export function deviceParts(userAgent: string): { browser: string | null; system: string | null } {
  const has = (s: string) => userAgent.includes(s);
  const browser = has("Edg/") || has("EdgA/") || has("EdgiOS/") ? "Edge" : has("OPR/") ? "Opera" : has("Firefox/") || has("FxiOS/") ? "Firefox"
    : has("Chrome/") || has("CriOS/") ? "Chrome" : has("Safari/") ? "Safari" : null;
  // Order matters: Android says Linux too, and an iPhone says Mac OS X.
  const system = has("Android") ? "Android" : has("iPhone") || has("iPad") ? "iOS" : has("Windows") ? "Windows" : has("Mac OS X") || has("Macintosh") ? "macOS"
    : has("Linux") ? "Linux" : null;
  return { browser, system };
}

/** A device a person recognises. What is no browser (an app, a script) keeps the name it gave itself. */
export function deviceName(t: TFunction, userAgent: string | null): string {
  if (!userAgent) return "—";
  const { browser, system } = deviceParts(userAgent);
  return browser && system ? t("device.on", { browser, system }) : browser ?? (userAgent.startsWith("Mozilla/") && system ? system : userAgent);
}

/** Why a sign-in was refused, in words. Codes that only an administrator can act on keep their name (they search the log by it). */
export function failureText(t: TFunction, code: string): string {
  const known = code.startsWith("passkey_") ? "passkey" : code;
  return t(`failure.${known}`, { defaultValue: code });
}

/** An administrator role by its name; an organisation's own role keeps its code where only the code is known. */
export function roleName(t: TFunction, code: string): string {
  return t(`role.${code}`, { defaultValue: code });
}

/** What a role's permission lets its holder do. */
export function permissionName(t: TFunction, permission: string): string {
  return t(`permission.${permission.replaceAll(".", "_")}`, { defaultValue: permission });
}

/** Why a log stream could not deliver: the server says "timeout", "HTTP 503" or "unreachable: <reason>". */
export function streamProblem(t: TFunction, error: string): string {
  if (error === "timeout") {
    return t("settings.stream_timeout");
  }
  const status = /^HTTP (\d{3})$/.exec(error)?.[1];
  return status ? t("settings.stream_refused", { status }) : error.startsWith("unreachable") ? t("settings.stream_unreachable") : error;
}
