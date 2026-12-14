import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./locales/en.json";
import vi from "./locales/vi.json";

export const languages = ["en", "vi"] as const;
export type Language = (typeof languages)[number];

/** Right-to-left scripts; the layout uses logical properties so adding such a language needs only its file. */
const rtl = new Set(["ar", "he", "fa", "ur"]);

export function isRtl(lang: string): boolean {
  return rtl.has(lang.split("-")[0] ?? lang);
}

/** The person's own setting, else English (docs/00 D80): neither the tenant default nor the browser chooses for them. */
export function pickLanguage(userLocale: string | null): Language {
  const base = userLocale?.split("-")[0];
  return languages.find((l) => l === base) ?? "en";
}

void i18n.use(initReactI18next).init({
  resources: { en: { translation: en }, vi: { translation: vi } },
  lng: pickLanguage(null),
  fallbackLng: "en",
  interpolation: { escapeValue: false },
});

export default i18n;
