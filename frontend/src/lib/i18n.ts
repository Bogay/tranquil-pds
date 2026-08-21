import {
  _,
  getLocaleFromNavigator,
  init,
  locale,
  register,
  waitLocale,
} from "svelte-i18n";

const LOCALE_STORAGE_KEY = "tranquil-pds-locale";
const SESSION_STORAGE_KEY = "tranquil_pds_session";

const SUPPORTED_LOCALES = ["en", "zh", "ja", "ko", "sv", "fi", "fr"] as const;
export type SupportedLocale = typeof SUPPORTED_LOCALES[number];

function isSupportedLocale(value: unknown): value is SupportedLocale {
  return typeof value === "string" &&
    SUPPORTED_LOCALES.includes(value as SupportedLocale);
}

export const localeNames: Record<SupportedLocale, string> = {
  en: "English",
  zh: "中文",
  ja: "日本語",
  ko: "한국어",
  sv: "Svenska",
  fi: "Suomi",
  fr: "Français",
};

register("en", () => import("../locales/en.json"));
register("zh", () => import("../locales/zh.json"));
register("ja", () => import("../locales/ja.json"));
register("ko", () => import("../locales/ko.json"));
register("sv", () => import("../locales/sv.json"));
register("fi", () => import("../locales/fi.json"));
register("fr", () => import("../locales/fr.json"));

function getSessionPreferredLocale(): SupportedLocale | null {
  try {
    const raw = localStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "preferredLocale" in parsed &&
      isSupportedLocale((parsed as { preferredLocale?: unknown }).preferredLocale)
    ) {
      return (parsed as { preferredLocale: SupportedLocale }).preferredLocale;
    }
  } catch {
    // Ignore malformed stored session when determining initial locale
  }
  return null;
}

function getInitialLocale(): SupportedLocale {
  const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
  if (isSupportedLocale(stored)) {
    return stored;
  }

  const sessionLocale = getSessionPreferredLocale();
  if (sessionLocale) {
    return sessionLocale;
  }

  const browserLocale = getLocaleFromNavigator();
  if (browserLocale) {
    const lang = browserLocale.split("-")[0];
    if (isSupportedLocale(lang)) {
      return lang;
    }
  }

  return "en";
}

export async function initI18n(): Promise<void> {
  const initialLocale = getInitialLocale();
  await init({
    fallbackLocale: "en",
    initialLocale,
  });
  await waitLocale(initialLocale);
}

export async function setLocale(newLocale: SupportedLocale): Promise<void> {
  if (!isSupportedLocale(newLocale)) {
    return;
  }
  await locale.set(newLocale);
  await waitLocale(newLocale);
  localStorage.setItem(LOCALE_STORAGE_KEY, newLocale);
  document.documentElement.lang = newLocale;
}

export function getSupportedLocales(): SupportedLocale[] {
  return [...SUPPORTED_LOCALES];
}

export { _, locale };
