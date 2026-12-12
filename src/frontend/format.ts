/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
/** Small helpers for showing numbers, countries and times in the user's language. */

export function locale(language: string | undefined): string {
  return (language || "en").replace("_", "-");
}

const names = new Map<string, Intl.DisplayNames | null>();

/** The country's name in the user's language, or its code when the browser has none. */
export function countryName(
  cc: string | null | undefined,
  language: string,
  unknown: string,
): string {
  if (!cc || cc === "--") return unknown;
  const lang = locale(language);
  if (!names.has(lang)) {
    try {
      names.set(lang, new Intl.DisplayNames([lang, "en"], { type: "region" }));
    } catch {
      names.set(lang, null);
    }
  }
  try {
    return names.get(lang)?.of(cc) ?? cc;
  } catch {
    return cc;
  }
}

export function formatNumber(n: number, language: string): string {
  try {
    return new Intl.NumberFormat(locale(language), {
      notation: n >= 100_000 ? "compact" : "standard",
    }).format(n);
  } catch {
    return String(n);
  }
}

type T = (key: string, options?: Record<string, unknown>) => string;

/** "just now", "5 min ago", "3 h ago", "2 d ago". */
export function ago(at: number, now: number, t: T): string {
  const s = Math.max(0, now - at) / 1000;
  if (s < 60) return t("tab.ago.now");
  if (s < 3600) return t("tab.ago.minutes", { count: Math.floor(s / 60) });
  if (s < 86_400) return t("tab.ago.hours", { count: Math.floor(s / 3600) });
  return t("tab.ago.days", { count: Math.floor(s / 86_400) });
}

export function clockTime(
  at: number,
  language: string,
  withDate: boolean,
): string {
  try {
    return new Intl.DateTimeFormat(locale(language), {
      ...(withDate ? { day: "2-digit", month: "2-digit" } : {}),
      hour: "2-digit",
      minute: "2-digit",
    }).format(new Date(at));
  } catch {
    return new Date(at).toISOString().slice(withDate ? 5 : 11, 16);
  }
}

/** The message of a failed API call: the route's own error when it sent one. */
export function errorText(error: unknown): string {
  const e = error as {
    response?: { data?: { error?: string } };
    message?: string;
  };
  return e?.response?.data?.error ?? e?.message ?? String(error);
}

/** What an attempt tried, as people read it: honeypot logins as "user / password". */
export function detailText(detail: string): string {
  return detail.includes("\t") ? detail.replace(/\t/g, " / ") : detail;
}
