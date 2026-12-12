/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { useEffect, useSyncExternalStore } from "react";
import {
  useTranslation,
  type DataResult,
  type PluginHostRecord,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import type { HostBadge } from "../shared/types";
import { locale } from "./format";

/** How often the host list's numbers refresh. */
export const BADGE_REFRESH_MS = 60_000;
/** How long to wait after the route refused, e.g. without the view right. */
const REFUSED_RETRY_MS = 10 * 60_000;

/**
 * One fetch of /badges shared by every row of the host list, the context
 * menu and anything else that asks which hosts are watched.
 */
export function createBadgeCache(app: TermixApp) {
  let badges: Map<string, HostBadge> | null = null;
  let loadedAt = 0;
  let retryAt = 0;
  let loading: Promise<void> | null = null;
  const listeners = new Set<() => void>();

  const emit = () => listeners.forEach((l) => l());

  function load(force = false): Promise<void> {
    const now = Date.now();
    if (loading) return loading;
    if (!force && (now < retryAt || now - loadedAt < BADGE_REFRESH_MS))
      return Promise.resolve();
    loading = app.api
      .get<{ badges: HostBadge[] }>("/badges")
      .then(({ data }) => {
        badges = new Map(
          (Array.isArray(data?.badges) ? data.badges : []).map((b) => [
            String(b.hostId),
            b,
          ]),
        );
        loadedAt = Date.now();
        retryAt = 0;
      })
      .catch(() => {
        retryAt = Date.now() + REFUSED_RETRY_MS;
      })
      .finally(() => {
        loading = null;
        emit();
      });
    return loading;
  }

  function subscribe(listener: () => void) {
    listeners.add(listener);
    void load();
    const timer = setInterval(() => void load(), BADGE_REFRESH_MS);
    return () => {
      listeners.delete(listener);
      clearInterval(timer);
    };
  }

  return {
    load,
    subscribe,
    /** The badge of a host, or undefined while nothing is known. */
    get: (hostId: string) => badges?.get(hostId),
    /** Whether the plugin watches the host; null before the first answer. */
    watched: (hostId: string): boolean | null =>
      badges ? badges.has(hostId) : null,
    snapshot: () => badges,
  };
}

export type BadgeCache = ReturnType<typeof createBadgeCache>;

/** A short count for a row: 7, 950, 1.2K, 34K. */
export function shortCount(n: number, language: string): string {
  try {
    return new Intl.NumberFormat(locale(language), {
      notation: "compact",
      maximumFractionDigits: 1,
    }).format(n);
  } catch {
    return String(n);
  }
}

/** What the host list shows for a host: attempts in 24 h, red on a spike. */
export function badgeValue(
  badge: HostBadge | undefined,
  t: (key: string, options?: Record<string, unknown>) => string,
  language: string,
): DataResult {
  if (!badge || badge.day === 0) return null;
  const n = (v: number) => new Intl.NumberFormat(locale(language)).format(v);
  const lines = [
    t("badge.day", { count: badge.day, n: n(badge.day) }),
    t("badge.hour", { count: badge.hour, n: n(badge.hour) }),
  ];
  if (badge.bans)
    lines.push(t("badge.bans", { count: badge.bans, n: n(badge.bans) }));
  if (badge.spike) lines.unshift(t("badge.spike"));
  return {
    shape: "badge",
    label: shortCount(badge.day, language),
    icon: badge.spike ? "ShieldAlert" : "DoorClosed",
    tone: badge.spike ? "bad" : "muted",
    tooltip: `${t("badge.title")}: ${lines.join(" · ")}`,
  };
}

/** The badge hook the shell calls for each host row. */
export function useHostBadge(cache: BadgeCache) {
  return function useAttackBadge(host: PluginHostRecord): DataResult {
    const { t, language } = useTranslation();
    useSyncExternalStore(cache.subscribe, cache.snapshot, cache.snapshot);
    useEffect(() => void cache.load(), []);
    return badgeValue(cache.get(String(host.id)), t, language);
  };
}
