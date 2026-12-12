/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { ATTACK_KINDS, type LogEvent } from "./parse.js";
import type { Store } from "./store.js";

const DAY = 86_400_000;
/** Days kept per host: a bit more than a year, for the year view. */
export const KEEP_DAYS = 400;

/** Attempts per UTC day on one host, kept apart from the events, so they outlive them. */
export interface DayBook {
  since: number;
  /** Start of the day (epoch ms) as text, to attempts. */
  days: Record<string, number>;
}

const key = (hostId: number) => `days:${hostId}`;

export async function readBook(
  ctx: PluginContext,
  hostId: number,
): Promise<DayBook | null> {
  const raw = (await ctx.kv.get(key(hostId))) as DayBook | null;
  return raw && typeof raw === "object" && raw.days ? raw : null;
}

/** Adds a reading's attempts to the book and drops days past the limit. */
export function addToBook(
  book: DayBook,
  rows: Array<Pick<LogEvent, "at" | "count" | "kind">>,
  now: number,
): DayBook {
  const days = { ...book.days };
  for (const r of rows) {
    if (!ATTACK_KINDS.includes(r.kind)) continue;
    const day = String(r.at - (r.at % DAY));
    days[day] = (days[day] ?? 0) + r.count;
  }
  const oldest = now - KEEP_DAYS * DAY;
  for (const d of Object.keys(days)) if (Number(d) < oldest) delete days[d];
  return { since: book.since, days };
}

/**
 * Counts a host's new attempts by day. The first time, the book starts
 * from what the events still hold, before this reading is stored.
 */
export async function bookDays(
  ctx: PluginContext,
  store: Store,
  hostId: number,
  rows: Array<Pick<LogEvent, "at" | "count" | "kind">>,
  now: number,
): Promise<void> {
  let book = await readBook(ctx, hostId);
  const known = !!book;
  if (!book) {
    const old = await store.dayTotals([hostId], now - KEEP_DAYS * DAY);
    book = {
      since: old.length ? old[0]!.t : now - (now % DAY),
      days: Object.fromEntries(old.map((d) => [String(d.t), d.count])),
    };
  }
  if (known && !rows.length) return;
  await ctx.kv.set(key(hostId), addToBook(book, rows, now));
}

/** The days of several hosts added up, oldest first. */
export async function yearOf(
  ctx: PluginContext,
  hostIds: number[],
  now: number,
): Promise<{ days: Array<[number, number]>; since: number | null }> {
  const sum = new Map<number, number>();
  let since: number | null = null;
  const oldest = now - 371 * DAY;
  for (const id of hostIds) {
    const book = await readBook(ctx, id);
    if (!book) continue;
    since = since === null ? book.since : Math.min(since, book.since);
    for (const [d, n] of Object.entries(book.days)) {
      const t = Number(d);
      if (t >= oldest) sum.set(t, (sum.get(t) ?? 0) + n);
    }
  }
  return {
    days: [...sum].sort((a, b) => a[0] - b[0]),
    since,
  };
}
