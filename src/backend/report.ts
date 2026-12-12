/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import type { Collector } from "./collector.js";
import type { Store } from "./store.js";
import { milestoneOf } from "../shared/types.js";

const DAY = 86_400_000;
const WEEK = 7 * DAY;
const LAST_KEY = "lastWeeklyAt";

/** Monday 07:00 UTC of the week `now` falls in, or of the week before. */
export function weeklyDue(now: number): number {
  const d = new Date(now);
  const sinceMonday = (d.getUTCDay() + 6) % 7;
  const monday = Date.UTC(
    d.getUTCFullYear(),
    d.getUTCMonth(),
    d.getUTCDate() - sinceMonday,
    7,
  );
  return monday <= now ? monday : monday - WEEK;
}

export interface WeekStats {
  attempts: number;
  previous: number | null;
  addresses: number;
  countries: number;
  top: Array<{ cc: string; count: number }>;
  blocks: number;
  autoBlocks: number;
  busiest: { name: string; count: number } | null;
}

/** "+12 %" or "−40 %" against the week before, or "" with nothing to compare. */
export function change(now: number, before: number | null): string {
  if (before === null || before === 0) return "";
  const p = Math.round(((now - before) / before) * 100);
  return p === 0
    ? " (same as the week before)"
    : ` (${p > 0 ? "+" : "−"}${Math.abs(p)} % on the week before)`;
}

export function reportText(s: WeekStats): { title: string; body: string } {
  const f = (n: number) => n.toLocaleString("en-US");
  const title = `Doorman weekly: ${f(s.attempts)} attempts`;
  if (s.attempts === 0)
    return {
      title,
      body: "No attacks on your watched hosts in the last seven days.",
    };
  const lines = [
    `${f(s.attempts)} attempts from ${f(s.addresses)} addresses in ${f(s.countries)} countries${change(s.attempts, s.previous)}.`,
  ];
  if (s.top.length)
    lines.push(
      `Most came from ${s.top.map((t) => `${t.cc} (${f(t.count)})`).join(", ")}.`,
    );
  if (s.busiest)
    lines.push(
      `Busiest host: ${s.busiest.name} with ${f(s.busiest.count)} attempts.`,
    );
  if (s.blocks)
    lines.push(
      `${f(s.blocks)} new ${s.blocks === 1 ? "block" : "blocks"}${s.autoBlocks ? `, ${f(s.autoBlocks)} of them automatic` : ""}.`,
    );
  return { title, body: lines.join(" ") };
}

/**
 * Sends each owner of watched hosts a short summary of the last week, once a
 * week from Monday 07:00 UTC. Runs from the hourly schedule, so a server that
 * was down on Monday morning sends it when it comes back. The first run after
 * installing only notes the time, so nobody gets a report of an empty week.
 */
export function createWeeklyReport(deps: {
  ctx: PluginContext;
  store: Store;
  collector: Collector;
}) {
  const { ctx, store, collector } = deps;

  async function stats(ids: number[], now: number): Promise<WeekStats> {
    const since = now - WEEK;
    const days = Number(await ctx.settings.get("retentionDays")) || 30;
    const [week, twoWeeks, bans] = await Promise.all([
      store.summary(ids, since, DAY),
      days >= 14 ? store.attemptsSince(ids, now - 2 * WEEK) : null,
      store.bans(ids),
    ]);
    const fresh = bans.filter((b) => b.createdAt >= since);
    const busiest = week.byHost[0];
    let busiestName: string | null = null;
    if (busiest && ids.length > 1) {
      const host = await ctx.hosts.get(Number(busiest.key)).catch(() => null);
      busiestName = host?.name || host?.ip || `#${busiest.key}`;
    }
    return {
      attempts: week.attempts,
      previous: twoWeeks === null ? null : twoWeeks - week.attempts,
      addresses: week.ips,
      countries: week.countries,
      top: week.byCountry
        .filter((c) => c.key !== "--")
        .slice(0, 3)
        .map((c) => ({ cc: c.key, count: c.count })),
      blocks: fresh.length,
      autoBlocks: fresh.filter((b) => b.reason === "auto").length,
      busiest:
        busiest && busiestName
          ? { name: busiestName, count: busiest.count }
          : null,
    };
  }

  /** Sends the report when one is due. True when it went out. */
  async function run(now = Date.now()): Promise<boolean> {
    const enabled = await ctx.settings.get("weeklyReport");
    if (enabled === false) return false;
    const due = weeklyDue(now);
    const last = Number(await ctx.kv.get(LAST_KEY)) || 0;
    if (!last) {
      await ctx.kv.set(LAST_KEY, now);
      return false;
    }
    if (last >= due) return false;
    await ctx.kv.set(LAST_KEY, now);
    const owners = new Map<string, number[]>();
    for (const h of await collector.enabledHosts())
      owners.set(h.userId, [...(owners.get(h.userId) ?? []), h.hostId]);
    const week = new Date(due).toISOString().slice(0, 10);
    for (const [userId, ids] of owners) {
      try {
        const { title, body } = reportText(await stats(ids, now));
        await ctx.notify.send({
          title,
          body,
          severity: "info",
          category: "doorman.weekly",
          audience: { userId },
          link: { tab: "doorman" },
          dedupeKey: `doorman.weekly.${week}`,
        });
      } catch (e) {
        ctx.log.warn?.(`Could not send the weekly report: ${String(e)}`);
      }
    }
    return true;
  }

  return { run, stats };
}

/**
 * Sends each owner of watched hosts a note when the attempts counted on
 * their hosts pass a round number. The first run only notes where they are.
 */
export function createMilestones(deps: {
  ctx: PluginContext;
  collector: Collector;
}) {
  const { ctx, collector } = deps;
  async function run(): Promise<number> {
    if ((await ctx.settings.get("milestones")) === false) return 0;
    const totals = new Map<string, number>();
    for (const h of await collector.enabledHosts()) {
      const state = await collector.runtime(h.hostId);
      totals.set(h.userId, (totals.get(h.userId) ?? 0) + (state.total ?? 0));
    }
    let sent = 0;
    for (const [userId, total] of totals) {
      const key = `milestone:${userId}`;
      const reached = milestoneOf(total);
      const raw = await ctx.kv.get(key);
      const before = typeof raw === "number" ? raw : null;
      if (before === null) {
        await ctx.kv.set(key, reached);
        continue;
      }
      if (reached <= before) continue;
      await ctx.kv.set(key, reached);
      const f = reached.toLocaleString("en-US");
      await ctx.notify
        .send({
          title: `Doorman counted ${f} attempts`,
          body: `Your watched hosts passed ${f} attacks since Doorman started counting. Each one failed or was turned away.`,
          severity: "success",
          category: "doorman.milestone",
          audience: { userId },
          link: { tab: "doorman" },
          dedupeKey: `doorman.milestone.${userId}.${reached}`,
        })
        .then(() => (sent += 1))
        .catch((e: unknown) =>
          ctx.log.warn?.(`Could not send the milestone: ${String(e)}`),
        );
    }
    return sent;
  }
  return { run };
}
