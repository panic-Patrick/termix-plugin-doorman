/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Request, Response, Router } from "express";
import { banCovers, type BanDeps } from "./ban.js";
import { yearOf } from "./calendar.js";
import { isPublicIp, parseIp } from "./ip.js";
import { hostIdOf, visibleHosts } from "./routes.js";
import {
  RANGES,
  RANGE_MS,
  serviceGroups,
  splitCredentials,
  TARGETED_MIN_GROUPS,
  type CountRow,
  type HoneypotStats,
  type Range,
  type TargetedRow,
  type YearCalendar,
} from "../shared/types.js";

const TOP = 15;

/** Counts into a sorted top list. */
function top(map: Map<string, number>, n = TOP): CountRow[] {
  return [...map]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key))
    .slice(0, n);
}

/**
 * Routes that look across the attempts: targeted attacks, the honeypot and
 * the year view.
 */
export function registerInsightRoutes(router: Router, deps: BanDeps): void {
  const { ctx, store, collector } = deps;

  /** The hosts and time range of a request; a 404 and null for an unknown host. */
  async function scopeOf(req: Request, res: Response) {
    const range: Range = (RANGES as readonly string[]).includes(
      String(req.query.range),
    )
      ? (String(req.query.range) as Range)
      : "24h";
    const hosts = await visibleHosts(deps);
    let ids = [...hosts.keys()];
    if (req.query.hostId !== undefined && req.query.hostId !== "all") {
      const only = hostIdOf(req.query.hostId);
      if (only === null || !hosts.has(only)) {
        res.status(404).json({ error: "Unknown host" });
        return null;
      }
      ids = [only];
    }
    const now = Date.now();
    return { ids, hosts, now, since: now - RANGE_MS[range] };
  }

  const providerOf = (raw: string) => {
    const ip = parseIp(raw);
    return ip && deps.asn && isPublicIp(ip) ? deps.asn.lookup(ip) : null;
  };

  /**
   * @openapi
   * /plugin-api/doorman/targeted:
   *   get:
   *     summary: Addresses that tried logins on more than one service in the time range, known scanners left out
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *           enum: [1h, 24h, 7d, 30d]
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: The addresses, most services first
   *       404:
   *         description: The host is not watched or not visible to the caller
   */
  router.get("/targeted", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const ips = await store.targetedIps(scope.ids, scope.since, 300);
    const noise = deps.noise ? await deps.noise() : null;
    const [rows, bans] = await Promise.all([
      store.ipBreakdown(scope.ids, scope.since, ips),
      store.bans(scope.ids),
    ]);
    const by = new Map<
      string,
      {
        ip: string;
        country: string | null;
        kinds: Set<string>;
        hosts: Map<number, number>;
        details: Map<string, { kind: string; detail: string; count: number }>;
        count: number;
        firstAt: number;
        lastAt: number;
      }
    >();
    for (const r of rows) {
      const row = by.get(r.ip) ?? {
        ip: r.ip,
        country: r.country,
        kinds: new Set<string>(),
        hosts: new Map<number, number>(),
        details: new Map(),
        count: 0,
        firstAt: r.firstAt,
        lastAt: r.lastAt,
      };
      row.kinds.add(r.kind);
      row.hosts.set(r.hostId, (row.hosts.get(r.hostId) ?? 0) + r.count);
      if (r.detail) {
        const key = `${r.kind}|${r.detail}`;
        const d = row.details.get(key) ?? {
          kind: r.kind,
          detail: r.detail,
          count: 0,
        };
        d.count += r.count;
        row.details.set(key, d);
      }
      row.count += r.count;
      row.firstAt = Math.min(row.firstAt, r.firstAt);
      row.lastAt = Math.max(row.lastAt, r.lastAt);
      row.country ??= r.country;
      by.set(r.ip, row);
    }
    const out: TargetedRow[] = [];
    for (const r of by.values()) {
      const groups = serviceGroups(r.kinds);
      if (groups.length < TARGETED_MIN_GROUPS || noise?.scanner(r.ip)) continue;
      out.push({
        ip: r.ip,
        country: r.country,
        provider: providerOf(r.ip),
        groups,
        count: r.count,
        hosts: [...r.hosts]
          .map(([hostId, count]) => ({ hostId, count }))
          .sort((a, b) => b.count - a.count),
        details: [...r.details.values()]
          .sort((a, b) => b.count - a.count)
          .slice(0, 8),
        firstAt: r.firstAt,
        lastAt: r.lastAt,
        bannedOn: [
          ...new Set(
            bans.filter((b) => banCovers(b.ip, r.ip)).map((b) => b.hostId),
          ),
        ],
      });
    }
    out.sort(
      (a, b) =>
        b.groups.length - a.groups.length ||
        b.count - a.count ||
        a.ip.localeCompare(b.ip),
    );
    res.json({ now: scope.now, rows: out.slice(0, 200) });
  });

  /**
   * @openapi
   * /plugin-api/doorman/honeypot:
   *   get:
   *     summary: What attackers tried and typed in a honeypot (Cowrie) in the time range
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *           enum: [1h, 24h, 7d, 30d]
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: User names, passwords, pairs and commands, most first
   *       404:
   *         description: The host is not watched or not visible to the caller
   */
  router.get("/honeypot", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const [creds, commands, recent, ips] = await Promise.all([
      store.detailTotals(scope.ids, scope.since, ["honeypot"], 5_000),
      store.detailTotals(scope.ids, scope.since, ["command"], 200),
      store.recentOf(scope.ids, scope.since, "command", 40),
      store.ipTotals(scope.ids, scope.since, ["honeypot"]),
    ]);
    const users = new Map<string, number>();
    const passwords = new Map<string, number>();
    const pairs = new Map<string, number>();
    let attempts = 0;
    for (const c of creds) {
      const { user, password } = splitCredentials(c.detail);
      attempts += c.count;
      users.set(user, (users.get(user) ?? 0) + c.count);
      passwords.set(password, (passwords.get(password) ?? 0) + c.count);
      pairs.set(
        `${user} / ${password}`,
        (pairs.get(`${user} / ${password}`) ?? 0) + c.count,
      );
    }
    const hosts: HoneypotStats["hosts"] = [];
    for (const id of scope.ids) {
      const sources = ((await collector.runtime(id)).sources ?? []).filter(
        (s) => s.startsWith("honeypot:"),
      );
      if (sources.length)
        hosts.push({ hostId: id, name: String(scope.hosts.get(id)), sources });
    }
    const stats: HoneypotStats = {
      attempts,
      addresses: ips.length,
      commandCount: commands.reduce((n, c) => n + c.count, 0),
      users: top(users),
      passwords: top(passwords),
      pairs: top(pairs),
      commands: commands
        .slice(0, 25)
        .map((c) => ({ key: c.detail, count: c.count })),
      recent: recent.map((e) => ({
        at: e.at,
        hostId: e.hostId,
        ip: e.ip,
        country: e.country,
        command: e.detail,
      })),
      ips: ips.slice(0, 10),
      hosts,
    };
    res.json({ now: scope.now, stats });
  });

  /**
   * @openapi
   * /plugin-api/doorman/calendar:
   *   get:
   *     summary: Attempts per day over the last year, for the year view
   *     description: >
   *       Days are counted as the hosts are read and kept apart from the
   *       events, so they go back further than the time Doorman keeps
   *       attempts.
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: Days with attempts, oldest first
   *       404:
   *         description: The host is not watched or not visible to the caller
   */
  router.get("/calendar", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const year: YearCalendar = await yearOf(ctx, scope.ids, scope.now);
    res.json({ now: scope.now, ...year });
  });
}
