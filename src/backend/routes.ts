/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Request, Response, Router } from "express";
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { HostScriptError } from "@termix-ssh/plugin-sdk/host-scripts";
import { CENTROIDS } from "../shared/centroids.js";
import {
  ATTACKER_SORTS,
  LAPSE_FRAME_MS,
  BUCKET_MS,
  CATEGORIES,
  CATEGORY_KINDS,
  type Category,
  RANGES,
  RANGE_MS,
  type AttackerPage,
  type AttackerRow,
  type HostSecurity,
  type Timelapse,
  type NetworkRow,
  type Provider,
  type BanCheck,
  type BanRow,
  type BanView,
  type AttackerSort,
  type HostBadge,
  type HostState,
  isSpike,
  type Range,
  type Summary,
} from "../shared/types.js";
import { banCovers, checkBan, parseTarget, type BanDeps } from "./ban.js";
import { cidrText, isPublicIp, networkOf, parseIp } from "./ip.js";
import type { EventKind } from "./parse.js";
import { findCampaigns } from "./campaigns.js";
import {
  attackersCsv,
  blocklistText,
  EXPORT_MAX,
  exportName,
} from "./export.js";
import { hardeningFindings } from "./security.js";
import type { Noise } from "./noise.js";
import { registerExtraRoutes } from "./routes-extra.js";
import { registerInsightRoutes } from "./routes-insight.js";
import { registerSetupRoutes } from "./setup.js";

const MAX_COLLECT_HOSTS = 10;

/** The hosts the actor can see that have the plugin turned on, by id. */
export async function visibleHosts(
  deps: BanDeps,
): Promise<Map<number, string>> {
  const enabled = new Set(
    (await deps.collector.enabledHosts()).map((h) => h.hostId),
  );
  const out = new Map<number, string>();
  for (const host of await deps.ctx.hosts.list()) {
    if (enabled.has(host.id))
      out.set(host.id, host.name || host.ip || `#${host.id}`);
  }
  return out;
}

export function hostIdOf(value: unknown): number | null {
  const n = typeof value === "string" ? Number(value) : value;
  return typeof n === "number" && Number.isInteger(n) && n > 0 ? n : null;
}

/** The addresses the request came from, so nobody blocks themselves. */
export function requesterIps(req: Request): string[] {
  const forwarded = String(req.headers["x-forwarded-for"] ?? "")
    .split(",")
    .map((s) => s.trim());
  return [req.ip ?? "", ...forwarded].filter(Boolean);
}

export function sendError(res: Response, error: unknown) {
  const status = error instanceof HostScriptError ? error.status : 500;
  const message = error instanceof Error ? error.message : String(error);
  // A refusal or an unreachable host is an answer, not a plugin fault.
  res
    .status(status >= 400 && status < 600 ? status : 500)
    .json({ error: message });
}

export function registerRoutes(router: Router, deps: BanDeps): void {
  const { ctx, store, collector } = deps;

  /**
   * The time range, sources and hosts a request asks for, from the same query
   * the summary takes. Sends a 404 and answers null for an unknown host.
   */
  async function scopeOf(
    req: Request,
    res: Response,
  ): Promise<{
    ids: number[];
    hosts: Map<number, unknown>;
    range: Range;
    category: Category;
    kinds: EventKind[];
    since: number;
    now: number;
  } | null> {
    const range: Range = (RANGES as readonly string[]).includes(
      String(req.query.range),
    )
      ? (String(req.query.range) as Range)
      : "24h";
    const category: Category = (CATEGORIES as readonly string[]).includes(
      String(req.query.category),
    )
      ? (String(req.query.category) as Category)
      : "all";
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
    return {
      ids,
      hosts,
      range,
      category,
      kinds: CATEGORY_KINDS[category] as EventKind[],
      since: now - RANGE_MS[range],
      now,
    };
  }

  /** The hosts each block covers an address on, networks included. */
  function blockedOn(bans: BanRow[], ip: string): number[] {
    return [
      ...new Set(bans.filter((b) => banCovers(b.ip, ip)).map((b) => b.hostId)),
    ];
  }

  /** Who runs the network of an address, when the table knows. */
  function providerOf(raw: string): Provider | null {
    const ip = parseIp(raw);
    return ip && deps.asn && isPublicIp(ip) ? deps.asn.lookup(ip) : null;
  }

  /** Tells known scanners apart: never null, an empty one without a table. */
  async function noiseNow(): Promise<Noise> {
    return deps.noise ? deps.noise() : { scanner: () => null };
  }

  /**
   * The known scanners among the addresses of a time range, with their
   * attempts, so they can be counted or left out.
   */
  async function scannersIn(
    ids: number[],
    since: number,
    kinds: EventKind[],
  ): Promise<{ ips: string[]; attempts: number }> {
    const noise = await noiseNow();
    const ips: string[] = [];
    let attempts = 0;
    for (const r of await store.ipTotals(ids, since, kinds)) {
      if (!noise.scanner(r.ip)) continue;
      ips.push(r.ip);
      attempts += r.count;
    }
    return { ips, attempts };
  }

  /** The blocks with the last check of each on its host. */
  async function withChecks(bans: BanRow[]): Promise<BanView[]> {
    const checks = new Map<number, Record<string, BanCheck>>();
    for (const hostId of new Set(bans.map((b) => b.hostId)))
      checks.set(hostId, (await collector.runtime(hostId)).banChecks ?? {});
    return bans.map((b) => ({
      ...b,
      check: checks.get(b.hostId)?.[b.ip] ?? null,
    }));
  }
  router.use(ctx.rbac.require("view") as never);
  registerSetupRoutes(router, deps);
  registerExtraRoutes(router, deps);
  registerInsightRoutes(router, deps);

  /**
   * @openapi
   * /plugin-api/doorman/summary:
   *   get:
   *     summary: Attempts on the caller's watched hosts, by country, user, path and address
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *           enum: [1h, 24h, 7d, 30d]
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *           enum: [all, ssh, web, mail, app, firewall, custom]
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: Totals, the globe's arcs, top lists, recent attempts, logins and blocks
   *       404:
   *         description: The host is not watched or not visible to the caller
   */
  router.get("/summary", async (req: Request, res: Response) => {
    const range: Range = (RANGES as readonly string[]).includes(
      String(req.query.range),
    )
      ? (String(req.query.range) as Range)
      : "24h";
    const category: Category = (CATEGORIES as readonly string[]).includes(
      String(req.query.category),
    )
      ? (String(req.query.category) as Category)
      : "all";
    const hosts = await visibleHosts(deps);
    let ids = [...hosts.keys()];
    const only =
      req.query.hostId === undefined ? null : hostIdOf(req.query.hostId);
    if (req.query.hostId !== undefined) {
      if (only === null || !hosts.has(only))
        return res.status(404).json({ error: "Unknown host" });
      ids = [only];
    }
    const now = Date.now();
    const since = now - RANGE_MS[range];
    const bucketMs = BUCKET_MS[range];
    const kinds = CATEGORY_KINDS[category] as EventKind[];
    const hide = req.query.noise === "hide";
    const noise = await noiseNow();
    const totals = await store.ipTotals(ids, since, kinds);
    const scanners = totals.filter((r) => noise.scanner(r.ip));
    const exclude = hide ? scanners.map((r) => r.ip) : undefined;
    const [data, bans, canBan, hourly] = await Promise.all([
      store.summary(ids, since, bucketMs, kinds, exclude),
      store.bans(ids).then(withChecks),
      ctx.rbac.has("ban"),
      store.timeBuckets(ids, since, kinds, 3_600_000, exclude),
    ]);
    const byProvider = new Map<
      number,
      Provider & { count: number; addresses: number }
    >();
    const hidden = new Set(exclude ?? []);
    for (const r of totals) {
      if (hidden.has(r.ip)) continue;
      const p = providerOf(r.ip);
      if (!p) continue;
      const row = byProvider.get(p.asn) ?? { ...p, count: 0, addresses: 0 };
      row.count += r.count;
      row.addresses += 1;
      byProvider.set(p.asn, row);
    }
    const attemptsByHost = new Map(
      data.byHost.map((r) => [Number(r.key), r.count]),
    );
    const hostStates: HostState[] = [];
    for (const id of ids) {
      const state = await collector.runtime(id);
      const point = state.country ? CENTROIDS[state.country] : undefined;
      hostStates.push({
        id,
        name: hosts.get(id)!,
        country: state.country,
        lon: point ? point[0] : null,
        lat: point ? point[1] : null,
        attempts: attemptsByHost.get(id) ?? 0,
        lastCollectAt: state.lastCollectAt,
        lastError: state.lastError,
        warnings: state.warnings,
        sources: state.sources,
      });
    }
    const bannedOn = new Map<string, number[]>();
    for (const b of bans)
      bannedOn.set(b.ip, [...(bannedOn.get(b.ip) ?? []), b.hostId]);
    const summary: Summary = {
      range,
      category,
      since,
      now,
      bucketMs,
      attempts: data.attempts,
      ips: data.ips,
      countries: data.countries,
      kinds: data.kinds,
      hosts: hostStates,
      watched: [...hosts].map(([id, name]) => ({ id, name })),
      byCountry: data.byCountry,
      pairs: data.pairs,
      users: data.users,
      paths: data.paths,
      ports: data.ports,
      sources: data.sources,
      topIps: data.topIps.map((r) => ({
        ...r,
        bannedOn: [
          ...new Set([
            ...(bannedOn.get(r.ip) ?? []),
            ...blockedOn(
              bans.filter((b) => b.ip.includes("/")),
              r.ip,
            ),
          ]),
        ],
        provider: providerOf(r.ip),
        scanner: noise.scanner(r.ip),
      })),
      providers: [...byProvider.values()]
        .sort((a, b) => b.count - a.count)
        .slice(0, 10),
      hourly: hourly.map((h) => [h.t, h.count] as [number, number]),
      recent: data.recent,
      logins: await Promise.all(
        data.logins.map(async (l) => ({
          ...l,
          failedBefore: await store.failuresFrom(
            l.hostId,
            l.ip,
            l.at - 86_400_000,
          ),
        })),
      ),
      timeline: data.timeline,
      bans,
      canBan,
      noise: {
        attempts: scanners.reduce((n, r) => n + r.count, 0),
        addresses: scanners.length,
        hidden: hide,
      },
    };
    res.json(summary);
  });

  /**
   * @openapi
   * /plugin-api/doorman/attackers:
   *   get:
   *     summary: Every address that tried the caller's watched hosts in the time range, a page at a time
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *           enum: [1h, 24h, 7d, 30d]
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *       - in: query
   *         name: q
   *         description: Part of an address, or a two letter country code
   *         schema:
   *           type: string
   *       - in: query
   *         name: sort
   *         schema:
   *           type: string
   *           enum: [attempts, last, first, hosts, address, country]
   *       - in: query
   *         name: dir
   *         description: asc or desc; each column has its own default
   *         schema:
   *           type: string
   *           enum: [asc, desc]
   *       - in: query
   *         name: banned
   *         description: 1 for blocked addresses only
   *         schema:
   *           type: string
   *       - in: query
   *         name: offset
   *         schema:
   *           type: integer
   *       - in: query
   *         name: limit
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: The matching addresses with attempts, hosts, kinds, what they tried and where they are blocked
   *       404:
   *         description: The host is not watched or not visible to the caller
   */
  router.get("/attackers", async (req: Request, res: Response) => {
    const range: Range = (RANGES as readonly string[]).includes(
      String(req.query.range),
    )
      ? (String(req.query.range) as Range)
      : "24h";
    const category: Category = (CATEGORIES as readonly string[]).includes(
      String(req.query.category),
    )
      ? (String(req.query.category) as Category)
      : "all";
    const sort: AttackerSort = (ATTACKER_SORTS as readonly string[]).includes(
      String(req.query.sort),
    )
      ? (String(req.query.sort) as AttackerSort)
      : "attempts";
    const dir =
      req.query.dir === "asc" || req.query.dir === "desc"
        ? req.query.dir
        : undefined;
    const hosts = await visibleHosts(deps);
    let ids = [...hosts.keys()];
    if (req.query.hostId !== undefined) {
      const only = hostIdOf(req.query.hostId);
      if (only === null || !hosts.has(only))
        return res.status(404).json({ error: "Unknown host" });
      ids = [only];
    }
    const offset = Math.max(0, Math.floor(Number(req.query.offset) || 0));
    const limit = Math.min(
      100,
      Math.max(1, Math.floor(Number(req.query.limit) || 50)),
    );
    const bans = await store.bans(ids);
    const bannedOn = new Map<string, number[]>();
    for (const b of bans)
      bannedOn.set(b.ip, [...(bannedOn.get(b.ip) ?? []), b.hostId]);
    const networkBans = bans.filter((b) => b.ip.includes("/"));
    const now = Date.now();
    const kinds = CATEGORY_KINDS[category] as EventKind[];
    const noise = await noiseNow();
    const exclude =
      req.query.noise === "hide"
        ? (await scannersIn(ids, now - RANGE_MS[range], kinds)).ips
        : undefined;
    const found = await store.attackers(ids, now - RANGE_MS[range], kinds, {
      search: String(req.query.q ?? "").slice(0, 64),
      onlyIps: req.query.banned === "1" ? [...bannedOn.keys()] : undefined,
      excludeIps: exclude,
      sort,
      dir,
      offset,
      limit,
    });
    const page: AttackerPage = {
      now,
      total: found.total,
      offset,
      limit,
      rows: found.rows.map((r) => ({
        ...r,
        bannedOn: [
          ...new Set([
            ...(bannedOn.get(r.ip) ?? []),
            ...blockedOn(networkBans, r.ip),
          ]),
        ],
        provider: providerOf(r.ip),
        scanner: noise.scanner(r.ip),
      })),
    };
    res.json(page);
  });

  /**
   * @openapi
   * /plugin-api/doorman/networks:
   *   get:
   *     summary: Networks (/24, /48 for IPv6) with several attacking addresses in the time range
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: The networks, most attempts first, with their addresses and blocks
   */
  router.get("/networks", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const totals = await store.ipTotals(scope.ids, scope.since, scope.kinds);
    const nets = new Map<
      string,
      {
        net: string;
        count: number;
        ips: Array<{ ip: string; count: number }>;
        countries: Map<string, number>;
      }
    >();
    for (const r of totals) {
      const ip = parseIp(r.ip);
      if (!ip || !isPublicIp(ip)) continue;
      const net = cidrText(networkOf(ip, ip.family === 4 ? 24 : 48));
      const row = nets.get(net) ?? {
        net,
        count: 0,
        ips: [],
        countries: new Map<string, number>(),
      };
      row.count += r.count;
      row.ips.push({ ip: r.ip, count: r.count });
      const cc = r.country ?? "--";
      row.countries.set(cc, (row.countries.get(cc) ?? 0) + r.count);
      nets.set(net, row);
    }
    const bans = await store.bans(scope.ids);
    const rows: NetworkRow[] = [...nets.values()]
      .filter((n) => n.ips.length >= 2)
      .sort((a, b) => b.ips.length - a.ips.length || b.count - a.count)
      .slice(0, 100)
      .map((n) => ({
        net: n.net,
        addresses: n.ips.length,
        count: n.count,
        top: n.ips.slice(0, 5),
        countries: [...n.countries]
          .map(([key, count]) => ({ key, count }))
          .sort((a, b) => b.count - a.count),
        provider: providerOf(n.ips[0]!.ip),
        // Blocked as a whole: a block on the network or a wider one.
        bannedOn: [
          ...new Set(
            bans
              .filter(
                (b) =>
                  b.ip.includes("/") &&
                  banCovers(b.ip, n.ips[0]!.ip) &&
                  Number(b.ip.split("/")[1]) <= Number(n.net.split("/")[1]),
              )
              .map((b) => b.hostId),
          ),
        ],
      }));
    res.json({ now: scope.now, rows });
  });

  /**
   * @openapi
   * /plugin-api/doorman/security:
   *   get:
   *     summary: The hardening check, attacked real accounts and login countries of each watched host
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: One entry per host, the most serious findings first
   */
  router.get("/security", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const autoBlock = (await ctx.settings.get("autoBlock")) === true;
    const out: HostSecurity[] = [];
    for (const hostId of scope.ids) {
      const [state, info, details] = await Promise.all([
        collector.runtime(hostId),
        ctx.hosts.get(hostId).catch(() => null),
        store.ipDetails([hostId], scope.since, ["password", "preauth"]),
      ]);
      const real = new Set((state.users ?? []).filter((u) => u !== "root"));
      const byUser = new Map<
        string,
        { count: number; ips: Set<string>; lastAt: number }
      >();
      let passwords = 0;
      for (const d of details) {
        if (d.kind === "password") passwords += d.count;
        if (!real.has(d.detail)) continue;
        const row = byUser.get(d.detail) ?? {
          count: 0,
          ips: new Set<string>(),
          lastAt: 0,
        };
        row.count += d.count;
        row.ips.add(d.ip);
        row.lastAt = Math.max(row.lastAt, d.lastAt);
        byUser.set(d.detail, row);
      }
      out.push({
        hostId,
        name: info?.name || info?.ip || `#${hostId}`,
        source: state.hardening?.source ?? null,
        checkedAt: state.hardening?.at ?? null,
        findings: hardeningFindings(
          state.hardening ?? null,
          autoBlock || state.external?.crowdsecState === "active",
          passwords,
        ),
        fail2ban: state.hardening?.fail2ban ?? null,
        crowdsec: state.external?.crowdsecState ?? null,
        access: state.watch
          ? {
              keys: Object.entries(state.watch.keys)
                .map(([user, keys]) => ({ user, count: keys.length }))
                .sort(
                  (a, b) => b.count - a.count || a.user.localeCompare(b.user),
                ),
              sudo: state.watch.sudo,
              uid0: state.watch.uid0,
              allKeys: state.watch.keyScope === "*",
            }
          : null,
        changes: state.changes ?? [],
        exposure: state.exposure ?? null,
        sessions: state.sessions
          ? state.sessions.map((x) => {
              const ip = parseIp(x.from ?? "");
              const cc =
                ip && deps.geo && isPublicIp(ip) ? deps.geo.lookup(ip) : null;
              return {
                user: x.user,
                tty: x.tty,
                from: x.from,
                country: cc,
                since: x.since,
                unusual:
                  !!cc &&
                  !!state.loginCountries &&
                  !state.loginCountries.includes(cc),
                termix: !!x.from && x.from === state.sshClient,
              };
            })
          : null,
        sessionsAt: state.sessionsAt ?? null,
        updates: state.updates ?? null,
        targeted: [...byUser]
          .map(([user, r]) => ({
            user,
            count: r.count,
            addresses: r.ips.size,
            lastAt: r.lastAt,
          }))
          .sort((a, b) => b.count - a.count),
        loginCountries: state.loginCountries ?? [],
      });
    }
    const weight = (h: HostSecurity) =>
      h.findings.filter((f) => f.level === "high").length * 100 +
      (h.exposure?.ports.filter((p) => p.level === "high" || p.bypass).length ??
        0) *
        100 +
      h.findings.filter((f) => f.level === "medium").length * 10 +
      (h.exposure?.ports.filter((p) => p.level === "medium").length ?? 0) * 10 +
      ((h.updates?.security ?? 0) > 0 ? 10 : 0) +
      h.targeted.length;
    out.sort((a, b) => weight(b) - weight(a) || a.name.localeCompare(b.name));
    res.json({ now: scope.now, hosts: out });
  });

  /**
   * @openapi
   * /plugin-api/doorman/timelapse:
   *   get:
   *     summary: The time range in frames, attempts by country and host, for the time lapse on the globe
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: The frames, oldest first
   */
  router.get("/timelapse", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const frameMs = LAPSE_FRAME_MS[scope.range];
    const start = scope.since - (scope.since % frameMs);
    const count = Math.ceil((scope.now - start) / frameMs);
    const frames: Timelapse["frames"] = Array.from(
      { length: count },
      (_, i) => ({
        t: start + i * frameMs,
        total: 0,
        countries: [],
        pairs: [],
      }),
    );
    const byCountry = frames.map(() => new Map<string, number>());
    const exclude =
      req.query.noise === "hide"
        ? (await scannersIn(scope.ids, scope.since, scope.kinds)).ips
        : undefined;
    for (const r of await store.countryBuckets(
      scope.ids,
      scope.since,
      scope.kinds,
      frameMs,
      exclude,
    )) {
      const i = Math.floor((r.t - start) / frameMs);
      const frame = frames[i];
      if (!frame) continue;
      frame.total += r.count;
      byCountry[i]!.set(r.cc, (byCountry[i]!.get(r.cc) ?? 0) + r.count);
      frame.pairs.push([r.cc, r.hostId, r.count]);
    }
    frames.forEach((f, i) => {
      f.countries = [...byCountry[i]!];
      f.pairs.sort((a, b) => b[2] - a[2]);
      f.pairs = f.pairs.slice(0, 60);
    });
    const lapse: Timelapse = { start, frameMs, frames };
    res.json(lapse);
  });

  /**
   * @openapi
   * /plugin-api/doorman/campaigns:
   *   get:
   *     summary: Groups of addresses that tried the same user names, paths or ports in the time range
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: The campaigns, most addresses first
   */
  router.get("/campaigns", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const rows = await store.ipDetails(scope.ids, scope.since, scope.kinds);
    res.json({ now: scope.now, campaigns: findCampaigns(rows) });
  });

  /**
   * @openapi
   * /plugin-api/doorman/badges:
   *   get:
   *     summary: Attempts per watched host in the last day and hour, for the host list
   *     tags:
   *       - Doorman
   *     responses:
   *       200:
   *         description: One entry per watched host the user can see
   */
  router.get("/badges", async (_req: Request, res: Response) => {
    const hosts = await visibleHosts(deps);
    const ids = [...hosts.keys()];
    const now = Date.now();
    const [day, hour, bans] = await Promise.all([
      store.hostTotals(ids, now - 86_400_000),
      store.hostTotals(ids, now - 3_600_000),
      store.bans(ids),
    ]);
    const dayOf = new Map(day.map((r) => [r.hostId, r.count]));
    const hourOf = new Map(hour.map((r) => [r.hostId, r.count]));
    const bansOf = new Map<number, number>();
    for (const b of bans) bansOf.set(b.hostId, (bansOf.get(b.hostId) ?? 0) + 1);
    const badges: HostBadge[] = ids.map((hostId) => {
      const d = dayOf.get(hostId) ?? 0;
      const h = hourOf.get(hostId) ?? 0;
      return {
        hostId,
        day: d,
        hour: h,
        bans: bansOf.get(hostId) ?? 0,
        spike: isSpike(d, h),
      };
    });
    res.json({ now, badges });
  });

  /** Every attacker in the scope, with the same columns as the list. */
  async function allAttackers(
    scope: NonNullable<Awaited<ReturnType<typeof scopeOf>>>,
  ) {
    const bans = await store.bans(scope.ids);
    const bannedOn = new Map<string, number[]>();
    for (const b of bans)
      bannedOn.set(b.ip, [...(bannedOn.get(b.ip) ?? []), b.hostId]);
    const networkBans = bans.filter((b) => b.ip.includes("/"));
    const noise = await noiseNow();
    const rows: AttackerRow[] = [];
    for (let offset = 0; offset < EXPORT_MAX; offset += 500) {
      const page = await store.attackers(scope.ids, scope.since, scope.kinds, {
        sort: "attempts",
        offset,
        limit: 500,
      });
      for (const r of page.rows)
        rows.push({
          ...r,
          bannedOn: [
            ...new Set([
              ...(bannedOn.get(r.ip) ?? []),
              ...blockedOn(networkBans, r.ip),
            ]),
          ],
          provider: providerOf(r.ip),
          scanner: noise.scanner(r.ip),
        });
      if (page.rows.length < 500) break;
    }
    return rows;
  }

  function sendFile(res: Response, name: string, type: string, body: string) {
    res.setHeader("Content-Type", `${type}; charset=utf-8`);
    res.setHeader("Content-Disposition", `attachment; filename="${name}"`);
    res.setHeader("Cache-Control", "no-store");
    res.send(body);
  }

  /**
   * @openapi
   * /plugin-api/doorman/export/attackers.csv:
   *   get:
   *     summary: The attackers in the time range as a CSV file
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: A CSV file, one address per line
   */
  router.get("/export/attackers.csv", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const rows = await allAttackers(scope);
    const name = (id: number) => String(scope.hosts.get(id) ?? `#${id}`);
    sendFile(
      res,
      exportName("attackers", "csv", scope.now),
      "text/csv",
      attackersCsv(rows, name),
    );
  });

  /**
   * @openapi
   * /plugin-api/doorman/export/blocklist.txt:
   *   get:
   *     summary: A plain blocklist, one address or network a line
   *     description: >
   *       what=bans lists the blocks set on the hosts. what=attackers lists
   *       every attacking address in the time range with at least min attempts.
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: what
   *         schema:
   *           type: string
   *           enum: [bans, attackers]
   *       - in: query
   *         name: min
   *         schema:
   *           type: integer
   *       - in: query
   *         name: range
   *         schema:
   *           type: string
   *       - in: query
   *         name: category
   *         schema:
   *           type: string
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: A text file
   */
  router.get("/export/blocklist.txt", async (req: Request, res: Response) => {
    const scope = await scopeOf(req, res);
    if (!scope) return;
    const where =
      scope.ids.length === 1
        ? String(scope.hosts.get(scope.ids[0]!))
        : "all watched hosts";
    if (req.query.what === "attackers") {
      const min = Math.max(1, Math.floor(Number(req.query.min) || 1));
      const rows = await store.ipTotals(
        scope.ids,
        scope.since,
        scope.kinds,
        EXPORT_MAX,
      );
      const entries = rows.filter((r) => r.count >= min).map((r) => r.ip);
      return sendFile(
        res,
        exportName("attackers", "txt", scope.now),
        "text/plain",
        blocklistText(
          entries,
          `Attacking addresses on ${where}, last ${scope.range}, at least ${min} attempts`,
          scope.now,
        ),
      );
    }
    const bans = await store.bans(scope.ids);
    sendFile(
      res,
      exportName("blocklist", "txt", scope.now),
      "text/plain",
      blocklistText(
        bans.map((b) => b.ip),
        `Blocked on ${where}`,
        scope.now,
      ),
    );
  });

  /**
   * @openapi
   * /plugin-api/doorman/collect:
   *   post:
   *     summary: Read the logs of one or all watched hosts now instead of waiting for the next round
   *     tags:
   *       - Doorman
   *     requestBody:
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               hostId:
   *                 type: integer
   *     responses:
   *       200:
   *         description: What each host gave, or why it could not be read
   *       404:
   *         description: The host is not watched or not visible to the caller
   */
  router.post("/collect", async (req: Request, res: Response) => {
    const hosts = await visibleHosts(deps);
    let ids = [...hosts.keys()];
    if (req.body?.hostId !== undefined) {
      const id = hostIdOf(req.body.hostId);
      if (id === null || !hosts.has(id))
        return res.status(404).json({ error: "Unknown host" });
      ids = [id];
    }
    const allowed: number[] = [];
    for (const id of ids.slice(0, MAX_COLLECT_HOSTS)) {
      if ((await ctx.hosts.checkAccess(id, "connect")).hasAccess)
        allowed.push(id);
    }
    const results = await Promise.all(
      allowed.map(async (id) => {
        try {
          return {
            ...(await collector.collect(id, { full: req.body?.full === true })),
            error: null,
          };
        } catch (error) {
          return {
            hostId: id,
            added: 0,
            attempts: 0,
            warnings: [],
            error: error instanceof Error ? error.message : String(error),
          };
        }
      }),
    );
    res.json({ results });
  });

  const banTarget = async (req: Request, res: Response) => {
    const hostId = hostIdOf(req.body?.hostId);
    if (hostId === null) {
      res.status(400).json({ error: "hostId is required" });
      return null;
    }
    if (!parseTarget(req.body?.ip)) {
      res
        .status(400)
        .json({ error: "ip must be an IPv4 or IPv6 address or network" });
      return null;
    }
    const hosts = await visibleHosts(deps);
    const access = await ctx.hosts.checkAccess(hostId, "edit");
    if (!hosts.has(hostId) || !access.hasAccess) {
      res.status(404).json({ error: "Unknown host" });
      return null;
    }
    return hostId;
  };

  /**
   * @openapi
   * /plugin-api/doorman/ban:
   *   post:
   *     summary: Block every packet from an address on a host, with ufw or iptables
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostId, ip]
   *             properties:
   *               hostId:
   *                 type: integer
   *               ip:
   *                 type: string
   *     responses:
   *       200:
   *         description: Blocked, with the method used
   *       400:
   *         description: Not a public address, on the allow list, the caller's own or the one Termix uses
   *       403:
   *         description: The caller may not block addresses
   *       404:
   *         description: The host is not watched or the caller can't edit it
   */
  router.post(
    "/ban",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const hostId = await banTarget(req, res);
      if (hostId === null) return;
      try {
        for (const own of requesterIps(req))
          await checkBan(deps, hostId, req.body.ip, own);
        const outcome = await ctx.operations.run("doorman.ban-ip", {
          hostId,
          input: {
            ip: String(req.body.ip).trim(),
            ...(req.body.duration
              ? { duration: String(req.body.duration) }
              : {}),
          },
        });
        if (
          outcome.error ||
          outcome.status === "failed" ||
          outcome.status === "error"
        ) {
          return res
            .status(400)
            .json({ error: outcome.error ?? "Could not block the address" });
        }
        if (outcome.approvalId) {
          return res
            .status(202)
            .json({ approvalId: outcome.approvalId, status: outcome.status });
        }
        res.json({ summary: outcome.summary, data: outcome.data });
      } catch (error) {
        sendError(res, error);
      }
    },
  );

  /**
   * @openapi
   * /plugin-api/doorman/unban:
   *   post:
   *     summary: Remove a block this plugin set on a host
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostId, ip]
   *             properties:
   *               hostId:
   *                 type: integer
   *               ip:
   *                 type: string
   *     responses:
   *       200:
   *         description: Unblocked
   *       403:
   *         description: The caller may not block addresses
   *       404:
   *         description: The host is not watched or the caller can't edit it
   */
  router.post(
    "/unban",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const hostId = await banTarget(req, res);
      if (hostId === null) return;
      try {
        const outcome = await ctx.operations.run("doorman.unban-ip", {
          hostId,
          input: { ip: String(req.body.ip).trim() },
        });
        if (
          outcome.error ||
          outcome.status === "failed" ||
          outcome.status === "error"
        ) {
          return res
            .status(400)
            .json({ error: outcome.error ?? "Could not unblock the address" });
        }
        if (outcome.approvalId) {
          return res
            .status(202)
            .json({ approvalId: outcome.approvalId, status: outcome.status });
        }
        res.json({ summary: outcome.summary });
      } catch (error) {
        sendError(res, error);
      }
    },
  );
}
