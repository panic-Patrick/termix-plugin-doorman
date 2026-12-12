/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Request, Response, Router } from "express";
import { inCidr, isPublicIp, parseCidrList, parseIp } from "./ip.js";
import { ATTACK_KINDS } from "./parse.js";
import { banCovers, runAsRoot, type BanDeps } from "./ban.js";
import { activeMutes, addMute, endMute, MAX_MUTE_MS } from "./mutes.js";
import { countryNetworks, createGeoBlock, readGeo } from "./geoblock.js";
import { notesFor, readNotes, saveNote, NOTE_TAGS } from "./notes.js";
import { unbanExternalScript } from "./scripts.js";
import { hostIdOf, requesterIps, sendError, visibleHosts } from "./routes.js";
import {
  MUTE_DURATION_MS,
  MUTE_DURATIONS,
  nextMilestone,
  serviceGroups,
  type ExternalBan,
  type ExternalState,
  type IpDetail,
  type MuteDuration,
  type Records,
  type TrapStats,
} from "../shared/types.js";

const DAY = 86_400_000;

/**
 * Routes for quiet times, fail2ban and CrowdSec bans, one address's detail
 * page, notes, the allow list and the records.
 */
export function registerExtraRoutes(router: Router, deps: BanDeps): void {
  const { ctx, store, collector } = deps;

  const countryOf = (raw: string): string | null => {
    const ip = parseIp(raw);
    return ip && deps.geo && isPublicIp(ip) ? deps.geo.lookup(ip) : null;
  };
  const providerOf = (raw: string) => {
    const ip = parseIp(raw);
    return ip && deps.asn && isPublicIp(ip) ? deps.asn.lookup(ip) : null;
  };

  /** A watched host the caller may change, or a 404 and null. */
  async function editableHost(raw: unknown, res: Response) {
    const hostId = hostIdOf(raw);
    if (hostId === null) {
      res.status(400).json({ error: "hostId must be a host id" });
      return null;
    }
    const hosts = await visibleHosts(deps);
    const access = await ctx.hosts.checkAccess(hostId, "edit");
    if (!hosts.has(hostId) || !access.hasAccess) {
      res.status(404).json({ error: "Unknown host" });
      return null;
    }
    return hostId;
  }

  /**
   * Runs an operation so it lands in the operations history, and answers
   * with its result, an approval to wait for, or its error.
   */
  async function runOperation(
    res: Response,
    id: string,
    hostId: number,
    input: Record<string, string>,
  ): Promise<void> {
    try {
      const outcome = await ctx.operations.run(id, { hostId, input });
      if (
        outcome.error ||
        outcome.status === "failed" ||
        outcome.status === "error"
      ) {
        res.status(400).json({ error: outcome.error ?? "That did not work" });
        return;
      }
      if (outcome.approvalId) {
        res
          .status(202)
          .json({ approvalId: outcome.approvalId, status: outcome.status });
        return;
      }
      res.json({ summary: outcome.summary, data: outcome.data });
    } catch (error) {
      sendError(res, error);
    }
  }

  // ------------------------------------------------------------ Quiet times

  /**
   * @openapi
   * /plugin-api/doorman/mutes:
   *   get:
   *     summary: Quiet times that have not ended, on all hosts or hosts the caller sees
   *     tags:
   *       - Doorman
   *     responses:
   *       200:
   *         description: The quiet times, the ones ending first first
   */
  router.get("/mutes", async (_req: Request, res: Response) => {
    const hosts = await visibleHosts(deps);
    const mutes = (await activeMutes(ctx)).filter(
      (m) => m.hostId === null || hosts.has(m.hostId),
    );
    res.json({ now: Date.now(), mutes });
  });

  /**
   * @openapi
   * /plugin-api/doorman/mutes:
   *   post:
   *     summary: Turn warnings off for a while, on one host or on all of them
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [duration]
   *             properties:
   *               hostId:
   *                 type: integer
   *                 nullable: true
   *               duration:
   *                 type: string
   *                 enum: [1h, 4h, 24h, 7d]
   *               reason:
   *                 type: string
   *     responses:
   *       200:
   *         description: The new quiet time
   */
  router.post(
    "/mutes",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const body = req.body ?? {};
      const duration = String(body.duration ?? "");
      if (!(MUTE_DURATIONS as readonly string[]).includes(duration)) {
        return res.status(400).json({
          error: `duration must be one of ${MUTE_DURATIONS.join(", ")}`,
        });
      }
      let hostId: number | null = null;
      if (body.hostId !== undefined && body.hostId !== null) {
        hostId = await editableHost(body.hostId, res);
        if (hostId === null) return;
      }
      const reason = String(body.reason ?? "")
        .replace(/[\u0000-\u001f\u007f]/g, " ")
        .trim()
        .slice(0, 120);
      const now = Date.now();
      try {
        const mute = await addMute(
          ctx,
          {
            hostId,
            until:
              now +
              Math.min(MAX_MUTE_MS, MUTE_DURATION_MS[duration as MuteDuration]),
            reason,
            by: String(ctx.currentActor() ?? ""),
          },
          now,
        );
        res.json({ mute });
      } catch (error) {
        res.status(400).json({ error: (error as Error).message });
      }
    },
  );

  /**
   * @openapi
   * /plugin-api/doorman/mutes/end:
   *   post:
   *     summary: End a quiet time early
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [id]
   *             properties:
   *               id:
   *                 type: string
   *     responses:
   *       200:
   *         description: Ended
   *       404:
   *         description: No such quiet time
   */
  router.post(
    "/mutes/end",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const id = String(req.body?.id ?? "");
      const list = await activeMutes(ctx);
      const mute = list.find((m) => m.id === id);
      const hosts = await visibleHosts(deps);
      if (!mute || (mute.hostId !== null && !hosts.has(mute.hostId))) {
        return res.status(404).json({ error: "Unknown quiet time" });
      }
      await endMute(ctx, id);
      res.json({ ok: true });
    },
  );

  // ------------------------------------------------- fail2ban and CrowdSec

  /**
   * @openapi
   * /plugin-api/doorman/external:
   *   get:
   *     summary: Bans fail2ban and CrowdSec hold on the watched hosts, as last read
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: hostId
   *         schema:
   *           type: integer
   *     responses:
   *       200:
   *         description: The bans and what each host runs
   */
  router.get("/external", async (req: Request, res: Response) => {
    const hosts = await visibleHosts(deps);
    let ids = [...hosts.keys()];
    if (req.query.hostId !== undefined && req.query.hostId !== "all") {
      const only = hostIdOf(req.query.hostId);
      if (only === null || !hosts.has(only))
        return res.status(404).json({ error: "Unknown host" });
      ids = [only];
    }
    const bans: ExternalBan[] = [];
    const states: ExternalState[] = [];
    for (const hostId of ids) {
      const state = await collector.runtime(hostId);
      const ext = state.external;
      const f2b = ext?.fail2banState ?? state.hardening?.fail2ban ?? null;
      const cs = ext?.crowdsecState ?? null;
      states.push({
        hostId,
        name: String(hosts.get(hostId)),
        fail2ban: f2b,
        crowdsec: cs,
        needsRoot:
          !!ext &&
          ext.root === false &&
          (f2b === "active" || (cs === "active" && ext.crowdsecVia === "host")),
        at: ext?.at ?? null,
      });
      for (const [jail, ips] of Object.entries(ext?.fail2ban ?? {}))
        for (const ip of ips)
          bans.push({
            hostId,
            ip,
            country: countryOf(ip),
            via: "fail2ban",
            reason: jail,
            until: null,
          });
      for (const d of ext?.crowdsec ?? [])
        bans.push({
          hostId,
          ip: d.ip,
          country: countryOf(d.ip),
          via: "crowdsec",
          reason: d.reason,
          until: d.until,
        });
    }
    res.json({ now: Date.now(), hosts: states, bans: bans.slice(0, 5000) });
  });

  /**
   * @openapi
   * /plugin-api/doorman/unban-external:
   *   post:
   *     summary: Lift a fail2ban or CrowdSec ban on a host
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostId, ip, via]
   *             properties:
   *               hostId:
   *                 type: integer
   *               ip:
   *                 type: string
   *               via:
   *                 type: string
   *                 enum: [fail2ban, crowdsec]
   *               jail:
   *                 type: string
   *     responses:
   *       200:
   *         description: Lifted
   *       404:
   *         description: The host is not watched, the caller can't edit it, or the ban is not known
   */
  router.post(
    "/unban-external",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const hostId = await editableHost(req.body?.hostId, res);
      if (hostId === null) return;
      await runOperation(res, "doorman.unban-external", hostId, {
        ip: String(req.body?.ip ?? "").trim(),
        via: String(req.body?.via ?? ""),
        jail: String(req.body?.jail ?? ""),
      });
    },
  );

  // ------------------------------------------------------- One address

  /**
   * @openapi
   * /plugin-api/doorman/ip:
   *   get:
   *     summary: Everything one address did on the watched hosts, with its blocks and note
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: ip
   *         required: true
   *         schema:
   *           type: string
   *     responses:
   *       200:
   *         description: The address's detail
   *       400:
   *         description: Not an IP address
   */
  router.get("/ip", async (req: Request, res: Response) => {
    const ip = parseIp(String(req.query.ip ?? ""));
    if (!ip) return res.status(400).json({ error: "ip must be an IP address" });
    const hosts = await visibleHosts(deps);
    const ids = [...hosts.keys()];
    const [activity, bans, notes, allowRaw] = await Promise.all([
      store.ipActivity(ids, ip.text, DAY),
      store.bans(ids),
      readNotes(ctx),
      ctx.settings.get("allowlist"),
    ]);
    const perHost = new Map<
      number,
      { count: number; firstAt: number; lastAt: number; logins: number }
    >();
    const kinds = new Map<string, number>();
    const details = new Map<string, { kind: string; count: number }>();
    const commands = new Map<string, number>();
    let firstAt = Infinity;
    let lastAt = 0;
    let total = 0;
    for (const r of activity.rows) {
      firstAt = Math.min(firstAt, r.firstAt);
      lastAt = Math.max(lastAt, r.lastAt);
      const h = perHost.get(r.hostId) ?? {
        count: 0,
        firstAt: r.firstAt,
        lastAt: r.lastAt,
        logins: 0,
      };
      h.firstAt = Math.min(h.firstAt, r.firstAt);
      h.lastAt = Math.max(h.lastAt, r.lastAt);
      if (r.kind === "login") h.logins += r.count;
      else if (r.kind === "command") {
        if (r.detail)
          commands.set(r.detail, (commands.get(r.detail) ?? 0) + r.count);
      } else {
        h.count += r.count;
        total += r.count;
        kinds.set(r.kind, (kinds.get(r.kind) ?? 0) + r.count);
        if (r.detail) {
          const d = details.get(r.detail) ?? { kind: r.kind, count: 0 };
          d.count += r.count;
          details.set(r.detail, d);
        }
      }
      perHost.set(r.hostId, h);
    }
    const external: Array<{ hostId: number; via: string; reason: string }> = [];
    for (const hostId of ids) {
      const ext = (await collector.runtime(hostId)).external;
      for (const [jail, list] of Object.entries(ext?.fail2ban ?? {}))
        if (list.some((b) => banCovers(b, ip.text)))
          external.push({ hostId, via: "fail2ban", reason: jail });
      for (const d of ext?.crowdsec ?? [])
        if (banCovers(d.ip, ip.text))
          external.push({ hostId, via: "crowdsec", reason: d.reason });
    }
    const allow = parseCidrList(allowRaw);
    const noise = deps.noise ? await deps.noise() : null;
    const detail: IpDetail = {
      ip: ip.text,
      public: isPublicIp(ip),
      country: countryOf(ip.text),
      provider: providerOf(ip.text),
      scanner: noise?.scanner(ip.text) ?? null,
      groups: serviceGroups(kinds.keys()),
      commands: [...commands]
        .map(([key, count]) => ({ key, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 40),
      total,
      firstAt: Number.isFinite(firstAt) ? firstAt : null,
      lastAt: lastAt || null,
      hosts: [...perHost]
        .map(([hostId, h]) => ({
          hostId,
          name: String(hosts.get(hostId)),
          ...h,
          bannedBy: bans
            .filter((b) => b.hostId === hostId && banCovers(b.ip, ip.text))
            .map((b) => b.ip),
        }))
        .sort((a, b) => b.count - a.count),
      kinds: [...kinds]
        .map(([key, count]) => ({ key, count }))
        .sort((a, b) => b.count - a.count),
      details: [...details]
        .map(([detail, d]) => ({ detail, kind: d.kind, count: d.count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 60),
      days: activity.days,
      recent: activity.recent,
      bans: bans
        .filter((b) => banCovers(b.ip, ip.text))
        .map((b) => ({
          hostId: b.hostId,
          ip: b.ip,
          expiresAt: b.expiresAt,
          reason: b.reason,
        })),
      external,
      note: notesFor(notes, ip.text),
      allowlisted: allow.some((c) => inCidr(ip, c)),
      canBan: await ctx.rbac.has("ban"),
      canAllow: await ctx.rbac.has("setup"),
    };
    res.json(detail);
  });

  /**
   * @openapi
   * /plugin-api/doorman/note:
   *   post:
   *     summary: Keep a note and tags on an address, or clear them
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [ip]
   *             properties:
   *               ip:
   *                 type: string
   *               text:
   *                 type: string
   *               tags:
   *                 type: array
   *                 items:
   *                   type: string
   *                   enum: [pentest, customer, known, dangerous]
   *     responses:
   *       200:
   *         description: Saved; an empty note and no tags removes it
   */
  router.post(
    "/note",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const ip = parseIp(String(req.body?.ip ?? ""));
      if (!ip)
        return res.status(400).json({ error: "ip must be an IP address" });
      const tags = Array.isArray(req.body?.tags)
        ? (req.body.tags as unknown[]).map(String)
        : [];
      if (tags.some((t) => !(NOTE_TAGS as readonly string[]).includes(t)))
        return res
          .status(400)
          .json({ error: `tags must be some of ${NOTE_TAGS.join(", ")}` });
      const note = await saveNote(ctx, ip.text, {
        text: String(req.body?.text ?? ""),
        tags,
        by: String(ctx.currentActor() ?? ""),
      });
      res.json({ note });
    },
  );

  /**
   * @openapi
   * /plugin-api/doorman/allowlist:
   *   post:
   *     summary: Add an address to the allow list, so it is never blocked
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [ip]
   *             properties:
   *               ip:
   *                 type: string
   *     responses:
   *       200:
   *         description: On the allow list
   *       403:
   *         description: Only people who may change the plugin's settings
   */
  router.post(
    "/allowlist",
    ctx.rbac.require("setup") as never,
    async (req: Request, res: Response) => {
      const ip = parseIp(String(req.body?.ip ?? ""));
      if (!ip)
        return res.status(400).json({ error: "ip must be an IP address" });
      const raw = await ctx.settings.get("allowlist");
      const text = typeof raw === "string" ? raw : "";
      if (parseCidrList(text).some((c) => inCidr(ip, c)))
        return res.json({ ok: true, already: true });
      const next = `${text.trimEnd()}${text.trim() ? "\n" : ""}${ip.text}`;
      if (next.length > 10_000)
        return res.status(400).json({ error: "The allow list is full" });
      await ctx.settings.set("allowlist", next);
      res.json({ ok: true });
    },
  );

  // ------------------------------------------------------ Country rules

  const geo = createGeoBlock(deps);

  /**
   * @openapi
   * /plugin-api/doorman/geo:
   *   get:
   *     summary: The country rule on each watched host, and the countries the table knows
   *     tags:
   *       - Doorman
   *     responses:
   *       200:
   *         description: One entry per host, with its rule or null
   */
  router.get("/geo", async (_req: Request, res: Response) => {
    const hosts = await visibleHosts(deps);
    const out = [];
    for (const [hostId, name] of hosts) {
      const state = await collector.runtime(hostId);
      out.push({
        hostId,
        name,
        rule: await readGeo(ctx, hostId),
        sshPort: Number(state.hardening?.settings?.port) || 22,
        termixCountry: state.sshClient ? countryOf(state.sshClient) : null,
        ready: !!state.sshClient,
        tools: state.fwTools ?? null,
      });
    }
    res.json({
      hosts: out,
      countries: deps.geo?.knownCountries() ?? [],
      canBan: await ctx.rbac.has("ban"),
    });
  });

  /**
   * @openapi
   * /plugin-api/doorman/geo/preview:
   *   get:
   *     summary: How many networks some countries hold
   *     tags:
   *       - Doorman
   *     parameters:
   *       - in: query
   *         name: countries
   *         required: true
   *         schema:
   *           type: string
   *         description: Comma separated country codes
   *     responses:
   *       200:
   *         description: IPv4 and IPv6 networks
   */
  router.get("/geo/preview", async (req: Request, res: Response) => {
    const list = String(req.query.countries ?? "")
      .split(",")
      .map((c) => c.trim().toUpperCase())
      .filter((c) => /^[A-Z]{2}$/.test(c))
      .slice(0, 60);
    const nets = countryNetworks(deps, list);
    res.json({ v4: nets.v4.length, v6: nets.v6.length });
  });

  /**
   * @openapi
   * /plugin-api/doorman/geo:
   *   post:
   *     summary: Block countries on every port of a host, or allow only them on SSH
   *     description: >
   *       Loads the countries' networks into ipsets and adds one DROP rule.
   *       Local networks, the address Termix connects from, the caller's
   *       address, the host's own addresses and the allow list stay allowed.
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostId, mode, countries]
   *             properties:
   *               hostId:
   *                 type: integer
   *               mode:
   *                 type: string
   *                 enum: [block, allow]
   *               countries:
   *                 type: array
   *                 items:
   *                   type: string
   *               port:
   *                 type: integer
   *     responses:
   *       200:
   *         description: The rule as set
   *       400:
   *         description: Bad input, no ipset on the host, or the host was never read
   */
  router.post(
    "/geo",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const hostId = await editableHost(req.body?.hostId, res);
      if (hostId === null) return;
      const countries = Array.isArray(req.body?.countries)
        ? (req.body.countries as unknown[]).map(String)
        : [];
      try {
        // Checked here too, so a bad request answers 400 with the reason.
        geo.validate(req.body?.mode, countries, req.body?.port);
      } catch (error) {
        return sendError(res, error);
      }
      const keep = requesterIps(req)
        .map((r) => parseIp(r)?.text)
        .filter((r): r is string => !!r);
      await runOperation(res, "doorman.block-countries", hostId, {
        mode: String(req.body.mode),
        countries: countries.join(","),
        ...(req.body?.port !== undefined
          ? { port: String(req.body.port) }
          : {}),
        ...(keep.length ? { keep: [...new Set(keep)].join(",") } : {}),
        ...(req.body?.install === true ? { install: "yes" } : {}),
      });
    },
  );

  /**
   * @openapi
   * /plugin-api/doorman/geo/remove:
   *   post:
   *     summary: Take the country rule off a host
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostId]
   *             properties:
   *               hostId:
   *                 type: integer
   *     responses:
   *       200:
   *         description: Removed
   */
  router.post(
    "/geo/remove",
    ctx.rbac.require("ban") as never,
    async (req: Request, res: Response) => {
      const hostId = await editableHost(req.body?.hostId, res);
      if (hostId === null) return;
      await runOperation(res, "doorman.unblock-countries", hostId, {});
    },
  );

  // ------------------------------------------------------------ Records

  /**
   * @openapi
   * /plugin-api/doorman/records:
   *   get:
   *     summary: Attempts since the plugin started, the busiest day and address, and tarpit time
   *     tags:
   *       - Doorman
   *     responses:
   *       200:
   *         description: The records of the hosts the caller sees
   */
  router.get("/records", async (_req: Request, res: Response) => {
    const hosts = await visibleHosts(deps);
    const ids = [...hosts.keys()];
    const now = Date.now();
    let total = 0;
    let since: number | null = null;
    let trap: TrapStats | null = null;
    for (const hostId of ids) {
      const state = await collector.runtime(hostId);
      total += state.total ?? 0;
      if (state.totalSince)
        since =
          since === null ? state.totalSince : Math.min(since, state.totalSince);
      trap = mergeTrap(trap, state.trap ?? null);
    }
    const days = Number(await ctx.settings.get("retentionDays")) || 30;
    const [dayTotals, top, today] = await Promise.all([
      store.dayTotals(ids, now - Math.min(365, days) * DAY),
      store.ipTotals(ids, now - DAY, ATTACK_KINDS, 1),
      store.attemptsSince(ids, now - DAY),
    ]);
    const best = dayTotals.reduce<{ t: number; count: number } | null>(
      (b, d) => (!b || d.count > b.count ? d : b),
      null,
    );
    const first = top[0];
    const records: Records = {
      total,
      since,
      nextMilestone: nextMilestone(total),
      bestDay: best,
      attackerOfDay: first
        ? {
            ip: first.ip,
            country: first.country,
            provider: providerOf(first.ip)?.name ?? null,
            count: first.count,
          }
        : null,
      today,
      trap,
    };
    res.json(records);
  });
}

/** Adds up the tarpit time of several hosts. */
export function mergeTrap(
  a: TrapStats | null,
  b: TrapStats | null,
): TrapStats | null {
  if (!a) return b ? { ...b } : null;
  if (!b) return a;
  return {
    connections: a.connections + b.connections,
    seconds: a.seconds + b.seconds,
    longest:
      !a.longest || (b.longest && b.longest.seconds > a.longest.seconds)
        ? b.longest
        : a.longest,
    since:
      a.since === null
        ? b.since
        : b.since === null
          ? a.since
          : Math.min(a.since, b.since),
  };
}
