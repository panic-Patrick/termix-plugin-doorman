/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  and,
  asc,
  desc,
  eq,
  gte,
  inArray,
  like,
  lt,
  ne,
  notInArray,
  or,
  sql,
} from "drizzle-orm";
import type { BetterSQLite3Database } from "drizzle-orm/better-sqlite3";
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import {
  ipSortKey,
  SORT_FIRST_DIR,
  type AttackerRow,
  type AttackerSort,
  type BanRow,
  type CountRow,
  type EventRow,
  type IpRow,
  type PairRow,
  type TimelinePoint,
  type SortDir,
} from "../shared/types.js";
import { ATTACK_KINDS, type EventKind, type LogEvent } from "./parse.js";

// The table objects ctx.db.define hands back. Drizzle's types are per
// dialect, so the queries treat them loosely, like the template does.
/* eslint-disable @typescript-eslint/no-explicit-any */
type Table = any;

/** Kinds whose detail is a user name. */
const USER_KINDS = ["password", "invalid", "preauth", "mail", "app", "custom"];
const n = (v: unknown) => Number(v ?? 0) || 0;

export interface Store {
  addEvents: (
    hostId: number,
    rows: Array<LogEvent & { country: string | null }>,
  ) => Promise<void>;
  prune: (before: number) => Promise<void>;
  attemptsSince: (
    hostIds: number[],
    since: number,
    kinds?: readonly EventKind[],
  ) => Promise<number>;
  /**
   * Totals and top lists, for attacks of the given kinds (all by default),
   * leaving out the addresses in `exclude` (known scanners).
   */
  summary: (
    hostIds: number[],
    since: number,
    bucketMs: number,
    kinds?: readonly EventKind[],
    exclude?: string[],
  ) => Promise<StoreSummary>;
  /** Every address in the range, a page at a time, with what it did. */
  attackers: (
    hostIds: number[],
    since: number,
    kinds: readonly EventKind[],
    options: AttackerQuery,
  ) => Promise<{
    total: number;
    rows: Omit<AttackerRow, "bannedOn" | "provider" | "scanner">[];
  }>;
  bans: (hostIds: number[]) => Promise<BanRow[]>;
  addBan: (row: Omit<BanRow, "id">) => Promise<void>;
  removeBan: (hostId: number, ip: string) => Promise<void>;
  /** Attempts per time bucket, for the weekday and hour heat map. */
  timeBuckets: (
    hostIds: number[],
    since: number,
    kinds: readonly EventKind[],
    bucketMs: number,
    exclude?: string[],
  ) => Promise<Array<{ t: number; count: number }>>;
  /** Attempts per time bucket, country and host, for the time lapse. */
  countryBuckets: (
    hostIds: number[],
    since: number,
    kinds: readonly EventKind[],
    bucketMs: number,
    exclude?: string[],
  ) => Promise<Array<{ t: number; cc: string; hostId: number; count: number }>>;
  /** Addresses that tried a login on more than one service, most attempts first. */
  targetedIps: (
    hostIds: number[],
    since: number,
    limit?: number,
  ) => Promise<string[]>;
  /** What some addresses did, by host, kind and detail. */
  ipBreakdown: (
    hostIds: number[],
    since: number,
    ips: string[],
  ) => Promise<
    Array<{
      ip: string;
      hostId: number;
      kind: string;
      detail: string;
      country: string | null;
      count: number;
      firstAt: number;
      lastAt: number;
    }>
  >;
  /** Totals by detail for any kinds (commands included), most first. */
  detailTotals: (
    hostIds: number[],
    since: number,
    kinds: readonly string[],
    limit?: number,
  ) => Promise<Array<{ detail: string; count: number; ips: number }>>;
  /** The last events of one kind, newest first. */
  recentOf: (
    hostIds: number[],
    since: number,
    kind: string,
    limit?: number,
  ) => Promise<EventRow[]>;
  /** Countries logins to a host came from. */
  loginCountries: (hostId: number) => Promise<string[]>;
  /** Blocks whose time is up, on any host. */
  expiredBans: (now: number) => Promise<BanRow[]>;
  /** Failed SSH logins from one address on a host since a time. */
  failuresFrom: (hostId: number, ip: string, since: number) => Promise<number>;
  /** Everything one address did on the given hosts, for its detail page. */
  ipActivity: (
    hostIds: number[],
    ip: string,
    dayMs: number,
  ) => Promise<{
    rows: Array<{
      hostId: number;
      kind: string;
      detail: string;
      count: number;
      firstAt: number;
      lastAt: number;
    }>;
    recent: EventRow[];
    days: Array<{ t: number; count: number }>;
  }>;
  /** Attempts per day (UTC) since a time, for the records. */
  dayTotals: (
    hostIds: number[],
    since: number,
  ) => Promise<Array<{ t: number; count: number }>>;
  /** Attempts per host, for the badges in the host list. */
  hostTotals: (
    hostIds: number[],
    since: number,
  ) => Promise<Array<{ hostId: number; count: number }>>;
  /** Attempts per address, for the networks, campaigns and rules. */
  ipTotals: (
    hostIds: number[],
    since: number,
    kinds: readonly EventKind[],
    limit?: number,
  ) => Promise<Array<{ ip: string; country: string | null; count: number }>>;
  /** Attempts per address and what it tried, for campaigns and the root rule. */
  ipDetails: (
    hostIds: number[],
    since: number,
    kinds: readonly EventKind[],
    limit?: number,
  ) => Promise<
    Array<{
      ip: string;
      kind: string;
      detail: string;
      country: string | null;
      count: number;
      firstAt: number;
      lastAt: number;
    }>
  >;
}

export interface AttackerQuery {
  /** Part of an address, or a two letter country code. */
  search?: string;
  /** Only these addresses, like the blocked ones. */
  onlyIps?: string[];
  /** Never these addresses, like known scanners. */
  excludeIps?: string[];
  sort: AttackerSort;
  /** Defaults to the column's own direction. */
  dir?: SortDir;
  offset: number;
  limit: number;
}

/** Sorting by address reads at most this many addresses. */
export const MAX_ADDRESS_SORT = 100_000;
/** At most this many addresses are left out of a query by name. */
export const MAX_EXCLUDE = 5_000;

export interface StoreSummary {
  attempts: number;
  ips: number;
  countries: number;
  kinds: CountRow[];
  byCountry: Array<CountRow & { ips: number }>;
  byHost: CountRow[];
  pairs: PairRow[];
  users: CountRow[];
  paths: CountRow[];
  ports: CountRow[];
  sources: CountRow[];
  topIps: IpRow[];
  recent: EventRow[];
  logins: EventRow[];
  timeline: TimelinePoint[];
}

export function createStore(
  ctx: PluginContext,
  events: Table,
  bans: Table,
): Store {
  const client = () => ctx.db.client<BetterSQLite3Database>();
  const scope = (hostIds: number[], since: number) =>
    and(inArray(events.hostId, hostIds), gte(events.at, since));
  /** Leaves addresses out, or nothing for an empty list. */
  const without = (ips: string[] | undefined) =>
    ips && ips.length
      ? notInArray(events.ip, ips.slice(0, MAX_EXCLUDE))
      : undefined;
  const total = sql<number>`sum(${events.count})`;

  const toEvent = (r: any): EventRow => ({
    at: n(r.at),
    hostId: n(r.hostId),
    ip: String(r.ip),
    country: r.country ?? null,
    kind: String(r.kind),
    detail: String(r.detail ?? ""),
    source: String(r.source ?? ""),
    count: n(r.count),
  });

  return {
    async addEvents(hostId, rows) {
      if (!rows.length) return;
      const db = await client();
      for (let i = 0; i < rows.length; i += 200) {
        await db.insert(events).values(
          rows.slice(i, i + 200).map((r) => ({
            hostId,
            at: r.at,
            ip: r.ip,
            country: r.country,
            kind: r.kind,
            detail: r.detail,
            source: r.source,
            count: r.count,
          })),
        );
      }
      await ctx.db.persist({ lazy: true });
    },

    async prune(before) {
      const db = await client();
      await db.delete(events).where(lt(events.at, before));
      await ctx.db.persist({ lazy: true });
    },

    async attemptsSince(hostIds, since, kinds = ATTACK_KINDS) {
      if (!hostIds.length) return 0;
      const db = await client();
      const [row] = await db
        .select({ total })
        .from(events)
        .where(and(scope(hostIds, since), inArray(events.kind, [...kinds])));
      return n(row?.total);
    },

    async summary(hostIds, since, bucketMs, only = ATTACK_KINDS, exclude) {
      const empty: StoreSummary = {
        attempts: 0,
        ips: 0,
        countries: 0,
        kinds: [],
        byCountry: [],
        byHost: [],
        pairs: [],
        users: [],
        paths: [],
        ports: [],
        sources: [],
        topIps: [],
        recent: [],
        logins: [],
        timeline: [],
      };
      if (!hostIds.length) return empty;
      const db = await client();
      const shown: string[] = ATTACK_KINDS.filter((k) => only.includes(k));
      const where = and(
        scope(hostIds, since),
        inArray(events.kind, shown),
        without(exclude),
      );
      const ofKinds = (list: readonly string[]) =>
        and(
          scope(hostIds, since),
          // "-" keeps the list from being empty, which SQL refuses.
          inArray(events.kind, [...shown.filter((k) => list.includes(k)), "-"]),
          without(exclude),
        );

      const [totals] = await db
        .select({
          total,
          ips: sql<number>`count(distinct ${events.ip})`,
          countries: sql<number>`count(distinct ${events.country})`,
        })
        .from(events)
        .where(where);

      const kinds = await db
        .select({ key: events.kind, total })
        .from(events)
        .where(where)
        .groupBy(events.kind);

      const byCountry = await db
        .select({
          key: events.country,
          total,
          ips: sql<number>`count(distinct ${events.ip})`,
        })
        .from(events)
        .where(where)
        .groupBy(events.country)
        .orderBy(desc(total))
        .limit(260);

      const byHost = await db
        .select({ key: events.hostId, total })
        .from(events)
        .where(where)
        .groupBy(events.hostId);

      const pairs = await db
        .select({ country: events.country, hostId: events.hostId, total })
        .from(events)
        .where(where)
        .groupBy(events.country, events.hostId)
        .orderBy(desc(total))
        .limit(400);

      const users = await db
        .select({ key: events.detail, total })
        .from(events)
        .where(and(ofKinds(USER_KINDS), ne(events.detail, "")))
        .groupBy(events.detail)
        .orderBy(desc(total))
        .limit(12);

      const paths = await db
        .select({ key: events.detail, total })
        .from(events)
        .where(ofKinds(["http"]))
        .groupBy(events.detail)
        .orderBy(desc(total))
        .limit(12);

      const ports = await db
        .select({ key: events.detail, total })
        .from(events)
        .where(ofKinds(["firewall"]))
        .groupBy(events.detail)
        .orderBy(desc(total))
        .limit(12);

      const sources = await db
        .select({ key: events.source, total })
        .from(events)
        .where(where)
        .groupBy(events.source)
        .orderBy(desc(total))
        .limit(20);

      const topIps = await db
        .select({
          ip: events.ip,
          country: events.country,
          total,
          last: sql<number>`max(${events.at})`,
          hosts: sql<number>`count(distinct ${events.hostId})`,
        })
        .from(events)
        .where(where)
        .groupBy(events.ip, events.country)
        .orderBy(desc(total))
        .limit(25);

      const recent = await db
        .select()
        .from(events)
        .where(where)
        .orderBy(desc(events.at), desc(events.id))
        .limit(60);

      const logins = await db
        .select()
        .from(events)
        .where(and(scope(hostIds, since), eq(events.kind, "login")))
        .orderBy(desc(events.at), desc(events.id))
        .limit(20);

      // at - at % bucket works the same on SQLite, PostgreSQL and MySQL. The
      // size is written into the query, not bound, so the select and the
      // group by are the same expression on PostgreSQL.
      const size = sql.raw(String(Math.max(1, Math.floor(bucketMs))));
      const bucket = sql<number>`(${events.at} - ${events.at} % ${size})`;
      const timeline = await db
        .select({ t: bucket, total })
        .from(events)
        .where(where)
        .groupBy(bucket)
        .orderBy(bucket);

      return {
        attempts: n(totals?.total),
        ips: n(totals?.ips),
        countries: n(totals?.countries),
        kinds: kinds.map((r: any) => ({
          key: String(r.key),
          count: n(r.total),
        })),
        byCountry: byCountry.map((r: any) => ({
          key: r.key ?? "--",
          count: n(r.total),
          ips: n(r.ips),
        })),
        byHost: byHost.map((r: any) => ({
          key: String(r.key),
          count: n(r.total),
        })),
        pairs: pairs.map((r: any) => ({
          country: r.country ?? "--",
          hostId: n(r.hostId),
          count: n(r.total),
        })),
        users: users.map((r: any) => ({
          key: String(r.key),
          count: n(r.total),
        })),
        paths: paths.map((r: any) => ({
          key: String(r.key),
          count: n(r.total),
        })),
        ports: ports.map((r: any) => ({
          key: String(r.key),
          count: n(r.total),
        })),
        sources: sources.map((r: any) => ({
          key: String(r.key) || "sshd",
          count: n(r.total),
        })),
        topIps: topIps.map((r: any) => ({
          ip: String(r.ip),
          country: r.country ?? null,
          count: n(r.total),
          lastAt: n(r.last),
          hosts: n(r.hosts),
        })),
        recent: recent.map(toEvent),
        logins: logins.map(toEvent),
        timeline: timeline.map((r: any) => ({ t: n(r.t), count: n(r.total) })),
      };
    },

    async attackers(hostIds, since, kinds, o) {
      const shown: string[] = ATTACK_KINDS.filter((k) => kinds.includes(k));
      if (!hostIds.length || !shown.length) return { total: 0, rows: [] };
      if (o.onlyIps && !o.onlyIps.length) return { total: 0, rows: [] };
      const db = await client();
      const parts = [scope(hostIds, since), inArray(events.kind, shown)];
      if (o.onlyIps) parts.push(inArray(events.ip, o.onlyIps));
      const skip = without(o.excludeIps);
      if (skip) parts.push(skip);
      const search = (o.search ?? "").trim();
      if (search) {
        // Only address characters reach LIKE, so % and _ can't sneak in.
        const part = search.replace(/[^0-9a-fA-F:.]/g, "");
        const byCountry = /^[A-Za-z]{2}$/.test(search)
          ? eq(events.country, search.toUpperCase())
          : undefined;
        const byIp = part
          ? like(events.ip, `%${part.toLowerCase()}%`)
          : undefined;
        const match =
          byCountry && byIp ? or(byCountry, byIp) : (byCountry ?? byIp);
        if (!match) return { total: 0, rows: [] };
        parts.push(match);
      }
      const where = and(...parts);

      const [counted] = await db
        .select({ total: sql<number>`count(distinct ${events.ip})` })
        .from(events)
        .where(where);
      const first = sql<number>`min(${events.at})`;
      const last = sql<number>`max(${events.at})`;
      const hosts = sql<number>`count(distinct ${events.hostId})`;
      const dir = o.dir ?? SORT_FIRST_DIR[o.sort];
      const by = dir === "asc" ? asc : desc;
      const select = {
        ip: events.ip,
        country: sql<string | null>`max(${events.country})`,
        total,
        first,
        last,
      };
      let page: any[];
      if (o.sort === "address") {
        // Addresses sort by number, which SQL can't do for text: sort here.
        const all = await db
          .select({ ip: events.ip })
          .from(events)
          .where(where)
          .groupBy(events.ip)
          .limit(MAX_ADDRESS_SORT);
        const keyed = all
          .map((r: any) => String(r.ip))
          .map((ip: string) => [ipSortKey(ip), ip] as const)
          .sort((a: readonly [string, string], b: readonly [string, string]) =>
            a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
          );
        if (dir === "desc") keyed.reverse();
        const slice = keyed
          .slice(o.offset, o.offset + o.limit)
          .map(([, ip]: readonly [string, string]) => ip);
        if (!slice.length) return { total: n(counted?.total), rows: [] };
        const found = await db
          .select(select)
          .from(events)
          .where(and(where, inArray(events.ip, slice)))
          .groupBy(events.ip);
        const at = new Map(slice.map((ip: string, i: number) => [ip, i]));
        page = found.sort(
          (a: any, b: any) => at.get(String(a.ip))! - at.get(String(b.ip))!,
        );
      } else {
        const order =
          o.sort === "last"
            ? [by(last)]
            : o.sort === "first"
              ? [by(first)]
              : o.sort === "hosts"
                ? [by(hosts), desc(total)]
                : o.sort === "country"
                  ? [
                      by(sql`coalesce(max(${events.country}), 'ZZZ')`),
                      desc(total),
                    ]
                  : [by(total)];
        page = await db
          .select(select)
          .from(events)
          .where(where)
          .groupBy(events.ip)
          .orderBy(...order, asc(events.ip))
          .limit(o.limit)
          .offset(o.offset);
      }
      if (!page.length) return { total: n(counted?.total), rows: [] };

      const ips = page.map((r: any) => String(r.ip));
      const inPage = and(where, inArray(events.ip, ips));
      const [byHost, byKind, byDetail] = await Promise.all([
        db
          .select({ ip: events.ip, hostId: events.hostId, total })
          .from(events)
          .where(inPage)
          .groupBy(events.ip, events.hostId)
          .orderBy(desc(total)),
        db
          .select({ ip: events.ip, kind: events.kind, total })
          .from(events)
          .where(inPage)
          .groupBy(events.ip, events.kind)
          .orderBy(desc(total)),
        db
          .select({
            ip: events.ip,
            kind: events.kind,
            detail: events.detail,
            total,
          })
          .from(events)
          .where(and(inPage, ne(events.detail, "")))
          .groupBy(events.ip, events.kind, events.detail)
          .orderBy(desc(total)),
      ]);
      const rows = page.map((r: any) => {
        const ip = String(r.ip);
        return {
          ip,
          country: r.country ?? null,
          count: n(r.total),
          firstAt: n(r.first),
          lastAt: n(r.last),
          hosts: byHost
            .filter((h: any) => h.ip === ip)
            .map((h: any) => ({ hostId: n(h.hostId), count: n(h.total) })),
          kinds: byKind
            .filter((k: any) => k.ip === ip)
            .map((k: any) => ({ key: String(k.kind), count: n(k.total) })),
          details: byDetail
            .filter((d: any) => d.ip === ip)
            .slice(0, 5)
            .map((d: any) => ({
              kind: String(d.kind),
              detail: String(d.detail),
              count: n(d.total),
            })),
        };
      });
      return { total: n(counted?.total), rows };
    },

    async bans(hostIds) {
      if (!hostIds.length) return [];
      const db = await client();
      const rows = await db
        .select()
        .from(bans)
        .where(inArray(bans.hostId, hostIds))
        .orderBy(desc(bans.createdAt));
      return rows.map((r: any) => ({
        id: n(r.id),
        hostId: n(r.hostId),
        ip: String(r.ip),
        country: r.country ?? null,
        method: String(r.method),
        createdBy: String(r.createdBy),
        createdAt: n(r.createdAt),
        expiresAt:
          r.expiresAt === null || r.expiresAt === undefined
            ? null
            : n(r.expiresAt),
        reason: r.reason === "auto" ? "auto" : "manual",
      }));
    },

    async addBan(row) {
      const db = await client();
      await db
        .delete(bans)
        .where(and(eq(bans.hostId, row.hostId), eq(bans.ip, row.ip)));
      await db.insert(bans).values(row);
      await ctx.db.persist();
    },

    async timeBuckets(hostIds, since, kinds, bucketMs, exclude) {
      const shown: string[] = ATTACK_KINDS.filter((k) => kinds.includes(k));
      if (!hostIds.length || !shown.length) return [];
      const db = await client();
      const size = sql.raw(String(Math.max(1, Math.floor(bucketMs))));
      const bucket = sql<number>`(${events.at} - ${events.at} % ${size})`;
      const rows = await db
        .select({ t: bucket, total })
        .from(events)
        .where(
          and(
            scope(hostIds, since),
            inArray(events.kind, shown),
            without(exclude),
          ),
        )
        .groupBy(bucket)
        .orderBy(bucket);
      return rows.map((r: any) => ({ t: n(r.t), count: n(r.total) }));
    },

    async countryBuckets(hostIds, since, kinds, bucketMs, exclude) {
      const shown: string[] = ATTACK_KINDS.filter((k) => kinds.includes(k));
      if (!hostIds.length || !shown.length) return [];
      const db = await client();
      const size = sql.raw(String(Math.max(1, Math.floor(bucketMs))));
      const bucket = sql<number>`(${events.at} - ${events.at} % ${size})`;
      const rows = await db
        .select({
          t: bucket,
          cc: events.country,
          hostId: events.hostId,
          total,
        })
        .from(events)
        .where(
          and(
            scope(hostIds, since),
            inArray(events.kind, shown),
            sql`${events.country} is not null`,
            without(exclude),
          ),
        )
        .groupBy(bucket, events.country, events.hostId)
        .orderBy(bucket)
        .limit(100_000);
      return rows.map((r: any) => ({
        t: n(r.t),
        cc: String(r.cc),
        hostId: n(r.hostId),
        count: n(r.total),
      }));
    },

    async loginCountries(hostId) {
      const db = await client();
      const rows = await db
        .selectDistinct({ cc: events.country })
        .from(events)
        .where(
          and(
            eq(events.hostId, hostId),
            eq(events.kind, "login"),
            sql`${events.country} is not null`,
          ),
        )
        .limit(500);
      return rows.map((r: any) => String(r.cc));
    },

    async expiredBans(now) {
      const db = await client();
      const rows = await db
        .select()
        .from(bans)
        .where(
          and(sql`${bans.expiresAt} is not null`, lt(bans.expiresAt, now + 1)),
        )
        .orderBy(asc(bans.expiresAt))
        .limit(200);
      return rows.map((r: any) => ({
        id: n(r.id),
        hostId: n(r.hostId),
        ip: String(r.ip),
        country: r.country ?? null,
        method: String(r.method),
        createdBy: String(r.createdBy),
        createdAt: n(r.createdAt),
        expiresAt: n(r.expiresAt),
        reason: r.reason === "auto" ? "auto" : "manual",
      }));
    },

    async failuresFrom(hostId, ip, since) {
      const db = await client();
      const [row] = await db
        .select({ total })
        .from(events)
        .where(
          and(
            eq(events.hostId, hostId),
            eq(events.ip, ip),
            gte(events.at, since),
            inArray(events.kind, ["password", "invalid", "preauth"]),
          ),
        );
      return n(row?.total);
    },

    async ipActivity(hostIds, ip, dayMs) {
      if (!hostIds.length) return { rows: [], recent: [], days: [] };
      const db = await client();
      const where = and(inArray(events.hostId, hostIds), eq(events.ip, ip));
      const rows = await db
        .select({
          hostId: events.hostId,
          kind: events.kind,
          detail: events.detail,
          total,
          firstAt: sql<number>`min(${events.at})`,
          lastAt: sql<number>`max(${events.at})`,
        })
        .from(events)
        .where(where)
        .groupBy(events.hostId, events.kind, events.detail)
        .orderBy(desc(total))
        .limit(500);
      const recent = await db
        .select()
        .from(events)
        .where(where)
        .orderBy(desc(events.at), desc(events.id))
        .limit(100);
      const size = sql.raw(String(Math.max(1, Math.floor(dayMs))));
      const bucket = sql<number>`(${events.at} - ${events.at} % ${size})`;
      const days = await db
        .select({ t: bucket, total })
        .from(events)
        .where(and(where, notInArray(events.kind, ["login", "command"])))
        .groupBy(bucket)
        .orderBy(bucket);
      return {
        rows: rows.map((r: any) => ({
          hostId: n(r.hostId),
          kind: String(r.kind),
          detail: String(r.detail ?? ""),
          count: n(r.total),
          firstAt: n(r.firstAt),
          lastAt: n(r.lastAt),
        })),
        recent: recent.map(toEvent),
        days: days.map((r: any) => ({ t: n(r.t), count: n(r.total) })),
      };
    },

    async dayTotals(hostIds, since) {
      if (!hostIds.length) return [];
      const db = await client();
      const bucket = sql<number>`(${events.at} - ${events.at} % 86400000)`;
      const rows = await db
        .select({ t: bucket, total })
        .from(events)
        .where(
          and(scope(hostIds, since), inArray(events.kind, [...ATTACK_KINDS])),
        )
        .groupBy(bucket)
        .orderBy(bucket);
      return rows.map((r: any) => ({ t: n(r.t), count: n(r.total) }));
    },

    async hostTotals(hostIds, since) {
      if (!hostIds.length) return [];
      const db = await client();
      const rows = await db
        .select({ hostId: events.hostId, total })
        .from(events)
        .where(
          and(scope(hostIds, since), inArray(events.kind, [...ATTACK_KINDS])),
        )
        .groupBy(events.hostId);
      return rows.map((r: any) => ({ hostId: n(r.hostId), count: n(r.total) }));
    },

    async ipTotals(hostIds, since, kinds, limit = 20_000) {
      const shown: string[] = ATTACK_KINDS.filter((k) => kinds.includes(k));
      if (!hostIds.length || !shown.length) return [];
      const db = await client();
      const rows = await db
        .select({
          ip: events.ip,
          country: sql<string | null>`max(${events.country})`,
          total,
        })
        .from(events)
        .where(and(scope(hostIds, since), inArray(events.kind, shown)))
        .groupBy(events.ip)
        .orderBy(desc(total))
        .limit(limit);
      return rows.map((r: any) => ({
        ip: String(r.ip),
        country: r.country ?? null,
        count: n(r.total),
      }));
    },

    async ipDetails(hostIds, since, kinds, limit = 50_000) {
      const shown: string[] = ATTACK_KINDS.filter((k) => kinds.includes(k));
      if (!hostIds.length || !shown.length) return [];
      const db = await client();
      const rows = await db
        .select({
          ip: events.ip,
          kind: events.kind,
          detail: events.detail,
          country: sql<string | null>`max(${events.country})`,
          total,
          first: sql<number>`min(${events.at})`,
          last: sql<number>`max(${events.at})`,
        })
        .from(events)
        .where(
          and(
            scope(hostIds, since),
            inArray(events.kind, shown),
            ne(events.detail, ""),
          ),
        )
        .groupBy(events.ip, events.kind, events.detail)
        .orderBy(desc(total))
        .limit(limit);
      return rows.map((r: any) => ({
        ip: String(r.ip),
        kind: String(r.kind),
        detail: String(r.detail),
        country: r.country ?? null,
        count: n(r.total),
        firstAt: n(r.first),
        lastAt: n(r.last),
      }));
    },

    async targetedIps(hostIds, since, limit = 300) {
      if (!hostIds.length) return [];
      const db = await client();
      const groups = sql<number>`count(distinct case
        when ${events.kind} in ('password', 'invalid', 'preauth') then 'ssh'
        when ${events.kind} = 'http' then 'web'
        when ${events.kind} = 'mail' then 'mail'
        when ${events.kind} = 'app' then 'app'
        when ${events.kind} = 'custom' then 'custom'
      end)`;
      const rows = await db
        .select({ ip: events.ip, total })
        .from(events)
        .where(
          and(
            scope(hostIds, since),
            inArray(events.kind, [
              "password",
              "invalid",
              "preauth",
              "http",
              "mail",
              "app",
              "custom",
            ]),
          ),
        )
        .groupBy(events.ip)
        .having(sql`${groups} >= 2`)
        .orderBy(desc(total))
        .limit(limit);
      return rows.map((r: any) => String(r.ip));
    },

    async ipBreakdown(hostIds, since, ips) {
      if (!hostIds.length || !ips.length) return [];
      const db = await client();
      const rows = await db
        .select({
          ip: events.ip,
          hostId: events.hostId,
          kind: events.kind,
          detail: events.detail,
          country: sql<string | null>`max(${events.country})`,
          total,
          first: sql<number>`min(${events.at})`,
          last: sql<number>`max(${events.at})`,
        })
        .from(events)
        .where(
          and(
            scope(hostIds, since),
            inArray(events.kind, [...ATTACK_KINDS]),
            inArray(events.ip, ips.slice(0, 1000)),
          ),
        )
        .groupBy(events.ip, events.hostId, events.kind, events.detail)
        .orderBy(desc(total))
        .limit(20_000);
      return rows.map((r: any) => ({
        ip: String(r.ip),
        hostId: n(r.hostId),
        kind: String(r.kind),
        detail: String(r.detail ?? ""),
        country: r.country ?? null,
        count: n(r.total),
        firstAt: n(r.first),
        lastAt: n(r.last),
      }));
    },

    async detailTotals(hostIds, since, kinds, limit = 5_000) {
      if (!hostIds.length || !kinds.length) return [];
      const db = await client();
      const rows = await db
        .select({
          detail: events.detail,
          total,
          ips: sql<number>`count(distinct ${events.ip})`,
        })
        .from(events)
        .where(
          and(
            scope(hostIds, since),
            inArray(events.kind, [...kinds]),
            ne(events.detail, ""),
          ),
        )
        .groupBy(events.detail)
        .orderBy(desc(total))
        .limit(limit);
      return rows.map((r: any) => ({
        detail: String(r.detail),
        count: n(r.total),
        ips: n(r.ips),
      }));
    },

    async recentOf(hostIds, since, kind, limit = 40) {
      if (!hostIds.length) return [];
      const db = await client();
      const rows = await db
        .select()
        .from(events)
        .where(and(scope(hostIds, since), eq(events.kind, kind)))
        .orderBy(desc(events.at), desc(events.id))
        .limit(limit);
      return rows.map(toEvent);
    },

    async removeBan(hostId, ip) {
      const db = await client();
      await db
        .delete(bans)
        .where(and(eq(bans.hostId, hostId), eq(bans.ip, ip)));
      await ctx.db.persist();
    },
  };
}
