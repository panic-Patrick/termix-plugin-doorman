/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Campaign } from "../shared/types.js";

/** A campaign needs at least this many addresses trying the same things. */
export const MIN_CAMPAIGN = 4;
/** What one address tried, at most this many things, makes its signature. */
const SIGNATURE = 8;

const GROUP: Record<string, Campaign["group"]> = {
  password: "ssh",
  invalid: "ssh",
  preauth: "ssh",
  http: "web",
  mail: "mail",
  app: "app",
  firewall: "firewall",
  custom: "custom",
  honeypot: "honeypot",
};

/** A short stable id for a signature. */
function hash(text: string): string {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(36);
}

/**
 * Finds campaigns: addresses that tried the very same set of user names,
 * paths or ports. One address trying "root" says little; dozens trying
 * "ubnt, admin, support" in the same order are one botnet. Needs two or more
 * different tries per address, so the plain "root" crowd does not count.
 */
export function findCampaigns(
  rows: Array<{
    ip: string;
    kind: string;
    detail: string;
    country: string | null;
    count: number;
    firstAt: number;
    lastAt: number;
  }>,
  limit = 30,
): Campaign[] {
  const perIp = new Map<
    string,
    {
      ip: string;
      group: Campaign["group"];
      country: string | null;
      count: number;
      firstAt: number;
      lastAt: number;
      tried: Map<string, number>;
    }
  >();
  for (const r of rows) {
    const group = GROUP[r.kind];
    if (!group || !r.detail) continue;
    const key = `${group}|${r.ip}`;
    const row = perIp.get(key) ?? {
      ip: r.ip,
      group,
      country: r.country,
      count: 0,
      firstAt: r.firstAt,
      lastAt: r.lastAt,
      tried: new Map<string, number>(),
    };
    row.count += r.count;
    row.firstAt = Math.min(row.firstAt, r.firstAt);
    row.lastAt = Math.max(row.lastAt, r.lastAt);
    row.tried.set(r.detail, (row.tried.get(r.detail) ?? 0) + r.count);
    perIp.set(key, row);
  }
  const groups = new Map<string, Campaign>();
  for (const row of perIp.values()) {
    if (row.tried.size < 2) continue;
    const details = [...row.tried]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, SIGNATURE)
      .map(([d]) => d)
      .sort();
    const signature = `${row.group}|${details.join("\u0000")}`;
    let c = groups.get(signature);
    if (!c) {
      c = {
        id: hash(signature),
        group: row.group,
        details,
        addresses: 0,
        count: 0,
        firstAt: row.firstAt,
        lastAt: row.lastAt,
        countries: [],
        ips: [],
      };
      groups.set(signature, c);
    }
    c.addresses += 1;
    c.count += row.count;
    c.firstAt = Math.min(c.firstAt, row.firstAt);
    c.lastAt = Math.max(c.lastAt, row.lastAt);
    c.ips.push({ ip: row.ip, country: row.country, count: row.count });
  }
  return [...groups.values()]
    .filter((c) => c.addresses >= MIN_CAMPAIGN)
    .map((c) => {
      const byCountry = new Map<string, number>();
      for (const ip of c.ips) {
        const cc = ip.country ?? "--";
        byCountry.set(cc, (byCountry.get(cc) ?? 0) + 1);
      }
      return {
        ...c,
        countries: [...byCountry]
          .map(([key, count]) => ({ key, count }))
          .sort((a, b) => b.count - a.count),
        ips: c.ips.sort((a, b) => b.count - a.count).slice(0, 100),
      };
    })
    .sort((a, b) => b.addresses - a.addresses || b.count - a.count)
    .slice(0, limit);
}
