/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import type { AsnTable } from "./asn.js";
import { inCidr, isPublicIp, parseCidr, parseIp, type Cidr } from "./ip.js";

/**
 * Research and security scanners that scan the whole internet from their
 * own networks, by AS number. They knock on every server and are not after
 * yours; hiding them leaves what is aimed at you. Scanners that rent cloud
 * servers (Shodan, Stretchoid) can't be told apart by network: add their
 * ranges in the settings.
 */
export const SCANNER_ASNS: Record<number, string> = {
  398324: "Censys",
  398705: "Censys",
  398722: "Censys",
  22168: "Shadowserver",
  211680: "BitSight",
  209334: "Modat",
  211298: "Driftnet",
  213412: "ONYPHE",
  208843: "Alpha Strike Labs",
  215778: "Alpha Strike Labs",
  42969: "Alpha Strike Labs",
  42570: "Internet research scan",
  211286: "measurement.network",
};

/** Extra scanners from the settings: AS numbers and networks, with a name. */
export interface ScannerList {
  asns: Map<number, string>;
  nets: Array<{ cidr: Cidr; name: string }>;
}

/**
 * Reads the scanner setting: one entry per line, "AS12345" or a network
 * like "192.241.192.0/19", with an optional name after it.
 */
export function parseScannerList(raw: unknown): ScannerList {
  const out: ScannerList = { asns: new Map(), nets: [] };
  for (const line of String(raw ?? "").split(/[\n,;]/)) {
    const [what, ...rest] = line.trim().split(/\s+/);
    if (!what) continue;
    const name = rest.join(" ").slice(0, 48);
    const as = /^AS(\d{1,10})$/i.exec(what);
    if (as) {
      out.asns.set(Number(as[1]), name || `AS${as[1]}`);
      continue;
    }
    const cidr = parseCidr(what);
    if (cidr && out.nets.length < 500)
      out.nets.push({ cidr, name: name || what });
  }
  return out;
}

export interface Noise {
  /** The scanner an address belongs to, or null. */
  scanner: (ip: string) => string | null;
}

/** Tells known scanners apart, from the built-in list, the table and the setting. */
export function createNoise(
  asn: () => AsnTable | null | undefined,
  extra: () => ScannerList,
): Noise {
  return {
    scanner(raw) {
      const ip = parseIp(raw);
      if (!ip || !isPublicIp(ip)) return null;
      const list = extra();
      for (const n of list.nets) if (inCidr(ip, n.cidr)) return n.name;
      const p = asn()?.lookup(ip);
      if (!p) return null;
      return list.asns.get(p.asn) ?? SCANNER_ASNS[p.asn] ?? null;
    },
  };
}

const RELOAD_MS = 60_000;

/**
 * Hands out a Noise with the scanner list from the admin setting, read again
 * at most once a minute.
 */
export function noiseSource(
  ctx: PluginContext,
  asn: () => AsnTable | null | undefined,
): () => Promise<Noise> {
  let list: ScannerList | null = null;
  let at = 0;
  return async () => {
    if (!list || Date.now() - at > RELOAD_MS) {
      try {
        list = parseScannerList(await ctx.settings.get("scannerList"));
      } catch {
        list ??= { asns: new Map(), nets: [] };
      }
      at = Date.now();
    }
    const current = list;
    return createNoise(asn, () => current);
  };
}
