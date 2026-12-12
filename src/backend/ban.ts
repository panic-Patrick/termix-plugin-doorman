/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import {
  HostScriptError,
  scriptError,
  scriptShell,
  scrub,
} from "@termix-ssh/plugin-sdk/host-scripts";
import type { Collector } from "./collector.js";
import type { AsnTable } from "./asn.js";
import type { Noise } from "./noise.js";
import type { GeoIp } from "./geoip.js";
import {
  cidrOverlaps,
  cidrText,
  inCidr,
  isPublicCidr,
  isPublicIp,
  MIN_BLOCK_BITS,
  parseCidr,
  parseCidrList,
  parseIp,
  type Cidr,
  type ParsedIp,
} from "./ip.js";
import { banScript, parseBanned, unbanScript } from "./scripts.js";
import type { Store } from "./store.js";
import type { Exec } from "./exec.js";

export interface BanDeps {
  ctx: PluginContext;
  store: Store;
  collector: Collector;
  geo: GeoIp | null;
  exec: Exec;
  /** Who runs an address's network; null when the table is missing. */
  asn?: AsnTable | null;
  /** Tells known scanners apart; missing in some tests. */
  noise?: () => Promise<Noise>;
}

/** What a block is for: one address, or a network like 45.155.205.0/24. */
export interface BanTarget {
  /** As stored and sent to the host, like "1.2.3.4" or "1.2.3.0/24". */
  text: string;
  cidr: Cidr;
  /** The address itself for a single address, null for a network. */
  ip: ParsedIp | null;
}

/** Reads an address or a network; a network is moved to its first address. */
export function parseTarget(raw: unknown): BanTarget | null {
  if (typeof raw !== "string") return null;
  const value = raw.trim();
  if (!value.includes("/")) {
    const ip = parseIp(value);
    if (!ip) return null;
    const cidr = parseCidr(ip.text)!;
    return { text: ip.text, cidr, ip };
  }
  const cidr = parseCidr(value);
  if (!cidr) return null;
  const single = cidr.bits === (cidr.family === 4 ? 32 : 128);
  const text = cidrText(cidr);
  return { text, cidr, ip: single ? parseIp(text) : null };
}

/**
 * Checks that an address or network may be blocked on a host: public, not
 * on the allow list, not containing the host's own addresses, the caller's
 * address or the one Termix reaches the host from (that would lock Termix
 * out). Networks go no wider than a /16 or a /32 for IPv6. Throws a 400 with
 * the reason.
 */
export async function checkBan(
  deps: BanDeps,
  hostId: number,
  raw: unknown,
  requesterIp?: string | null,
): Promise<BanTarget> {
  const target = parseTarget(raw);
  if (!target) {
    throw new HostScriptError("That is not an IP address or network", 400);
  }
  const { cidr } = target;
  if (cidr.bits < MIN_BLOCK_BITS[cidr.family]) {
    throw new HostScriptError(
      `A network can be blocked down to a /${MIN_BLOCK_BITS[cidr.family]}, not wider`,
      400,
    );
  }
  if (!isPublicCidr(cidr)) {
    throw new HostScriptError("Only public addresses can be blocked", 400);
  }
  const allow = parseCidrList(await deps.ctx.settings.get("allowlist"));
  if (allow.some((c) => cidrOverlaps(c, cidr))) {
    throw new HostScriptError(
      "This address is on the allow list in the plugin settings",
      400,
    );
  }
  const inside = (raw: string | null | undefined) => {
    const ip = parseIp(raw ?? "");
    return !!ip && inCidr(ip, cidr);
  };
  if (inside(requesterIp)) {
    throw new HostScriptError(
      target.ip
        ? "This is the address you are using Termix from"
        : "This network contains the address you are using Termix from",
      400,
    );
  }
  const state = await deps.collector.runtime(hostId);
  if (!target.ip && !state.sshClient) {
    throw new HostScriptError(
      "Read the host's logs once before blocking a network, so Doorman knows where Termix connects from",
      400,
    );
  }
  if (inside(state.sshClient)) {
    throw new HostScriptError(
      "Termix connects to this host from this address, so blocking it would lock Termix out",
      400,
    );
  }
  if (state.addresses.some((a) => inside(a))) {
    throw new HostScriptError("This is one of the host's own addresses", 400);
  }
  return target;
}

export async function runAsRoot(
  deps: BanDeps,
  hostId: number,
  script: string,
  timeoutMs = 60_000,
) {
  const s = await deps.collector.settings(hostId);
  const result = await deps.exec(
    hostId,
    scriptShell(s.sudo ? "root" : "root-only"),
    {
      stdin: script,
      timeoutMs,
      purpose: "doorman",
      profile: "background",
    },
  );
  if (result.timedOut)
    throw new HostScriptError("The host took too long to answer", 504);
  if (result.code !== 0) {
    throw new HostScriptError(
      scrub(
        scriptError(result.stdout) ||
          result.stderr ||
          "Blocking needs a root login or passwordless sudo on the host",
        500,
      ),
      400,
    );
  }
  return result.stdout;
}

/** Blocks an address or network on a host and records it. Answers the methods used. */
export async function ban(
  deps: BanDeps,
  hostId: number,
  target: BanTarget,
  options: {
    expiresAt?: number | null;
    reason?: "manual" | "auto";
    /** Who it is recorded for; the acting user when left out. */
    createdBy?: string;
  } = {},
): Promise<string> {
  const stdout = await runAsRoot(deps, hostId, banScript(target.text));
  const method = parseBanned(stdout) ?? "unknown";
  const first: ParsedIp = {
    family: target.cidr.family,
    value: target.cidr.base,
    text: target.text,
  };
  await deps.store.addBan({
    hostId,
    ip: target.text,
    country: isPublicIp(first) && deps.geo ? deps.geo.lookup(first) : null,
    method,
    createdBy: options.createdBy ?? String(deps.ctx.currentActor() ?? ""),
    createdAt: Date.now(),
    expiresAt: options.expiresAt ?? null,
    reason: options.reason ?? "manual",
  });
  return method;
}

export async function unban(
  deps: BanDeps,
  hostId: number,
  raw: unknown,
): Promise<void> {
  const target = parseTarget(raw);
  if (!target) {
    throw new HostScriptError("That is not an IP address or network", 400);
  }
  await runAsRoot(deps, hostId, unbanScript(target.text));
  await deps.store.removeBan(hostId, target.text);
}

/** Whether a block (an address or a network) covers an address. */
export function banCovers(ban: string, ip: string): boolean {
  const target = parseTarget(ban);
  const addr = parseIp(ip);
  return !!target && !!addr && inCidr(addr, target.cidr);
}
