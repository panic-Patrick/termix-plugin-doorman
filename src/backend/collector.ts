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
import type { GeoIp } from "./geoip.js";
import { inCidr, isPublicIp, parseCidrList, parseIp } from "./ip.js";
import {
  aggregate,
  ATTACK_KINDS,
  LOGIN_KINDS,
  parseCollectOutput,
  parseCustomSources,
  type CollectOutput,
  type CustomSource,
  type ExternalDecision,
  type LogEvent,
} from "./parse.js";
import {
  banCheckScript,
  collectScript,
  MAX_FILES,
  parseBanCheck,
} from "./scripts.js";
import {
  serviceGroups,
  type BanCheck,
  type HostChange,
  type HostExposure,
  type HostUpdates,
  type TrapStats,
} from "../shared/types.js";
import { isMuted } from "./mutes.js";
import { bookDays } from "./calendar.js";
import { buildExposure, riskyKeys } from "./exposure.js";
import type { Noise } from "./noise.js";
import type { RawSession } from "./parse.js";
import {
  ALERT_CHANGES,
  changeText,
  diffWatch,
  MAX_CHANGES,
  type Watch,
} from "./watch.js";
import type { Exec } from "./exec.js";
import type { Store } from "./store.js";

export const ENABLE_KEY = "enableDoorman";
export const TICK_MS = 60_000;
const DAY_MS = 86_400_000;
/** A host seen for the first time is read back this far. */
const FIRST_LOOKBACK_MS = DAY_MS;
/** A host that was out of reach longer than this skips the gap. */
const MAX_LOOKBACK_MS = 7 * DAY_MS;
const SPIKE_REPEAT_MS = 6 * 3_600_000;
/** Log files are read by position; a line this much older than the round's start is dropped. */
const FILE_SLACK_MS = 3_600_000;
const PARALLEL = 3;

export interface HostSettings {
  enabled: boolean;
  sudo: boolean;
  intervalMs: number;
  web: boolean;
  mail: boolean;
  apps: boolean;
  firewall: boolean;
  custom: CustomSource[];
  /** Line numbers of custom sources that could not be read. */
  customInvalid: number[];
  country: string | null;
}

/** What the plugin remembers about a host between collections, in ctx.kv. */
export interface HostRuntime {
  /** The host's clock, in seconds, where the next collection starts. */
  cursor: number | null;
  lastCollectAt: number | null;
  lastError: string | null;
  warnings: string[];
  sources: string[];
  country: string | null;
  /** The address Termix reaches the host from, which must never be banned. */
  sshClient: string | null;
  /** The host's own addresses. */
  addresses: string[];
  /** Where each log file was read up to. */
  files: Record<string, { ino: string; off: number }>;
  lastSpikeAt: number | null;
  /** The host's boot id at the last reading: a new one means it restarted. */
  bootId: string | null;
  /** When the blocks on the host were last checked. */
  banCheckAt: number | null;
  /** The result of that check, by address. */
  banChecks: Record<string, BanCheck>;
  /** Accounts people can log in with on the host. */
  users: string[];
  /** The SSH server's settings at the last reading. */
  hardening: {
    source: "sshd" | "config";
    settings: Record<string, string>;
    fail2ban: "active" | "inactive" | "none" | null;
    at: number;
  } | null;
  /** Countries logins came from; null until the first reading set them. */
  loginCountries: string[] | null;
  /** When each attacked account was last warned about. */
  userAlerts: Record<string, number>;
  /** When each address was last warned about for a login after failures. */
  loginAlerts: Record<string, number>;
  /** Who may get in, to notice changes; null until the first reading. */
  watch: Watch | null;
  /** The last changes noticed, newest first. */
  changes: HostChange[];
  /** Bans fail2ban and CrowdSec hold, as last read. */
  external: {
    fail2ban: Record<string, string[]> | null;
    crowdsec: ExternalDecision[] | null;
    /** Where cscli runs: "host" or "docker:<container>". */
    crowdsecVia: string | null;
    crowdsecState: "active" | "inactive" | "none" | null;
    fail2banState: "active" | "inactive" | "none" | null;
    root: boolean | null;
    at: number;
  } | null;
  /** Time bots spent in a tarpit on this host. */
  trap: TrapStats | null;
  /** What a country rule could use on the host. */
  fwTools: { nft: boolean; ipset: boolean; pm: string | null } | null;
  /** Attempts counted since the plugin started watching the host. */
  total: number;
  totalSince: number | null;
  /** What answers from outside, as last read. */
  exposure: HostExposure | null;
  /** Risky open ports seen so far, to warn about new ones; null until the first reading. */
  portsSeen: string[] | null;
  /** Who was logged in at the last reading. */
  sessions: RawSession[] | null;
  sessionsAt: number | null;
  /** Waiting updates, and when the package manager was last asked. */
  updates: HostUpdates | null;
  updatesAt: number | null;
  /** When each address was last warned about for a targeted attack. */
  targetAlerts: Record<string, number>;
}

/** Wrong passwords for a real account in one reading that send a warning. */
export const REAL_USER_ALERT = 5;

/** The blocks on a host are checked this often, and after every restart. */
export const BAN_CHECK_MS = 3_600_000;

const EMPTY_RUNTIME: HostRuntime = {
  cursor: null,
  lastCollectAt: null,
  lastError: null,
  warnings: [],
  sources: [],
  country: null,
  sshClient: null,
  addresses: [],
  files: {},
  lastSpikeAt: null,
  bootId: null,
  banCheckAt: null,
  banChecks: {},
  users: [],
  hardening: null,
  loginCountries: null,
  userAlerts: {},
  loginAlerts: {},
  watch: null,
  changes: [],
  external: null,
  trap: null,
  fwTools: null,
  total: 0,
  totalSince: null,
  exposure: null,
  portsSeen: null,
  sessions: null,
  sessionsAt: null,
  updates: null,
  updatesAt: null,
  targetAlerts: {},
};

/** The package manager is asked this often, or when someone checks now. */
export const UPDATES_MS = 6 * 3_600_000;
/** At most this many targeted attacks are warned about per reading. */
const MAX_TARGET_ALERTS = 3;

/** Failed logins from one address before a login that send a warning. */
export const LOGIN_AFTER_FAILURES = 5;

/** Adds a reading's tarpit visits and stays to what a host had. */
export function trapStats(
  prev: TrapStats | null,
  rows: Array<LogEvent & { country: string | null }>,
  out: Pick<CollectOutput, "trapClosed">,
  since: number,
  until: number,
  now: number,
): TrapStats | null {
  const visits = rows
    .filter((r) => r.kind === "tarpit")
    .reduce((n, r) => n + r.count, 0);
  const stays = out.trapClosed.filter((c) =>
    c.window === "time"
      ? c.at >= since * 1000 && c.at < until
      : c.at >= since * 1000 - FILE_SLACK_MS,
  );
  if (!prev && !visits && !stays.length) return null;
  const stats: TrapStats = prev
    ? { ...prev }
    : { connections: 0, seconds: 0, longest: null, since: now };
  stats.connections += visits;
  for (const c of stays) {
    stats.seconds += c.seconds;
    if (!stats.longest || c.seconds > stats.longest.seconds)
      stats.longest = {
        ip: c.ip,
        country: rows.find((r) => r.ip === c.ip)?.country ?? null,
        seconds: c.seconds,
        at: c.at,
      };
  }
  return stats;
}

export function parseHostSettings(
  values: Record<string, unknown>,
): HostSettings {
  const minutes = Number(values.intervalMinutes);
  const country =
    typeof values.country === "string" &&
    /^[A-Za-z]{2}$/.test(values.country.trim())
      ? values.country.trim().toUpperCase()
      : null;
  return {
    enabled: values[ENABLE_KEY] === true,
    sudo: values.useSudo !== false,
    intervalMs:
      (Number.isFinite(minutes)
        ? Math.min(60, Math.max(1, Math.round(minutes)))
        : 5) * 60_000,
    web: values.readWeb !== false,
    mail: values.readMail !== false,
    apps: values.readApps !== false,
    firewall: values.readFirewall !== false,
    ...(() => {
      const { sources, invalid } = parseCustomSources(values.customSources);
      return { custom: sources, customInvalid: invalid };
    })(),
    country,
  };
}

export interface CollectResult {
  hostId: number;
  added: number;
  attempts: number;
  warnings: string[];
}

export function createCollector(
  ctx: PluginContext,
  store: Store,
  geo: GeoIp | null,
  exec: Exec,
  noise: () => Promise<Noise | null> = async () => null,
) {
  const running = new Set<number>();
  let ticking = false;
  /** Runs after each successful reading of a host, as the same user. */
  const hooks: {
    afterCollect?: (hostId: number, state: HostRuntime) => Promise<void>;
  } = {};

  const runtimeKey = (hostId: number) => `host:${hostId}`;

  async function runtime(hostId: number): Promise<HostRuntime> {
    const raw = (await ctx.kv.get(
      runtimeKey(hostId),
    )) as Partial<HostRuntime> | null;
    return { ...EMPTY_RUNTIME, ...(raw ?? {}) };
  }

  async function saveRuntime(
    hostId: number,
    value: HostRuntime,
  ): Promise<void> {
    await ctx.kv.set(runtimeKey(hostId), value);
  }

  async function settings(hostId: number): Promise<HostSettings> {
    return parseHostSettings(await ctx.settings.getAll("host", hostId));
  }

  const countryOf = (raw: string | null | undefined): string | null => {
    const ip = parseIp(raw ?? "");
    return ip && geo && isPublicIp(ip) ? geo.lookup(ip) : null;
  };

  /** Where a host sits: its setting, the address it was reached at, then its other addresses. */
  async function hostCountry(
    s: HostSettings,
    sshServer: string | null,
    addresses: string[],
  ): Promise<string | null> {
    if (s.country) return s.country;
    for (const addr of [sshServer, ...addresses]) {
      const cc = countryOf(addr);
      if (cc) return cc;
    }
    const fallback = await ctx.settings.get<string>("defaultCountry");
    return typeof fallback === "string" && /^[A-Za-z]{2}$/.test(fallback.trim())
      ? fallback.trim().toUpperCase()
      : null;
  }

  async function maybeAlert(
    hostId: number,
    state: HostRuntime,
    now: number,
  ): Promise<void> {
    const threshold = Number(await ctx.settings.get("spikeThreshold"));
    if (!Number.isFinite(threshold) || threshold <= 0) return;
    if (state.lastSpikeAt && now - state.lastSpikeAt < SPIKE_REPEAT_MS) return;
    const lastHour = await store.attemptsSince(
      [hostId],
      now - 3_600_000,
      LOGIN_KINDS,
    );
    if (lastHour < threshold) return;
    if (await isMuted(ctx, hostId, now)) return;
    const host = await ctx.hosts.get(hostId).catch(() => null);
    const name = host?.name || host?.ip || `#${hostId}`;
    state.lastSpikeAt = now;
    await ctx.notify
      .send({
        title: `${lastHour} failed logins on ${name} in the last hour`,
        body: `Doorman counted ${lastHour} failed logins (SSH, mail and web apps) on ${name} in the last hour, above the alert threshold of ${threshold}.`,
        severity: "warning",
        category: "doorman.spike",
        link: { tab: "doorman" },
        dedupeKey: `doorman.spike.${hostId}`,
        context: { hostId, hostName: name, value: lastHour, threshold },
      })
      .catch((error: unknown) =>
        ctx.log.warn?.(`Could not send the alert: ${String(error)}`),
      );
  }

  /** Sends a warning about a host to the people who get its alerts. */
  async function warn(
    hostId: number,
    kind: string,
    title: (name: string) => string,
    body: (name: string) => string,
    dedupe: string,
    severity: "warning" | "critical" = "warning",
  ): Promise<void> {
    if (await isMuted(ctx, hostId)) return;
    const host = await ctx.hosts.get(hostId).catch(() => null);
    const name = host?.name || host?.ip || `#${hostId}`;
    await ctx.notify
      .send({
        title: title(name),
        body: body(name),
        severity,
        category: `doorman.${kind}`,
        link: { tab: "doorman" },
        dedupeKey: `doorman.${kind}.${hostId}.${dedupe}`,
        context: { hostId, hostName: name },
      })
      .catch((e: unknown) =>
        ctx.log.warn?.(`Could not send the notice: ${String(e)}`),
      );
  }

  /**
   * Warns about a login from a country no login to this host came from
   * before, and about accounts that exist on the host getting wrong
   * passwords. The first reading of a host only learns what is normal.
   */
  async function securityAlerts(
    hostId: number,
    state: HostRuntime,
    rows: Array<LogEvent & { country: string | null }>,
    now: number,
  ): Promise<void> {
    const all = await ctx.settings.getAll("admin");
    const logins = rows.filter((r) => r.kind === "login" && r.country);
    if (state.loginCountries === null || state.loginCountries === undefined) {
      state.loginCountries = await store.loginCountries(hostId);
    } else {
      for (const login of logins) {
        const cc = login.country!;
        if (state.loginCountries.includes(cc)) continue;
        state.loginCountries = [...state.loginCountries, cc].slice(-250);
        if (all.alertNewLoginCountry === false) continue;
        await warn(
          hostId,
          "login-country",
          (name) => `Login to ${name} from a new country: ${cc}`,
          (name) =>
            `${login.detail || "Someone"} logged in to ${name} from ${login.ip} (${cc}). No login to this host came from ${cc} before. If that was not you or your team, check the host now.`,
          cc,
        );
      }
    }
    // A login from an address that just failed to log in several times:
    // a password that was guessed, or someone who mistyped their own.
    if (all.alertLoginAfterFailures !== false) {
      const allow = parseCidrList(all.allowlist);
      for (const login of rows.filter((r) => r.kind === "login")) {
        const ip = parseIp(login.ip);
        if (!ip || allow.some((c) => inCidr(ip, c))) continue;
        const last = state.loginAlerts?.[login.ip] ?? 0;
        if (now - last < DAY_MS) continue;
        const failed = await store.failuresFrom(
          hostId,
          login.ip,
          login.at - DAY_MS,
        );
        if (failed < LOGIN_AFTER_FAILURES) continue;
        state.loginAlerts = Object.fromEntries(
          [
            ...Object.entries(state.loginAlerts ?? {}).filter(
              ([, t]) => now - t < DAY_MS,
            ),
            [login.ip, now] as const,
          ].slice(-200),
        );
        const user = login.detail.split(" ")[0] || "Someone";
        await warn(
          hostId,
          "login-after-failures",
          (name) => `Login to ${name} after ${failed} failed attempts`,
          (name) =>
            `${user} logged in to ${name} from ${login.ip}${login.country ? ` (${login.country})` : ""}, an address that failed to log in ${failed} times in the 24 hours before. If that was not someone mistyping their own password, the password was guessed: change it, check the host and block the address.`,
          login.ip,
          "critical",
        );
      }
    }
    const real = (state.users ?? []).filter((u) => u !== "root");
    if (!real.length || all.alertRealUsers === false) return;
    const byUser = new Map<string, { count: number; ips: Set<string> }>();
    for (const r of rows) {
      if (
        (r.kind !== "password" && r.kind !== "preauth") ||
        !real.includes(r.detail)
      )
        continue;
      const row = byUser.get(r.detail) ?? { count: 0, ips: new Set<string>() };
      row.count += r.count;
      row.ips.add(r.ip);
      byUser.set(r.detail, row);
    }
    for (const [user, hit] of byUser) {
      if (hit.count < REAL_USER_ALERT) continue;
      if (now - (state.userAlerts?.[user] ?? 0) < DAY_MS) continue;
      state.userAlerts = { ...(state.userAlerts ?? {}), [user]: now };
      await warn(
        hostId,
        "real-user",
        (name) => `The account ${user} on ${name} is under attack`,
        (name) =>
          `${hit.count} wrong passwords for ${user}, an account that exists on ${name}, from ${hit.ips.size} ${hit.ips.size === 1 ? "address" : "addresses"}. Make sure it has a strong password or only allows keys.`,
        user,
      );
    }
  }

  /**
   * Notices changes to who may get in: new accounts, keys, sudo members,
   * root accounts and sudo rules. Lists them all and warns about the ones
   * that add access.
   */
  async function watchChanges(
    hostId: number,
    state: HostRuntime,
    out: CollectOutput,
    now: number,
  ): Promise<void> {
    const { next, changes } = diffWatch(state.watch ?? null, out, now);
    state.watch = next;
    if (!changes.length) return;
    state.changes = [...changes, ...(state.changes ?? [])].slice(
      0,
      MAX_CHANGES,
    );
    if ((await ctx.settings.get("alertChanges")) === false) return;
    for (const c of changes) {
      if (!ALERT_CHANGES.has(c.kind)) continue;
      await warn(
        hostId,
        "change",
        (name) => changeText(c, name).title,
        (name) => changeText(c, name).body,
        `${c.kind}.${c.user}.${now}`,
        changeText(c, "").severity,
      );
    }
  }

  /**
   * Warns about risky ports that answer from outside for the first time,
   * like a database a container published past the firewall. The first
   * reading only learns what is open.
   */
  async function portAlerts(
    hostId: number,
    state: HostRuntime,
    exposure: HostExposure,
  ): Promise<void> {
    if (!exposure.read) return;
    const keys = riskyKeys(exposure);
    if (!state.portsSeen) {
      state.portsSeen = keys;
      return;
    }
    const fresh = keys.filter((k) => !state.portsSeen!.includes(k));
    if (!fresh.length) return;
    state.portsSeen = [...state.portsSeen, ...fresh].slice(-300);
    if ((await ctx.settings.get("alertPorts")) === false) return;
    for (const key of fresh.slice(0, 3)) {
      const [proto, rest] = key.split("/");
      const port = Number.parseInt(rest ?? "", 10);
      const p = exposure.ports.find(
        (x) => x.proto === proto && x.port === port,
      );
      if (!p) continue;
      const what = p.service
        ? `${p.service} (${proto} ${port})`
        : `${proto} ${port}`;
      const via = p.container ? ` from the container ${p.container}` : "";
      await warn(
        hostId,
        "port",
        (name) =>
          p.bypass
            ? `${what} on ${name} is open past the firewall`
            : `${what} on ${name} answers the internet`,
        (name) =>
          p.bypass
            ? `Docker publishes ${what}${via} on every address of ${name}. Docker's own firewall rules come before ${exposure.firewall}, so the port is reachable from the internet even if ${exposure.firewall} blocks it. Bind it to 127.0.0.1 or filter it in the DOCKER-USER chain.`
            : `${what}${via} now listens on every address of ${name}. ${p.level === "high" ? "That service should not be reachable from the internet. " : ""}Bind it to 127.0.0.1 or close it in the firewall if nobody outside needs it.`,
        key,
        p.level === "high" ? "critical" : "warning",
      );
    }
  }

  /**
   * Warns about addresses that tried logins on more than one service of the
   * host within a day (SSH and web and mail...): a sign someone is after
   * this host and not just sweeping the internet. Known scanners and the
   * allow list are left out.
   */
  async function targetAlerts(
    hostId: number,
    state: HostRuntime,
    rows: Array<LogEvent & { country: string | null }>,
    now: number,
  ): Promise<void> {
    if ((await ctx.settings.get("alertTargeted")) === false) return;
    const candidates = [
      ...new Set(
        rows.filter((r) => serviceGroups([r.kind]).length > 0).map((r) => r.ip),
      ),
    ].slice(0, 300);
    if (!candidates.length) return;
    const recent = Object.fromEntries(
      Object.entries(state.targetAlerts ?? {}).filter(
        ([, t]) => now - t < DAY_MS,
      ),
    );
    const open = candidates.filter((ip) => !recent[ip]);
    if (!open.length) {
      state.targetAlerts = recent;
      return;
    }
    const kinds = new Map<string, Set<string>>();
    const counts = new Map<string, number>();
    const country = new Map<string, string | null>();
    for (const r of await store.ipBreakdown([hostId], now - DAY_MS, open)) {
      const set = kinds.get(r.ip) ?? new Set<string>();
      set.add(r.kind);
      kinds.set(r.ip, set);
      counts.set(r.ip, (counts.get(r.ip) ?? 0) + r.count);
      country.set(r.ip, r.country);
    }
    const allow = parseCidrList(await ctx.settings.get("allowlist"));
    const n = await noise();
    let sent = 0;
    for (const [ip, set] of kinds) {
      const groups = serviceGroups(set);
      if (groups.length < 2) continue;
      const parsed = parseIp(ip);
      if (!parsed || allow.some((c) => inCidr(parsed, c))) continue;
      if (n?.scanner(ip)) continue;
      recent[ip] = now;
      if (sent >= MAX_TARGET_ALERTS) continue;
      sent += 1;
      const names = groups.map((g) =>
        g === "ssh"
          ? "SSH"
          : g === "web"
            ? "the web server"
            : g === "app"
              ? "web apps"
              : g,
      );
      const list =
        names.length > 1
          ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`
          : names[0];
      const cc = country.get(ip);
      await warn(
        hostId,
        "targeted",
        (name) => `${ip} goes after ${name} on several services`,
        (name) =>
          `${ip}${cc ? ` (${cc})` : ""} tried ${list} on ${name} in the last 24 hours, ${counts.get(ip)} attempts in all. Scanners that sweep the internet rarely do that: someone may be after this host. Consider blocking the address.`,
        ip,
      );
    }
    state.targetAlerts = Object.fromEntries(Object.entries(recent).slice(-500));
  }

  /**
   * Checks the blocks on a host and sets missing ones again: after the host
   * restarted (iptables rules and the Docker part are gone then unless the
   * host saves them) and once an hour, for a firewall reload or flush. Says
   * so in a notification when it had to set any again.
   */
  async function checkBans(
    hostId: number,
    state: HostRuntime,
    s: HostSettings,
    now: number,
    restarted: boolean,
  ): Promise<void> {
    const due =
      restarted || !state.banCheckAt || now - state.banCheckAt >= BAN_CHECK_MS;
    if (!due) return;
    state.banCheckAt = now;
    const bans = await store.bans([hostId]);
    if (!bans.length) {
      state.banChecks = {};
      return;
    }
    const before = state.banChecks ?? {};
    const checks: Record<string, BanCheck> = {};
    let error: string | null = null;
    let found: ReturnType<typeof parseBanCheck> = null;
    try {
      const result = await exec(
        hostId,
        scriptShell(s.sudo ? "root" : "root-only"),
        {
          stdin: banCheckScript(bans.map((b) => b.ip)),
          timeoutMs: 120_000,
          purpose: "doorman",
          profile: "background",
        },
      );
      found = result.code === 0 ? parseBanCheck(result.stdout) : null;
      if (!found) {
        error = scrub(
          scriptError(result.stdout) ||
            result.stderr ||
            "Checking the blocks needs a root login or passwordless sudo",
          300,
        );
      }
    } catch (e) {
      error = scrub(e instanceof Error ? e.message : String(e), 300);
    }
    const restored: string[] = [];
    const failed: string[] = [];
    for (const b of bans) {
      const c = found?.get(b.ip);
      const result = c?.result ?? "failed";
      if (result === "restored") restored.push(b.ip);
      if (result === "failed" && before[b.ip]?.result !== "failed")
        failed.push(b.ip);
      checks[b.ip] = {
        result,
        method: c?.method ?? null,
        at: now,
        restoredAt:
          result === "restored" ? now : (before[b.ip]?.restoredAt ?? null),
        ...(result === "failed" && error ? { error } : {}),
      };
    }
    state.banChecks = checks;
    if (!restored.length && !failed.length) return;
    const host = await ctx.hosts.get(hostId).catch(() => null);
    const name = host?.name || host?.ip || `#${hostId}`;
    const list = (ips: string[]) =>
      ips.slice(0, 10).join(", ") + (ips.length > 10 ? ", ..." : "");
    if (await isMuted(ctx, hostId, now)) return;
    const send = (title: string, body: string, severity: "info" | "warning") =>
      ctx.notify
        .send({
          title,
          body,
          severity,
          category: "doorman.bans",
          link: { tab: "doorman" },
          dedupeKey: `doorman.bans.${hostId}.${severity}`,
          context: { hostId, hostName: name },
        })
        .catch((e: unknown) =>
          ctx.log.warn?.(`Could not send the notice: ${String(e)}`),
        );
    if (restored.length) {
      await send(
        `${restored.length} ${restored.length === 1 ? "block" : "blocks"} set again on ${name}`,
        `${restarted ? "After a restart of" : "On"} ${name}, Doorman found ${restored.length === 1 ? "a block" : "blocks"} missing and set ${restored.length === 1 ? "it" : "them"} again: ${list(restored)}.`,
        "info",
      );
    }
    if (failed.length) {
      await send(
        `Blocks on ${name} could not be checked`,
        `Doorman could not check or set again ${failed.length === 1 ? "the block" : "the blocks"} for ${list(failed)} on ${name}${error ? `: ${error}` : "."}`,
        "warning",
      );
    }
  }

  /**
   * Reads the logs of one host since the last collection, as the acting user,
   * and stores what it found. Throws HostScriptError with a message for the
   * person when the host can't be read.
   */
  async function collect(
    hostId: number,
    options: { full?: boolean } = {},
  ): Promise<CollectResult> {
    if (running.has(hostId)) {
      return { hostId, added: 0, attempts: 0, warnings: ["busy"] };
    }
    running.add(hostId);
    const state = await runtime(hostId);
    const now = Date.now();
    try {
      const s = await settings(hostId);
      const sinceMs =
        state.cursor !== null
          ? Math.max(state.cursor * 1000, now - MAX_LOOKBACK_MS)
          : now - FIRST_LOOKBACK_MS;
      const since = Math.floor(sinceMs / 1000);
      const askUpdates =
        !!options.full ||
        !state.updatesAt ||
        now - state.updatesAt >= UPDATES_MS;
      const result = await exec(
        hostId,
        scriptShell(s.sudo ? "auto" : "plain"),
        {
          stdin: collectScript({
            since,
            web: s.web,
            mail: s.mail,
            apps: s.apps,
            firewall: s.firewall,
            files: state.files,
            custom: s.custom,
            updates: askUpdates,
          }),
          timeoutMs: 180_000,
          maxOutputBytes: 6 * 1024 * 1024,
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
              "Could not read the logs",
            500,
          ),
        );
      }
      const out = parseCollectOutput(result.stdout, now, s.custom);
      const until = (out.now ?? Math.floor(now / 1000)) * 1000;
      // Each event belongs to exactly one collection. Journal and Docker
      // lines were read by time: from this round's start up to (not
      // including) the second the host's clock showed when it ran. Log files
      // were read from where the last round stopped, so every new line is
      // new; only lines far older than the start are dropped.
      const fresh = out.events
        .filter((e) =>
          e.window === "time"
            ? e.at >= since * 1000 && e.at < until
            : e.at >= since * 1000 - FILE_SLACK_MS,
        )
        .map(({ window: _window, ...e }) => e);
      const rows = aggregate(fresh).map((e) => ({
        ...e,
        country: countryOf(e.ip),
      }));
      await bookDays(ctx, store, hostId, rows, now).catch((e: unknown) =>
        ctx.log.warn?.(`Host ${hostId}: could not count the day: ${String(e)}`),
      );
      await store.addEvents(hostId, rows);
      if (out.users) state.users = out.users;
      const exposure = buildExposure(out, now);
      if (exposure) {
        await portAlerts(hostId, state, exposure);
        state.exposure = exposure;
      }
      if (out.sessions) {
        state.sessions = out.sessions;
        state.sessionsAt = now;
      }
      if (askUpdates && out.now !== null) {
        state.updatesAt = now;
        state.updates = out.updates ? { ...out.updates, at: now } : null;
      }
      await targetAlerts(hostId, state, rows, now);
      if (out.sshdSource) {
        state.hardening = {
          source: out.sshdSource,
          settings: out.sshd,
          fail2ban: out.fail2ban,
          at: now,
        };
      }
      await securityAlerts(hostId, state, rows, now);
      await watchChanges(hostId, state, out, now);
      state.external = {
        fail2ban: out.fail2banBans,
        crowdsec: out.crowdsec?.decisions ?? null,
        crowdsecVia: out.crowdsec?.via ?? null,
        crowdsecState: out.crowdsec?.state ?? null,
        fail2banState: out.fail2ban,
        root: out.root,
        at: now,
      };
      if (out.fwTools) state.fwTools = out.fwTools;
      state.trap = trapStats(state.trap, rows, out, since, until, now);
      const counted = rows
        .filter((r) => ATTACK_KINDS.includes(r.kind))
        .reduce((sum, r) => sum + r.count, 0);
      state.total = (state.total ?? 0) + counted;
      state.totalSince ??= now;

      state.cursor = until / 1000;
      state.lastCollectAt = now;
      state.lastError = null;
      state.warnings = [
        ...out.warnings,
        ...(result.truncated ? ["truncated"] : []),
        ...(s.customInvalid.length
          ? [`custom-invalid:${s.customInvalid.join(",")}`]
          : []),
      ];
      // Keep the positions of files this round did not get to (its output
      // may have been cut short), the newest first, up to MAX_FILES.
      state.files = Object.fromEntries(
        Object.entries({ ...state.files, ...out.files })
          .sort(([a], [b]) => Number(b in out.files) - Number(a in out.files))
          .slice(0, MAX_FILES),
      );
      state.sources = out.sources;
      state.sshClient = out.sshClient;
      state.addresses = [out.sshServer, ...out.addresses].filter(
        (a, i, all): a is string => !!a && all.indexOf(a) === i,
      );
      state.country = await hostCountry(s, out.sshServer, out.addresses);
      await maybeAlert(hostId, state, now);
      const restarted =
        !!out.bootId && !!state.bootId && out.bootId !== state.bootId;
      if (out.bootId) state.bootId = out.bootId;
      await checkBans(hostId, state, s, now, restarted);
      try {
        await hooks.afterCollect?.(hostId, state);
      } catch (error) {
        ctx.log.warn?.(
          `Host ${hostId}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      return {
        hostId,
        added: rows.length,
        attempts: counted,
        warnings: state.warnings,
      };
    } catch (error) {
      state.lastCollectAt = now;
      state.lastError = scrub(
        error instanceof Error ? error.message : String(error),
        500,
      );
      throw error;
    } finally {
      await saveRuntime(hostId, state).catch(() => undefined);
      running.delete(hostId);
    }
  }

  async function enabledHosts(): Promise<
    Array<{ hostId: number; userId: string }>
  > {
    const rows = await ctx.settings.listHostValues<boolean>(ENABLE_KEY);
    return rows
      .filter((r) => r.value === true)
      .map(({ hostId, userId }) => ({ hostId, userId }));
  }

  /** Collects every enabled host whose interval is up, as its owner. */
  async function tick(): Promise<void> {
    if (ticking) return;
    ticking = true;
    try {
      const now = Date.now();
      const due: Array<{ hostId: number; userId: string }> = [];
      for (const h of await enabledHosts()) {
        const [s, state] = await Promise.all([
          settings(h.hostId),
          runtime(h.hostId),
        ]);
        if (!s.enabled) continue;
        if (
          state.lastCollectAt &&
          now - state.lastCollectAt < s.intervalMs - 5_000
        )
          continue;
        due.push(h);
      }
      for (let i = 0; i < due.length; i += PARALLEL) {
        await Promise.all(
          due.slice(i, i + PARALLEL).map((h) =>
            ctx
              .asUser(h.userId, () => collect(h.hostId))
              .catch((error: unknown) => {
                // The error is kept on the host and shown in the tab; a host
                // that is down must not count against the plugin.
                ctx.log.warn?.(
                  `Host ${h.hostId}: ${error instanceof Error ? error.message : String(error)}`,
                );
              }),
          ),
        );
      }
    } finally {
      ticking = false;
    }
  }

  async function prune(): Promise<void> {
    const days = Number(await ctx.settings.get("retentionDays"));
    const keep = Number.isFinite(days) && days >= 1 ? Math.min(365, days) : 30;
    await store.prune(Date.now() - keep * DAY_MS);
  }

  return {
    collect,
    tick,
    prune,
    runtime,
    saveRuntime,
    settings,
    enabledHosts,
    hooks,
  };
}

export type Collector = ReturnType<typeof createCollector>;
