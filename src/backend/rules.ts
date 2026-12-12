/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { isMuted } from "./mutes.js";
import { HostScriptError } from "@termix-ssh/plugin-sdk/host-scripts";
import { ban, banCovers, checkBan, unban, type BanDeps } from "./ban.js";
import { ATTACK_KINDS, TRAP_KINDS, type EventKind } from "./parse.js";

/** The automatic rules block at most this many addresses per host and round. */
export const MAX_AUTO_PER_ROUND = 20;
/** A block that could not be lifted is tried again after this long. */
const RETRY_LIFT_MS = 15 * 60_000;
const SSH_KINDS: EventKind[] = ["password", "invalid", "preauth"];
/** Tarpits and honeypots are left out: blocking their visitors would only empty the trap. */
const RULE_KINDS = ATTACK_KINDS.filter((k) => !TRAP_KINDS.includes(k));

const num = (value: unknown, fallback: number, min: number, max: number) => {
  const n = Number(value);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
};

export interface AutoBlockConfig {
  enabled: boolean;
  /** Attempts within the window that get an address blocked. */
  threshold: number;
  windowMs: number;
  /** Blocks any address that tries to log in as root at once. */
  root: boolean;
  /** How long an automatic block lasts, null for ever. */
  durationMs: number | null;
}

export function autoBlockConfig(all: Record<string, unknown>): AutoBlockConfig {
  const hours = num(all.autoBlockHours, 24, 0, 8760);
  return {
    enabled: all.autoBlock === true,
    threshold: Math.round(num(all.autoBlockThreshold, 20, 1, 1_000_000)),
    windowMs: Math.round(num(all.autoBlockWindowMinutes, 60, 1, 1440)) * 60_000,
    root: all.autoBlockRoot === true,
    durationMs: hours > 0 ? hours * 3_600_000 : null,
  };
}

/**
 * The rules that act without anyone pressing a button: blocks lift
 * themselves when their time is up, and addresses that cross the automatic
 * rule get blocked after each reading.
 */
export function createRules(deps: BanDeps) {
  const { ctx, store, collector } = deps;
  const liftLater = new Map<number, number>();

  /** Lifts every block whose time is up, as the host's owner. */
  async function expire(now = Date.now()): Promise<number> {
    const due = await store.expiredBans(now);
    if (!due.length) return 0;
    const owners = new Map(
      (await collector.enabledHosts()).map((h) => [h.hostId, h.userId]),
    );
    let lifted = 0;
    for (const b of due) {
      if ((liftLater.get(b.id) ?? 0) > now) continue;
      const actor = owners.get(b.hostId) ?? b.createdBy;
      try {
        await ctx.asUser(actor, () => unban(deps, b.hostId, b.ip));
        liftLater.delete(b.id);
        lifted += 1;
      } catch (error) {
        liftLater.set(b.id, now + RETRY_LIFT_MS);
        ctx.log.warn?.(
          `Could not lift the block on ${b.ip} (host ${b.hostId}): ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    return lifted;
  }

  /**
   * Applies the automatic rule to one host after it was read, as the user
   * the reading ran as. Answers the addresses it blocked.
   */
  async function autoBlock(
    hostId: number,
    now = Date.now(),
  ): Promise<string[]> {
    const cfg = autoBlockConfig(await ctx.settings.getAll("admin"));
    if (!cfg.enabled) return [];
    const since = now - cfg.windowMs;
    const why = new Map<string, string>();
    for (const r of await store.ipTotals([hostId], since, RULE_KINDS, 500)) {
      if (r.count >= cfg.threshold) why.set(r.ip, `${r.count} attempts`);
    }
    if (cfg.root) {
      for (const d of await store.ipDetails(
        [hostId],
        since,
        SSH_KINDS,
        5_000,
      )) {
        if (d.detail === "root" && !why.has(d.ip)) why.set(d.ip, "tried root");
      }
    }
    if (!why.size) return [];
    const existing = await store.bans([hostId]);
    const blocked: string[] = [];
    const actor = String(ctx.currentActor() ?? "");
    for (const ip of why.keys()) {
      if (blocked.length >= MAX_AUTO_PER_ROUND) break;
      if (existing.some((b) => banCovers(b.ip, ip))) continue;
      let target;
      try {
        target = await checkBan(deps, hostId, ip);
      } catch {
        continue; // Allow list, private, Termix's own: never blocked.
      }
      try {
        await ban(deps, hostId, target, {
          reason: "auto",
          expiresAt: cfg.durationMs ? now + cfg.durationMs : null,
          createdBy: actor,
        });
        blocked.push(ip);
      } catch (error) {
        // The host refused (no root, no firewall): the next address would
        // fail the same way, so stop for this round.
        ctx.log.warn?.(
          `Automatic block on host ${hostId} failed: ${error instanceof HostScriptError || error instanceof Error ? error.message : String(error)}`,
        );
        break;
      }
    }
    if (blocked.length && !(await isMuted(ctx, hostId, now))) {
      const host = await ctx.hosts.get(hostId).catch(() => null);
      const name = host?.name || host?.ip || `#${hostId}`;
      const list =
        blocked.slice(0, 10).join(", ") + (blocked.length > 10 ? ", ..." : "");
      await ctx.notify
        .send({
          title: `${blocked.length} ${blocked.length === 1 ? "address" : "addresses"} blocked on ${name}`,
          body: `The automatic rule blocked ${list}${cfg.durationMs ? ` for ${Math.round(cfg.durationMs / 3_600_000)} hours` : ""}.`,
          severity: "info",
          category: "doorman.autoblock",
          link: { tab: "doorman" },
          dedupeKey: `doorman.autoblock.${hostId}`,
          context: { hostId, hostName: name },
        })
        .catch(() => undefined);
    }
    return blocked;
  }

  return { expire, autoBlock };
}

export type Rules = ReturnType<typeof createRules>;
