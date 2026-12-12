/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Router } from "express";
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { createCollector, TICK_MS } from "./collector.js";
import { sshExec, type Exec } from "./exec.js";
import { loadAsn, type AsnTable } from "./asn.js";
import { loadGeoIp, type GeoIp } from "./geoip.js";
import { noiseSource } from "./noise.js";
import { createRules } from "./rules.js";
import { createGeoBlock } from "./geoblock.js";
import { createMilestones, createWeeklyReport } from "./report.js";
import {
  createLiveHub,
  registerLive,
  sshFollow,
  type Follow,
  type LiveHub,
} from "./live.js";
import { registerOperations } from "./operations.js";
import { registerRoutes } from "./routes.js";
import { createStore } from "./store.js";
import { bans, events } from "./tables.js";

const PRUNE_MS = 3_600_000;

export interface ActivateOptions {
  /** Runs commands on hosts. Tests pass a fake one. */
  exec?: Exec;
  geo?: GeoIp | null;
  /** The operator table; tests pass their own or null. */
  asn?: AsnTable | null;
  /** Follows logs live. Tests pass a fake one. */
  follow?: Follow;
}

/** The live hub of the running plugin, stopped on deactivate. */
let liveHub: LiveHub | null = null;

export async function activateWith(
  ctx: PluginContext,
  options: ActivateOptions = {},
) {
  const eventsTable = await ctx.db.define(events);
  const bansTable = await ctx.db.define(bans);
  let geo: GeoIp | null = null;
  if (options.geo !== undefined) {
    geo = options.geo;
  } else {
    try {
      geo = loadGeoIp();
    } catch (error) {
      ctx.log.error("Could not read the IP to country table", error as Error);
    }
    if (!geo)
      ctx.log.warn(
        "No IP to country table: attempts are counted but not placed on the globe",
      );
  }
  const exec = options.exec ?? sshExec(ctx);
  const store = createStore(ctx, eventsTable, bansTable);
  let asn: AsnTable | null = null;
  if (options.asn !== undefined) {
    asn = options.asn;
  } else {
    try {
      asn = loadAsn();
    } catch (error) {
      ctx.log.error("Could not read the IP to operator table", error as Error);
    }
  }
  const noise = noiseSource(ctx, () => asn);
  const collector = createCollector(ctx, store, geo, exec, noise);
  const live = createLiveHub({
    collector,
    geo,
    follow: options.follow ?? sshFollow(ctx),
    asn: () => asn,
    noise,
  });
  liveHub?.stopAll();
  liveHub = live;
  const deps = { ctx, store, collector, geo, exec, live, asn, noise };

  const rules = createRules(deps);
  const geoBlock = createGeoBlock(deps);
  collector.hooks.afterCollect = async (hostId, state) => {
    await rules.autoBlock(hostId);
    await geoBlock.check(hostId, state);
  };

  registerRoutes(ctx.http.router<Router>(), deps);
  registerLive(ctx, collector, live);
  registerOperations(ctx, deps);

  ctx.schedule.every(
    TICK_MS,
    async () => {
      await collector.tick();
      await rules.expire();
    },
    {
      id: "collect",
      jitterMs: 15_000,
    },
  );
  const report = createWeeklyReport(deps);
  const milestones = createMilestones(deps);
  ctx.schedule.every(
    PRUNE_MS,
    async () => {
      await collector.prune();
      await report.run();
      await milestones.run();
    },
    {
      id: "prune",
      jitterMs: 60_000,
    },
  );
  return { ...deps, rules, report, milestones };
}

export async function activate(ctx: PluginContext) {
  await activateWith(ctx);
}

export async function deactivate() {
  // Routes, timers, sockets and SSH connections registered through ctx are
  // removed by core; the live hub's own timers are ours to clear.
  liveHub?.stopAll();
  liveHub = null;
}
