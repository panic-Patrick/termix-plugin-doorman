/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { HostScriptError } from "@termix-ssh/plugin-sdk/host-scripts";
import {
  ban,
  checkBan,
  parseTarget,
  runAsRoot,
  unban,
  type BanDeps,
} from "./ban.js";
import { createGeoBlock } from "./geoblock.js";
import { unbanExternalScript } from "./scripts.js";
import {
  BAN_DURATION_MS,
  BAN_DURATIONS,
  type BanDuration,
} from "../shared/types.js";

function needHost(hostId: number | undefined): number {
  if (typeof hostId !== "number") throw new HostScriptError("Pick a host", 400);
  return hostId;
}

/**
 * The actions in contributes.operations. They show up in Operations Center,
 * Automations, the CLI, the phone app and the command palette. An automation
 * can block an address when another rule fires, for example.
 */
export function registerOperations(ctx: PluginContext, deps: BanDeps): void {
  if (typeof ctx.operations?.register !== "function") return;

  ctx.operations.register("doorman.attempts", {
    run: async (_input, { hostId }) => {
      const id = needHost(hostId);
      const count = await deps.store.attemptsSince(
        [id],
        Date.now() - 86_400_000,
      );
      const threshold = Number(await ctx.settings.get("spikeThreshold"));
      const warn =
        Number.isFinite(threshold) && threshold > 0 && count >= threshold * 24;
      return {
        summary: `${count} attempts in 24 h`,
        data: {
          value: count,
          status: warn ? "warn" : "ok",
          label: `${count} / 24 h`,
        },
      };
    },
  });

  ctx.operations.register("doorman.collect", {
    run: async (_input, { hostId }) => {
      const result = await deps.collector.collect(needHost(hostId));
      return {
        summary: `Read ${result.attempts} attempts from ${result.added} addresses`,
        changed: result.added > 0,
        data: result,
      };
    },
  });

  ctx.operations.register("doorman.ban-ip", {
    describe: (input) =>
      `Would block every packet from ${String(input.ip)} on this host`,
    run: async (input, { hostId, dryRun }) => {
      const id = needHost(hostId);
      const ip = await checkBan(deps, id, input.ip);
      const duration = (BAN_DURATIONS as readonly string[]).includes(
        String(input.duration),
      )
        ? (String(input.duration) as BanDuration)
        : "forever";
      const lasts = BAN_DURATION_MS[duration];
      const forText = lasts ? ` for ${duration}` : "";
      if (dryRun)
        return { summary: `Would block ${ip.text}${forText}`, changed: false };
      const method = await ban(deps, id, ip, {
        expiresAt: lasts ? Date.now() + lasts : null,
      });
      return {
        summary: `Blocked ${ip.text}${forText} (${method})`,
        changed: true,
        data: { ip: ip.text, method },
        undoInput: { ip: ip.text },
      };
    },
  });

  const geo = createGeoBlock(deps);

  ctx.operations.register("doorman.block-countries", {
    describe: (input) =>
      input.mode === "allow"
        ? `Would let only ${String(input.countries)} reach SSH on this host`
        : `Would block ${String(input.countries)} on every port of this host`,
    run: async (input, { hostId, dryRun }) => {
      const id = needHost(hostId);
      const countries = String(input.countries ?? "")
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean);
      const v = geo.validate(input.mode, countries, input.port);
      const what =
        v.mode === "allow"
          ? `Only ${v.countries.join(", ")} may reach SSH (port ${v.port})`
          : `Blocked ${v.countries.join(", ")} on every port`;
      if (dryRun) return { summary: `Would set: ${what}`, changed: false };
      const keep = String(input.keep ?? "")
        .split(",")
        .map((k) => k.trim())
        .filter(Boolean);
      const rule = await geo.apply(
        id,
        { mode: v.mode, countries: v.countries, port: v.port },
        keep,
        String(ctx.currentActor() ?? ""),
        input.install === "yes",
      );
      return {
        summary: `${what} (${rule.networks.v4 + rule.networks.v6} networks, ${rule.method})`,
        changed: true,
        data: rule,
      };
    },
  });

  ctx.operations.register("doorman.unblock-countries", {
    describe: () => "Would take the country rule off this host",
    run: async (_input, { hostId, dryRun }) => {
      const id = needHost(hostId);
      if (dryRun)
        return { summary: "Would take the country rule off", changed: false };
      await geo.remove(id);
      return { summary: "Took the country rule off", changed: true };
    },
  });

  ctx.operations.register("doorman.unban-external", {
    describe: (input) =>
      `Would lift the ${String(input.via)} ban on ${String(input.ip)}`,
    run: async (input, { hostId, dryRun }) => {
      const id = needHost(hostId);
      const via = String(input.via);
      const ip = String(input.ip ?? "").trim();
      const jail = String(input.jail ?? "");
      const state = await deps.collector.runtime(id);
      const ext = state.external;
      const known =
        via === "fail2ban"
          ? !!ext?.fail2ban?.[jail]?.includes(ip)
          : via === "crowdsec"
            ? !!ext?.crowdsec?.some((d) => d.ip === ip) && !!ext.crowdsecVia
            : false;
      if (!known) throw new HostScriptError("Unknown ban", 404);
      if (dryRun)
        return {
          summary: `Would lift the ${via} ban on ${ip}`,
          changed: false,
        };
      await runAsRoot(
        deps,
        id,
        unbanExternalScript(
          via === "fail2ban"
            ? { via: "fail2ban", jail, ip }
            : { via: "crowdsec", where: ext!.crowdsecVia!, ip },
        ),
      );
      // Show it gone right away; the next reading confirms.
      const fresh = await deps.collector.runtime(id);
      if (fresh.external) {
        if (via === "fail2ban" && fresh.external.fail2ban?.[jail])
          fresh.external.fail2ban[jail] = fresh.external.fail2ban[jail]!.filter(
            (x) => x !== ip,
          );
        if (via === "crowdsec" && fresh.external.crowdsec)
          fresh.external.crowdsec = fresh.external.crowdsec.filter(
            (d) => d.ip !== ip,
          );
        await deps.collector.saveRuntime(id, fresh);
      }
      return { summary: `Lifted the ${via} ban on ${ip}`, changed: true };
    },
  });

  ctx.operations.register("doorman.unban-ip", {
    describe: (input) =>
      `Would remove the block on ${String(input.ip)} from this host`,
    run: async (input, { hostId, dryRun }) => {
      const id = needHost(hostId);
      const ip = parseTarget(input.ip);
      if (!ip)
        throw new HostScriptError("That is not an IP address or network", 400);
      if (dryRun)
        return { summary: `Would unblock ${ip.text}`, changed: false };
      await unban(deps, id, ip.text);
      return {
        summary: `Unblocked ${ip.text}`,
        changed: true,
        data: { ip: ip.text },
      };
    },
  });
}
