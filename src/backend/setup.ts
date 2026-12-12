/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Request, Response, Router } from "express";
import type { PluginHostSummary } from "@termix-ssh/plugin-sdk/backend";
import {
  SETUP_DEFAULTS,
  type SetupGlobal,
  type SetupHost,
  type SetupOptions,
  type SetupRequest,
  type SetupResult,
  type SetupState,
} from "../shared/types.js";
import type { BanDeps } from "./ban.js";
import { ENABLE_KEY, type HostSettings } from "./collector.js";
import { invalidCidrs, isPublicIp, parseIp } from "./ip.js";

const MAX_ALLOWLIST = 20_000;

/** The host setting each setup option is stored under. */
const OPTION_KEYS: Record<keyof SetupOptions, string> = {
  useSudo: "useSudo",
  intervalMinutes: "intervalMinutes",
  readWeb: "readWeb",
  readMail: "readMail",
  readApps: "readApps",
  readFirewall: "readFirewall",
};

function optionsOf(s: HostSettings): SetupOptions {
  return {
    useSudo: s.sudo,
    intervalMinutes: Math.round(s.intervalMs / 60_000),
    readWeb: s.web,
    readMail: s.mail,
    readApps: s.apps,
    readFirewall: s.firewall,
  };
}

function addressOf(host: PluginHostSummary): string {
  const user = host.username ? `${host.username}@` : "";
  const port = host.port && host.port !== 22 ? `:${host.port}` : "";
  return `${user}${host.ip}${port}`;
}

function wholeNumber(value: unknown, min: number, max: number): number | null {
  return typeof value === "number" &&
    Number.isInteger(value) &&
    value >= min &&
    value <= max
    ? value
    : null;
}

/** The first public address the request came from, or null. */
export function publicRequesterIp(req: Request): string | null {
  const forwarded = String(req.headers["x-forwarded-for"] ?? "")
    .split(",")
    .map((s) => s.trim());
  for (const raw of [...forwarded, req.ip ?? ""]) {
    const ip = parseIp(raw.replace(/^::ffff:/, ""));
    if (ip && isPublicIp(ip)) return raw.replace(/^::ffff:/, "");
  }
  return null;
}

/**
 * Checks a setup request. Returns the request with its values in range, or
 * the reason it can't be saved.
 */
export function readSetupRequest(
  body: unknown,
): { ok: true; value: SetupRequest } | { ok: false; error: string } {
  const b = (body ?? {}) as Record<string, unknown>;
  if (
    !Array.isArray(b.hostIds) ||
    !b.hostIds.every((id) => wholeNumber(id, 1, Number.MAX_SAFE_INTEGER))
  ) {
    return { ok: false, error: "hostIds must be a list of host ids" };
  }
  const o = (b.options ?? {}) as Record<string, unknown>;
  const interval = wholeNumber(o.intervalMinutes, 1, 60);
  if (interval === null) {
    return { ok: false, error: "intervalMinutes must be from 1 to 60" };
  }
  const flags = [
    "useSudo",
    "readWeb",
    "readMail",
    "readApps",
    "readFirewall",
  ] as const;
  for (const key of flags) {
    if (typeof o[key] !== "boolean") {
      return { ok: false, error: `${key} must be true or false` };
    }
  }
  const options: SetupOptions = {
    useSudo: o.useSudo as boolean,
    intervalMinutes: interval,
    readWeb: o.readWeb as boolean,
    readMail: o.readMail as boolean,
    readApps: o.readApps as boolean,
    readFirewall: o.readFirewall as boolean,
  };
  let global: SetupGlobal | undefined;
  if (b.global !== undefined && b.global !== null) {
    const g = b.global as Record<string, unknown>;
    if (typeof g.allowlist !== "string" || g.allowlist.length > MAX_ALLOWLIST) {
      return { ok: false, error: "allowlist must be text" };
    }
    const bad = invalidCidrs(g.allowlist);
    if (bad.length) {
      return {
        ok: false,
        error: `Not an address or network: ${bad.slice(0, 5).join(", ")}`,
      };
    }
    const spikeThreshold = wholeNumber(g.spikeThreshold, 0, 1_000_000);
    if (spikeThreshold === null) {
      return { ok: false, error: "spikeThreshold must be from 0 to 1000000" };
    }
    const retentionDays = wholeNumber(g.retentionDays, 1, 365);
    if (retentionDays === null) {
      return { ok: false, error: "retentionDays must be from 1 to 365" };
    }
    global = {
      allowlist: g.allowlist,
      spikeThreshold,
      retentionDays,
      autoBlock: g.autoBlock === true,
    };
  }
  return {
    ok: true,
    value: {
      hostIds: [...new Set(b.hostIds as number[])],
      options,
      ...(global ? { global } : {}),
    },
  };
}

/**
 * The setup: one screen that turns the plugin on for the caller's hosts and
 * sets what they read, and for people with doorman.setup the
 * install-wide settings too. Onboarding and the tab both use it.
 */
export function registerSetupRoutes(router: Router, deps: BanDeps): void {
  const { ctx, collector } = deps;

  /** Every host the caller can edit, with its current settings. */
  async function editableHosts(): Promise<
    Array<{ host: PluginHostSummary; settings: HostSettings }>
  > {
    const out: Array<{ host: PluginHostSummary; settings: HostSettings }> = [];
    for (const host of await ctx.hosts.list()) {
      if (!(await ctx.hosts.checkAccess(host.id, "edit")).hasAccess) continue;
      out.push({ host, settings: await collector.settings(host.id) });
    }
    return out;
  }

  async function globalSettings(): Promise<SetupGlobal> {
    const all = await ctx.settings.getAll("admin");
    const num = (value: unknown, fallback: number) =>
      Number.isFinite(Number(value)) ? Number(value) : fallback;
    return {
      allowlist: typeof all.allowlist === "string" ? all.allowlist : "",
      spikeThreshold: num(all.spikeThreshold, 1000),
      retentionDays: num(all.retentionDays, 30),
      autoBlock: all.autoBlock === true,
    };
  }

  /**
   * @openapi
   * /plugin-api/doorman/setup:
   *   get:
   *     summary: The hosts the caller can watch and what they read, for the setup screen
   *     tags:
   *       - Doorman
   *     responses:
   *       200:
   *         description: Editable hosts, their current options, the install-wide settings for people who may change them, and the caller's public address
   */
  router.get("/setup", async (req: Request, res: Response) => {
    const rows = await editableHosts();
    const watched = rows.find((r) => r.settings.enabled);
    const hosts: SetupHost[] = rows
      .map(({ host, settings }) => ({
        id: host.id,
        name: host.name || host.ip || `#${host.id}`,
        address: addressOf(host),
        enabled: settings.enabled,
      }))
      .sort((a, b) => a.name.localeCompare(b.name) || a.id - b.id);
    const state: SetupState = {
      hosts,
      options: watched ? optionsOf(watched.settings) : { ...SETUP_DEFAULTS },
      global: (await ctx.rbac.has("setup")) ? await globalSettings() : null,
      yourIp: publicRequesterIp(req),
    };
    res.json(state);
  });

  /**
   * @openapi
   * /plugin-api/doorman/setup:
   *   post:
   *     summary: Watch the chosen hosts with the same options, turn the others off, and save the install-wide settings
   *     tags:
   *       - Doorman
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostIds, options]
   *             properties:
   *               hostIds:
   *                 type: array
   *                 items:
   *                   type: integer
   *               options:
   *                 type: object
   *               global:
   *                 type: object
   *     responses:
   *       200:
   *         description: The hosts turned on and off
   *       400:
   *         description: A value is out of range or a host is not one the caller can edit
   *       403:
   *         description: The install-wide settings need doorman.setup
   */
  router.post("/setup", async (req: Request, res: Response) => {
    const parsed = readSetupRequest(req.body);
    if ("error" in parsed) return res.status(400).json({ error: parsed.error });
    const { hostIds, options, global } = parsed.value;
    if (global && !(await ctx.rbac.has("setup"))) {
      return res
        .status(403)
        .json({ error: "Only an admin can change these settings" });
    }
    const rows = await editableHosts();
    const editable = new Set(rows.map((r) => r.host.id));
    const unknown = hostIds.filter((id) => !editable.has(id));
    if (unknown.length) {
      return res.status(400).json({ error: `Unknown host: ${unknown[0]}` });
    }
    const wanted = new Set(hostIds);
    const result: SetupResult = { enabled: [], disabled: [] };
    for (const { host, settings } of rows) {
      if (wanted.has(host.id)) {
        for (const [key, setting] of Object.entries(OPTION_KEYS)) {
          await ctx.settings.setHost(
            host.id,
            setting,
            options[key as keyof SetupOptions],
          );
        }
        await ctx.settings.setHost(host.id, ENABLE_KEY, true);
        result.enabled.push(host.id);
      } else if (settings.enabled) {
        await ctx.settings.setHost(host.id, ENABLE_KEY, false);
        result.disabled.push(host.id);
      }
    }
    if (global) {
      await ctx.settings.set("allowlist", global.allowlist);
      await ctx.settings.set("spikeThreshold", global.spikeThreshold);
      await ctx.settings.set("retentionDays", global.retentionDays);
      await ctx.settings.set("autoBlock", global.autoBlock);
    }
    res.json(result);
  });
}
