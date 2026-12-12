/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import type { Mute } from "../shared/types.js";

const KEY = "mutes";
/** At most this many quiet times at once. */
export const MAX_MUTES = 50;
/** A quiet time lasts at most this long. */
export const MAX_MUTE_MS = 30 * 86_400_000;

async function read(ctx: PluginContext): Promise<Mute[]> {
  const raw = await ctx.kv.get(KEY);
  return Array.isArray(raw) ? (raw as Mute[]) : [];
}

/** Quiet times that have not ended yet, the ones ending first first. */
export async function activeMutes(
  ctx: PluginContext,
  now = Date.now(),
): Promise<Mute[]> {
  return (await read(ctx))
    .filter((m) => m.until > now)
    .sort((a, b) => a.until - b.until);
}

/** Whether warnings about a host are off right now. */
export async function isMuted(
  ctx: PluginContext,
  hostId: number,
  now = Date.now(),
): Promise<boolean> {
  return (await activeMutes(ctx, now)).some(
    (m) => m.hostId === null || m.hostId === hostId,
  );
}

export async function addMute(
  ctx: PluginContext,
  mute: Omit<Mute, "id" | "at">,
  now = Date.now(),
): Promise<Mute> {
  const list = await activeMutes(ctx, now);
  if (list.length >= MAX_MUTES)
    throw new Error(`At most ${MAX_MUTES} quiet times at once`);
  const entry: Mute = {
    ...mute,
    id: `${now.toString(36)}${Math.random().toString(36).slice(2, 7)}`,
    at: now,
  };
  await ctx.kv.set(KEY, [...list, entry]);
  return entry;
}

/** Ends a quiet time early. False when there was none with that id. */
export async function endMute(
  ctx: PluginContext,
  id: string,
  now = Date.now(),
): Promise<Mute | null> {
  const list = await activeMutes(ctx, now);
  const found = list.find((m) => m.id === id) ?? null;
  if (found)
    await ctx.kv.set(
      KEY,
      list.filter((m) => m.id !== id),
    );
  return found;
}
