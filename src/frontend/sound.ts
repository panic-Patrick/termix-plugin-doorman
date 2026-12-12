/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { CATEGORY_KINDS } from "../shared/types";

/** Pitch by source: low for SSH, higher for the web, and so on. */
const PITCH: Record<string, number> = {
  ssh: 330,
  web: 494,
  mail: 392,
  app: 440,
  firewall: 262,
  custom: 587,
  trap: 220,
};

/** At most this many pings a second; a flood sounds like a few. */
const MAX_PER_SECOND = 6;

function categoryOf(kind: string): string {
  for (const [c, kinds] of Object.entries(CATEGORY_KINDS))
    if (c !== "all" && (kinds as readonly string[]).includes(kind)) return c;
  return "custom";
}

/**
 * A soft ping per live attempt, made with Web Audio (no files). The
 * browser only lets sound start after a click, which turning it on is.
 */
export function createPinger() {
  let audio: AudioContext | null = null;
  let stamps: number[] = [];

  function context(): AudioContext | null {
    if (audio) return audio;
    const Ctor =
      (globalThis as { AudioContext?: typeof AudioContext }).AudioContext ??
      (globalThis as { webkitAudioContext?: typeof AudioContext })
        .webkitAudioContext;
    if (!Ctor) return null;
    try {
      audio = new Ctor();
    } catch {
      audio = null;
    }
    return audio;
  }

  return {
    /** Call from the click that turns sound on. */
    unlock() {
      void context()?.resume?.();
    },
    ping(kind: string, volume = 0.06) {
      const ctx = context();
      if (!ctx || ctx.state !== "running") return;
      const now = Date.now();
      stamps = stamps.filter((s) => now - s < 1000);
      if (stamps.length >= MAX_PER_SECOND) return;
      stamps.push(now);
      const t0 = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(PITCH[categoryOf(kind)] ?? 440, t0);
      osc.frequency.exponentialRampToValueAtTime(
        (PITCH[categoryOf(kind)] ?? 440) * 1.5,
        t0 + 0.08,
      );
      gain.gain.setValueAtTime(0.0001, t0);
      gain.gain.exponentialRampToValueAtTime(volume, t0 + 0.01);
      gain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.35);
      osc.connect(gain).connect(ctx.destination);
      osc.start(t0);
      osc.stop(t0 + 0.4);
    },
    close() {
      void audio?.close?.();
      audio = null;
    },
  };
}

export type Pinger = ReturnType<typeof createPinger>;
