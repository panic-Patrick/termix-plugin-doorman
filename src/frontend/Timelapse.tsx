/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { Pause, Play, Repeat, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "@termix-ssh/plugin-sdk/frontend";
import { Button, Segmented } from "@termix-ssh/plugin-sdk/ui";
import type { Timelapse } from "../shared/types";
import { clockTime } from "./format";

/** How many frames the globe shows at once while playing: the last few fade in. */
export const LAPSE_WINDOW = 4;
/** One frame lasts this long at normal speed. */
export const LAPSE_STEP_MS = 280;

export type LapseSpeed = "0.5" | "1" | "2" | "4";

const LOOP_KEY = "doorman.lapseLoop";

function storedLoop(): boolean {
  try {
    return localStorage.getItem(LOOP_KEY) === "on";
  } catch {
    return false;
  }
}

/**
 * The globe at one moment of the time lapse: countries colored by the
 * attempts of the last few frames, arcs drawn for them.
 */
export function lapseGlobe(
  lapse: Timelapse,
  frame: number,
  window = LAPSE_WINDOW,
): {
  countries: Array<{ cc: string; count: number }>;
  pairs: Array<{ cc: string; hostId: number; count: number }>;
} {
  const countries = new Map<string, number>();
  const pairs = new Map<
    string,
    { cc: string; hostId: number; count: number }
  >();
  for (let i = Math.max(0, frame - window + 1); i <= frame; i++) {
    const f = lapse.frames[i];
    if (!f) continue;
    for (const [cc, count] of f.countries)
      countries.set(cc, (countries.get(cc) ?? 0) + count);
    for (const [cc, hostId, count] of f.pairs) {
      const key = `${cc}|${hostId}`;
      const p = pairs.get(key);
      if (p) p.count += count;
      else pairs.set(key, { cc, hostId, count });
    }
  }
  return {
    countries: [...countries].map(([cc, count]) => ({ cc, count })),
    pairs: [...pairs.values()],
  };
}

/**
 * Plays the frames: advances one frame per step until the end, and hands
 * each frame's busiest pairs out to fly in as arcs.
 */
export function useLapsePlayer(
  lapse: Timelapse | null,
  onFrame: (pairs: Array<{ cc: string; hostId: number }>) => void,
) {
  const [frame, setFrame] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<LapseSpeed>("1");
  const [loop, setLoopState] = useState(storedLoop);
  const looping = useRef(loop);
  looping.current = loop;
  const setLoop = (on: boolean) => {
    setLoopState(on);
    try {
      localStorage.setItem(LOOP_KEY, on ? "on" : "off");
    } catch {
      // Not kept, that's all.
    }
  };
  const handler = useRef(onFrame);
  handler.current = onFrame;

  useEffect(() => {
    setFrame(0);
    setPlaying(!!lapse);
  }, [lapse]);

  useEffect(() => {
    if (!lapse || !playing) return;
    const timer = setInterval(
      () => {
        setFrame((f) => {
          if (f >= lapse.frames.length - 1) {
            // In a loop it starts over, for a screen on the wall.
            if (looping.current) return 0;
            setPlaying(false);
            return f;
          }
          return f + 1;
        });
      },
      LAPSE_STEP_MS / Number(speed),
    );
    return () => clearInterval(timer);
  }, [lapse, playing, speed]);

  useEffect(() => {
    const f = lapse?.frames[frame];
    if (f && playing)
      handler.current(
        f.pairs.slice(0, 25).map(([cc, hostId]) => ({ cc, hostId })),
      );
  }, [frame, lapse, playing]);

  return {
    frame,
    setFrame,
    playing,
    setPlaying,
    speed,
    setSpeed,
    loop,
    setLoop,
  };
}

/** The controls under the globe: play, pause, the slider, speed and close. */
export function TimelapseBar({
  lapse,
  player,
  onClose,
}: {
  lapse: Timelapse;
  player: ReturnType<typeof useLapsePlayer>;
  onClose: () => void;
}) {
  const { t, language } = useTranslation();
  const last = lapse.frames.length - 1;
  const at = lapse.frames[player.frame]?.t ?? lapse.start;
  const atEnd = player.frame >= last;
  return (
    <div className="pointer-events-auto absolute bottom-3 left-1/2 flex w-[min(700px,calc(100%-24px))] -translate-x-1/2 items-center gap-3 border border-border bg-background/85 px-3 py-2 text-xs backdrop-blur-sm">
      <Button
        size="icon-sm"
        variant="ghost"
        aria-label={t(player.playing ? "tab.lapse.pause" : "tab.lapse.play")}
        title={t(player.playing ? "tab.lapse.pause" : "tab.lapse.play")}
        onClick={() => {
          if (!player.playing && atEnd) player.setFrame(0);
          player.setPlaying(!player.playing);
        }}
      >
        {player.playing ? (
          <Pause className="size-4" />
        ) : (
          <Play className="size-4" />
        )}
      </Button>
      <input
        type="range"
        min={0}
        max={last}
        value={player.frame}
        aria-label={t("tab.lapse.position")}
        onChange={(e) => {
          player.setPlaying(false);
          player.setFrame(Number(e.target.value));
        }}
        className="h-1 min-w-0 flex-1 cursor-pointer accent-[var(--accent-brand)]"
      />
      <span className="min-w-[108px] shrink-0 whitespace-nowrap text-right tabular-nums">
        {clockTime(at, language, true)}
      </span>
      <Segmented<LapseSpeed>
        value={player.speed}
        onChange={player.setSpeed}
        options={[
          { value: "0.5", label: "½×" },
          { value: "1", label: "1×" },
          { value: "2", label: "2×" },
          { value: "4", label: "4×" },
        ]}
      />
      <Button
        size="icon-sm"
        variant={player.loop ? "secondary" : "ghost"}
        aria-pressed={player.loop}
        aria-label={t("tab.lapse.loop")}
        title={t("tab.lapse.loop")}
        onClick={() => player.setLoop(!player.loop)}
      >
        <Repeat className="size-4" />
      </Button>
      <Button
        size="icon-sm"
        variant="ghost"
        aria-label={t("tab.lapse.close")}
        title={t("tab.lapse.close")}
        onClick={onClose}
      >
        <X className="size-4" />
      </Button>
    </div>
  );
}
