/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useTheme } from "@termix-ssh/plugin-sdk/frontend";
import {
  GlobeRenderer,
  THEME_COLORS,
  type ArcStyle,
  type GlobeColors,
  type GlobeData,
  type GlobeHover,
  type GlobeTheme,
  type ViewMode,
} from "./globe";

const PROBES: Array<[keyof GlobeColors, string]> = [
  ["background", "text-background"],
  ["foreground", "text-foreground"],
  ["muted", "text-muted"],
  ["border", "text-border"],
  ["accent", "text-accent-brand"],
  ["attack", "text-destructive"],
];

const FALLBACK: GlobeColors = {
  background: "#111",
  foreground: "#eee",
  muted: "#222",
  border: "#333",
  accent: "#4aa3ff",
  attack: "#f05252",
};

/**
 * The canvas the globe or map draws on. Colors come from the theme through
 * hidden probes, so it follows light, dark and custom themes.
 */
export function GlobeView({
  data,
  fresh,
  freshSpreadMs = 8000,
  running,
  mode,
  autoRotate,
  label,
  legendTitle,
  formatCount,
  tooltip,
  compact = false,
  look = "termix",
  arcStyle = "comet",
}: {
  data: GlobeData;
  /** Attempts that arrived since the last refresh; a new array flies them in. */
  fresh: Array<{ cc: string; hostId: number }>;
  /** Over how long a batch of fresh attempts flies in; short in live mode. */
  freshSpreadMs?: number;
  running: boolean;
  mode: ViewMode;
  autoRotate: boolean;
  label: string;
  legendTitle: string;
  formatCount: (n: number) => string;
  /** What the box next to the pointer says about a country. */
  tooltip: (cc: string, count: number) => ReactNode;
  /** Leaves out host names and the scale, for small views. */
  compact?: boolean;
  /** The globe's colors: the Termix theme's or one of its own. */
  look?: GlobeTheme;
  arcStyle?: ArcStyle;
}) {
  const { theme } = useTheme();
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const probes = useRef<HTMLSpanElement>(null);
  const renderer = useRef<GlobeRenderer | null>(null);
  const [hover, setHover] = useState<GlobeHover | null>(null);

  const lookRef = useRef(look);
  lookRef.current = look;
  const readColors = (): { colors: GlobeColors; font?: string } => {
    const colors = { ...FALLBACK };
    const root = probes.current;
    const own =
      lookRef.current !== "termix" ? THEME_COLORS[lookRef.current] : null;
    if (own) Object.assign(colors, own);
    else if (root && typeof getComputedStyle === "function") {
      for (const [key] of PROBES) {
        const el = root.querySelector<HTMLElement>(`[data-probe="${key}"]`);
        const value = el ? getComputedStyle(el).color : "";
        if (value) colors[key] = value;
      }
    }
    const font =
      box.current && typeof getComputedStyle === "function"
        ? getComputedStyle(box.current).fontFamily
        : undefined;
    return { colors, font: font || undefined };
  };

  useEffect(() => {
    if (!canvas.current) return;
    const { colors, font } = readColors();
    const r = new GlobeRenderer(canvas.current, colors);
    if (font) r.setColors(colors, font);
    r.onHover = setHover;
    renderer.current = r;
    const el = box.current;
    let observer: ResizeObserver | null = null;
    if (el) {
      r.resize(el.clientWidth, el.clientHeight);
      if (typeof ResizeObserver === "function") {
        observer = new ResizeObserver(() =>
          r.resize(el.clientWidth, el.clientHeight),
        );
        observer.observe(el);
      }
    }
    return () => {
      observer?.disconnect();
      r.destroy();
      renderer.current = null;
    };
  }, []);

  useEffect(() => {
    const { colors, font } = readColors();
    renderer.current?.setColors(colors, font);
  }, [theme, look]);

  useEffect(() => {
    renderer.current?.setArcStyle(arcStyle);
  }, [arcStyle]);

  useEffect(() => {
    renderer.current?.setLegend(legendTitle, formatCount);
  }, [legendTitle, formatCount]);

  useEffect(() => {
    renderer.current?.setMode(mode);
  }, [mode]);

  useEffect(() => {
    renderer.current?.setCompact(compact);
  }, [compact]);

  useEffect(() => {
    renderer.current?.setAutoRotate(autoRotate);
  }, [autoRotate]);

  useEffect(() => {
    renderer.current?.setData(data);
  }, [data]);

  useEffect(() => {
    if (fresh.length) renderer.current?.pushFresh(fresh, freshSpreadMs);
  }, [fresh]);

  useEffect(() => {
    const r = renderer.current;
    if (!r) return;
    const sync = () => {
      if (running && !(typeof document !== "undefined" && document.hidden))
        r.start();
      else r.stop();
    };
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => {
      document.removeEventListener("visibilitychange", sync);
      r.stop();
    };
  }, [running]);

  const width = box.current?.clientWidth ?? 0;
  return (
    <div
      ref={box}
      className="absolute inset-0 overflow-hidden"
      style={
        look !== "termix"
          ? { background: THEME_COLORS[look].background }
          : undefined
      }
    >
      <canvas
        ref={canvas}
        role="img"
        aria-label={label}
        className={`block h-full w-full touch-none active:cursor-grabbing ${hover ? "cursor-pointer" : "cursor-grab"}`}
      />
      {hover && (
        <div
          className="pointer-events-none absolute z-10 border border-border bg-background px-2 py-1 text-xs whitespace-nowrap"
          style={{
            left: hover.x + 14 > width - 180 ? undefined : hover.x + 14,
            right:
              hover.x + 14 > width - 180 ? width - hover.x + 14 : undefined,
            top: hover.y + 14,
          }}
        >
          {tooltip(hover.cc, hover.count)}
        </div>
      )}
      <span ref={probes} className="hidden" aria-hidden="true">
        {PROBES.map(([key, cls]) => (
          <span key={key} data-probe={key} className={cls} />
        ))}
      </span>
    </div>
  );
}
