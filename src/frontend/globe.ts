/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  geoContains,
  geoDistance,
  geoGraticule10,
  geoInterpolate,
  geoNaturalEarth1,
  geoOrthographic,
  geoPath,
  type GeoPermissibleObjects,
  type GeoProjection,
} from "d3-geo";
import type { Feature, MultiPolygon, Polygon } from "geojson";
import { feature, mesh } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import { CENTROIDS } from "../shared/centroids";
import { ISO_BY_ID, ISO_BY_NAME, SMALL_COUNTRIES } from "./map-data";

/** Colors the globe takes from the Termix theme, as CSS color strings. */
export interface GlobeColors {
  background: string;
  foreground: string;
  muted: string;
  border: string;
  accent: string;
  attack: string;
}

export type ViewMode = "globe" | "map";

/** How the arcs fly: a comet with a fading tail, a steady beam, packets or a spark. */
export const ARC_STYLES = ["comet", "laser", "dots", "spark"] as const;
export type ArcStyle = (typeof ARC_STYLES)[number];

/** The globe's own color sets; "termix" follows the Termix theme. */
export const GLOBE_THEMES = [
  "termix",
  "matrix",
  "amber",
  "arctic",
  "inferno",
] as const;
export type GlobeTheme = (typeof GLOBE_THEMES)[number];

export const THEME_COLORS: Record<
  Exclude<GlobeTheme, "termix">,
  GlobeColors
> = {
  matrix: {
    background: "#020a04",
    foreground: "#c8ffd2",
    muted: "#05200e",
    border: "#0f5226",
    accent: "#f0fff0",
    attack: "#22ff66",
  },
  amber: {
    background: "#0d0800",
    foreground: "#ffdca8",
    muted: "#2b1a04",
    border: "#5c3b0a",
    accent: "#fff4dc",
    attack: "#ffb000",
  },
  arctic: {
    background: "#03101c",
    foreground: "#dcf3ff",
    muted: "#0a2338",
    border: "#1d4a6b",
    accent: "#ffffff",
    attack: "#4fd8ff",
  },
  inferno: {
    background: "#0c0303",
    foreground: "#ffe2c6",
    muted: "#2b0a06",
    border: "#5c1b10",
    accent: "#ffe45c",
    attack: "#ff4d1a",
  },
};

export interface GlobeHost {
  id: number;
  name: string;
  lon: number;
  lat: number;
}

export interface GlobeData {
  hosts: GlobeHost[];
  /** Attempts per country, for the fill. */
  countries: Array<{ cc: string; count: number }>;
  /** Attempts per country and host, for the ambient arcs. */
  pairs: Array<{ cc: string; hostId: number; count: number }>;
}

/** The country under the pointer, in canvas pixels. */
export interface GlobeHover {
  cc: string;
  count: number;
  x: number;
  y: number;
}

interface Arc {
  to: [number, number];
  interpolate: (t: number) => [number, number];
  lift: number;
  start: number;
  duration: number;
  fresh: boolean;
}

interface Ripple {
  at: [number, number];
  start: number;
  fresh: boolean;
}

type CountryShape = Feature<Polygon | MultiPolygon, unknown>;

const topology = world as unknown as Topology<{
  countries: GeometryCollection<{ name?: string }>;
  land: GeometryCollection;
}>;
const LAND = feature(topology, topology.objects.land);
const BORDERS = mesh(topology, topology.objects.countries, (a, b) => a !== b);
const GRATICULE = geoGraticule10();
const SPHERE: GeoPermissibleObjects = { type: "Sphere" };

/** Every country shape that can be colored, by ISO code. */
const SHAPES = new Map<string, CountryShape[]>();
for (const f of feature(topology, topology.objects.countries).features) {
  const cc =
    (f.id !== undefined ? ISO_BY_ID[String(f.id)] : undefined) ??
    ISO_BY_NAME[(f.properties as { name?: string })?.name ?? ""];
  if (cc) SHAPES.set(cc, [...(SHAPES.get(cc) ?? []), f as CountryShape]);
}
for (const f of SMALL_COUNTRIES.features) {
  SHAPES.set(f.properties.cc, [...(SHAPES.get(f.properties.cc) ?? []), f]);
}

const MAX_ARCS = 70;
const TRAIL = 0.42;
const RIPPLE_MS = 900;
const SPIN_DEG_PER_S = 3.5;
const RESUME_SPIN_MS = 4000;
/**
 * The color classes, from few attempts to many: how strongly the attack
 * color covers the land, then how much black deepens it. A light theme goes
 * from pale to dark red. On a dark theme near black red would sink into the
 * background, so the deep end stays a strong red there.
 */
type Ramp = ReadonlyArray<readonly [number, number]>;
const LIGHT_RAMP: Ramp = [
  [0.22, 0],
  [0.38, 0.05],
  [0.55, 0.15],
  [0.72, 0.28],
  [0.88, 0.42],
  [0.95, 0.56],
];
const DARK_RAMP: Ramp = [
  [0.18, 0],
  [0.32, 0],
  [0.48, 0.04],
  [0.64, 0.1],
  [0.8, 0.18],
  [0.96, 0.3],
];
const CLASS_COUNT = LIGHT_RAMP.length;

/** Whether a CSS color is dark, measured by painting it. */
function isDark(color: string): boolean {
  try {
    const c = document.createElement("canvas");
    c.width = c.height = 1;
    const g = c.getContext("2d");
    if (!g) return true;
    g.fillStyle = color;
    g.fillRect(0, 0, 1, 1);
    const [r, gr, b] = g.getImageData(0, 0, 1, 1).data;
    return 0.2126 * r! + 0.7152 * gr! + 0.0722 * b! < 128;
  } catch {
    return true;
  }
}
/** Counts below this share of the top country all land in the first class. */
const SCALE_SPAN = 1000;

/** Picks an index with a chance that grows with the square root of its weight. */
function weightedPick(weights: number[], total: number, r: number): number {
  let x = r * total;
  for (let i = 0; i < weights.length; i++) {
    x -= weights[i]!;
    if (x <= 0) return i;
  }
  return weights.length - 1;
}

/**
 * Draws the attacks on a 2D canvas, as a turning globe (orthographic) or a
 * flat map (Natural Earth): countries colored by how many attempts came from
 * them, the watched hosts, and arcs that fly from countries to hosts. Drag
 * turns the globe or moves the map, the wheel zooms. Everything runs on one
 * requestAnimationFrame loop that stops while the tab is hidden.
 */
export class GlobeRenderer {
  /** Called when the country under the pointer changes or moves. */
  onHover: ((hover: GlobeHover | null) => void) | null = null;

  private readonly ctx: CanvasRenderingContext2D | null;
  private readonly orthographic = geoOrthographic()
    .clipAngle(90)
    .precision(0.4);
  private readonly flat = geoNaturalEarth1().precision(0.4);
  private mode: ViewMode = "globe";
  private autoRotate = true;
  private arcStyle: ArcStyle = "comet";
  private colors: GlobeColors;
  private ramp: Ramp = DARK_RAMP;
  private font = "ui-sans-serif, system-ui, sans-serif";
  private legendTitle = "";
  /** Small views, like the dashboard card, leave out names and the scale. */
  private compact = false;
  private formatCount: (n: number) => string = (n) => String(n);
  private data: GlobeData = { hosts: [], countries: [], pairs: [] };
  /** Hosts that share a spot (several servers in one country) get one stacked label. */
  private labels: Array<{ lon: number; lat: number; names: string[] }> = [];
  private counts = new Map<string, number>();
  private maxCount = 1;
  private minCount = 1;
  private pairWeights: number[] = [];
  private pairTotal = 0;
  private arcs: Arc[] = [];
  private ripples: Ripple[] = [];
  private queue: Array<{ at: number; cc: string; hostId: number }> = [];
  private width = 0;
  private height = 0;
  private globeZoom = 1;
  private mapZoom = 1;
  private rotation: [number, number] = [-10, -30];
  private mapLongitude = -10;
  private mapPanY = 0;
  private frame = 0;
  private last = 0;
  private spawnDebt = 0;
  private running = false;
  private dragging: {
    x: number;
    y: number;
    rotation: [number, number];
    mapLongitude: number;
    mapPanY: number;
  } | null = null;
  private lastInteraction = -Infinity;
  private hovered: string | null = null;
  private centeredOnHosts = false;
  private flatFit: {
    width: number;
    height: number;
    scale: number;
    translate: [number, number];
    mapHeight: number;
  } | null = null;
  private readonly reducedMotion: boolean;
  private readonly cleanup: Array<() => void> = [];

  constructor(
    private readonly canvas: HTMLCanvasElement,
    colors: GlobeColors,
  ) {
    this.colors = colors;
    this.ramp = isDark(colors.background) ? DARK_RAMP : LIGHT_RAMP;
    let context: CanvasRenderingContext2D | null = null;
    try {
      context = canvas.getContext("2d");
    } catch {
      context = null;
    }
    this.ctx = context;
    this.reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    this.bindPointer();
  }

  setColors(colors: GlobeColors, font?: string): void {
    this.colors = colors;
    this.ramp = isDark(colors.background) ? DARK_RAMP : LIGHT_RAMP;
    if (font) this.font = font;
    this.redraw();
  }

  setLegend(title: string, formatCount: (n: number) => string): void {
    this.legendTitle = title;
    this.formatCount = formatCount;
    this.redraw();
  }

  setCompact(compact: boolean): void {
    if (compact === this.compact) return;
    this.compact = compact;
    this.redraw();
  }

  setMode(mode: ViewMode): void {
    if (mode === this.mode) return;
    // Keep the same part of the world in front when switching.
    if (mode === "map") this.mapLongitude = this.rotation[0];
    else this.rotation = [this.mapLongitude, this.rotation[1]];
    this.mode = mode;
    this.setHover(null);
    this.redraw();
  }

  setAutoRotate(on: boolean): void {
    this.autoRotate = on;
  }

  setArcStyle(style: ArcStyle): void {
    this.arcStyle = ARC_STYLES.includes(style) ? style : "comet";
  }

  setData(data: GlobeData): void {
    // Hosts on the same spot are spread on a small ring so each dot and arc
    // stays visible; their names share one label.
    const groups = new Map<string, GlobeHost[]>();
    for (const h of data.hosts) {
      const key = `${h.lon.toFixed(1)},${h.lat.toFixed(1)}`;
      groups.set(key, [...(groups.get(key) ?? []), h]);
    }
    const hosts: GlobeHost[] = [];
    this.labels = [];
    for (const group of groups.values()) {
      const { lon, lat } = group[0]!;
      group.forEach((h, i) => {
        const angle = (2 * Math.PI * i) / group.length;
        const r = group.length > 1 ? 1.4 : 0;
        hosts.push({
          ...h,
          lon:
            lon +
            (r * Math.cos(angle)) /
              Math.max(0.2, Math.cos((lat * Math.PI) / 180)),
          lat: lat + r * Math.sin(angle),
        });
      });
      this.labels.push({ lon, lat, names: group.map((h) => h.name) });
    }
    const hostIds = new Set(hosts.map((h) => h.id));
    const pairs = data.pairs.filter(
      (p) => hostIds.has(p.hostId) && CENTROIDS[p.cc],
    );
    this.data = { ...data, hosts, pairs };
    this.pairWeights = pairs.map((p) => Math.sqrt(p.count));
    this.pairTotal = this.pairWeights.reduce((a, b) => a + b, 0);
    this.counts = new Map(
      data.countries.filter((c) => c.count > 0).map((c) => [c.cc, c.count]),
    );
    const values = [...this.counts.values()];
    this.maxCount = Math.max(1, ...values);
    this.minCount = values.length ? Math.min(...values) : 1;
    if (!this.centeredOnHosts && hosts.length) {
      const h = hosts[0]!;
      this.rotation = [
        -(h.lon + 20),
        Math.max(-50, Math.min(-10, -h.lat * 0.7)),
      ];
      this.mapLongitude = -h.lon;
      this.centeredOnHosts = true;
    }
    this.redraw();
  }

  /** New attempts since the last refresh, flown in over the next few seconds. */
  pushFresh(
    events: Array<{ cc: string; hostId: number }>,
    spreadMs = 8000,
  ): void {
    const now = performance.now();
    const list = events.slice(0, 40);
    list.forEach((e, i) => {
      this.queue.push({
        at: now + (spreadMs * i) / Math.max(1, list.length),
        cc: e.cc,
        hostId: e.hostId,
      });
    });
  }

  resize(width: number, height: number): void {
    this.width = Math.max(1, Math.floor(width));
    this.height = Math.max(1, Math.floor(height));
    const dpr = Math.min(
      2,
      typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1,
    );
    this.canvas.width = Math.floor(this.width * dpr);
    this.canvas.height = Math.floor(this.height * dpr);
    this.canvas.style.width = `${this.width}px`;
    this.canvas.style.height = `${this.height}px`;
    this.ctx?.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.redraw();
  }

  start(): void {
    if (this.running || !this.ctx) return;
    this.running = true;
    this.last = performance.now();
    const loop = (t: number) => {
      if (!this.running) return;
      this.step(t);
      this.frame = requestAnimationFrame(loop);
    };
    this.frame = requestAnimationFrame(loop);
  }

  stop(): void {
    this.running = false;
    cancelAnimationFrame(this.frame);
  }

  destroy(): void {
    this.stop();
    this.onHover = null;
    for (const fn of this.cleanup) fn();
  }

  /**
   * The color class of a count, 0 to CLASS_COUNT - 1, on a log scale from
   * a thousandth of the top country (or the fewest, if more) to the top.
   */
  colorClass(count: number): number {
    const top = this.maxCount;
    const bottom = Math.max(this.minCount, top / SCALE_SPAN);
    if (top <= bottom) return CLASS_COUNT - 1;
    const t =
      Math.log(Math.max(count, bottom) / bottom) / Math.log(top / bottom);
    return Math.min(
      CLASS_COUNT - 1,
      Math.max(0, Math.ceil(t * CLASS_COUNT) - 1),
    );
  }

  private redraw(): void {
    if (!this.running) this.draw(performance.now());
  }

  private get projection(): GeoProjection {
    return this.mode === "globe" ? this.orthographic : this.flat;
  }

  private bindPointer(): void {
    const c = this.canvas;
    const local = (e: {
      clientX: number;
      clientY: number;
    }): [number, number] => {
      const r = c.getBoundingClientRect();
      return [e.clientX - r.left, e.clientY - r.top];
    };
    const down = (e: PointerEvent) => {
      this.dragging = {
        x: e.clientX,
        y: e.clientY,
        rotation: [...this.rotation],
        mapLongitude: this.mapLongitude,
        mapPanY: this.mapPanY,
      };
      this.lastInteraction = performance.now();
      this.setHover(null);
      c.setPointerCapture?.(e.pointerId);
    };
    const move = (e: PointerEvent) => {
      if (!this.dragging) {
        this.hoverAt(local(e));
        return;
      }
      const dx = e.clientX - this.dragging.x;
      const dy = e.clientY - this.dragging.y;
      if (this.mode === "globe") {
        const k = 0.3 / this.globeZoom;
        const [l, p] = this.dragging.rotation;
        this.rotation = [l + dx * k, Math.max(-80, Math.min(80, p - dy * k))];
      } else {
        const degPerPx = 180 / Math.PI / Math.max(1, this.flat.scale());
        this.mapLongitude = this.dragging.mapLongitude + dx * degPerPx;
        this.mapPanY = this.dragging.mapPanY + dy;
      }
      this.lastInteraction = performance.now();
      this.redraw();
    };
    const up = (e: PointerEvent) => {
      this.dragging = null;
      this.lastInteraction = performance.now();
      c.releasePointerCapture?.(e.pointerId);
    };
    const leave = () => this.setHover(null);
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      const f = Math.exp(-e.deltaY * 0.0015);
      if (this.mode === "globe") {
        this.globeZoom = Math.max(0.7, Math.min(4, this.globeZoom * f));
      } else {
        const before = this.mapZoom;
        this.mapZoom = Math.max(1, Math.min(6, this.mapZoom * f));
        this.mapPanY *= this.mapZoom / before;
      }
      this.lastInteraction = performance.now();
      this.redraw();
    };
    c.addEventListener("pointerdown", down);
    c.addEventListener("pointermove", move);
    c.addEventListener("pointerup", up);
    c.addEventListener("pointercancel", up);
    c.addEventListener("pointerleave", leave);
    c.addEventListener("wheel", wheel, { passive: false });
    this.cleanup.push(() => {
      c.removeEventListener("pointerdown", down);
      c.removeEventListener("pointermove", move);
      c.removeEventListener("pointerup", up);
      c.removeEventListener("pointercancel", up);
      c.removeEventListener("pointerleave", leave);
      c.removeEventListener("wheel", wheel);
    });
  }

  private setHover(next: GlobeHover | null): void {
    const cc = next?.cc ?? null;
    if (cc !== this.hovered) {
      this.hovered = cc;
      this.redraw();
    }
    this.onHover?.(next);
  }

  /** Finds the attacked country under a canvas point. */
  private hoverAt([x, y]: [number, number]): void {
    const lonLat = this.projection.invert?.([x, y]);
    if (!lonLat || !Number.isFinite(lonLat[0]) || !Number.isFinite(lonLat[1])) {
      return this.setHover(null);
    }
    if (this.mode === "globe") {
      if (geoDistance(lonLat, this.center()) > Math.PI / 2)
        return this.setHover(null);
    } else {
      // Outside the map's outline the inverse wraps around; a round trip tells.
      const back = this.flat(lonLat);
      if (
        !back ||
        Math.hypot(back[0] - x, back[1] - y) > 1 ||
        Math.abs(lonLat[1]) > 90
      ) {
        return this.setHover(null);
      }
    }
    for (const [cc, count] of this.counts) {
      const shapes = SHAPES.get(cc);
      if (shapes?.some((s) => geoContains(s, lonLat))) {
        return this.setHover({ cc, count, x, y });
      }
    }
    this.setHover(null);
  }

  private center(): [number, number] {
    const r = this.orthographic.rotate();
    return [-r[0], -r[1]];
  }

  private hostById(id: number): GlobeHost | undefined {
    return this.data.hosts.find((h) => h.id === id);
  }

  private spawn(cc: string, hostId: number, now: number, fresh: boolean): void {
    const from = CENTROIDS[cc];
    const host = this.hostById(hostId);
    if (!from || !host || this.arcs.length >= MAX_ARCS) return;
    // A little scatter so arcs from one country don't all start on one pixel.
    const jitter = () => (Math.random() - 0.5) * 3;
    const a: [number, number] = [from[0] + jitter(), from[1] + jitter()];
    const b: [number, number] = [host.lon, host.lat];
    const distance = geoDistance(a, b);
    if (distance < 0.002) {
      this.ripples.push({ at: b, start: now, fresh });
      return;
    }
    this.arcs.push({
      to: b,
      interpolate: geoInterpolate(a, b),
      lift: 0.06 + 0.22 * Math.min(1, distance / Math.PI),
      start: now,
      duration:
        1100 + 900 * Math.min(1, distance / Math.PI) + Math.random() * 300,
      fresh,
    });
  }

  private step(now: number): void {
    const dt = Math.min(100, now - this.last);
    this.last = now;
    const idle =
      !this.dragging &&
      !this.hovered &&
      now - this.lastInteraction > RESUME_SPIN_MS;
    if (
      this.mode === "globe" &&
      this.autoRotate &&
      idle &&
      !this.reducedMotion
    ) {
      this.rotation = [
        this.rotation[0] + (SPIN_DEG_PER_S * dt) / 1000,
        this.rotation[1],
      ];
    }
    // Ambient arcs: a sample of the real attempts in the range, weighted by
    // country and host, at a rate that grows with the total.
    if (this.pairTotal > 0 && !this.reducedMotion) {
      const total = this.data.pairs.reduce((s, p) => s + p.count, 0);
      const perSecond = Math.min(5, 0.7 + Math.log10(1 + total) * 0.9);
      this.spawnDebt += (perSecond * dt) / 1000;
      while (this.spawnDebt >= 1) {
        this.spawnDebt -= 1;
        const pair =
          this.data.pairs[
            weightedPick(this.pairWeights, this.pairTotal, Math.random())
          ]!;
        this.spawn(pair.cc, pair.hostId, now, false);
      }
    }
    while (this.queue.length && this.queue[0]!.at <= now) {
      const q = this.queue.shift()!;
      this.spawn(q.cc, q.hostId, now, true);
    }
    this.draw(now);
  }

  /** Points the current view. */
  private place(): void {
    const { width, height } = this;
    if (this.mode === "globe") {
      const radius = (Math.min(width, height) / 2 - 18) * this.globeZoom;
      this.orthographic
        .translate([width / 2, height / 2])
        .scale(Math.max(10, radius))
        .rotate([this.rotation[0], this.rotation[1], 0]);
      return;
    }
    // Fit the whole map once per size, then zoom around the middle and keep
    // it in view.
    if (
      !this.flatFit ||
      this.flatFit.width !== width ||
      this.flatFit.height !== height
    ) {
      this.flat.rotate([0, 0]).fitExtent(
        [
          [12, 12],
          [width - 12, height - 12],
        ],
        SPHERE,
      );
      const [[, top], [, bottom]] = geoPath(this.flat).bounds(SPHERE);
      this.flatFit = {
        width,
        height,
        scale: this.flat.scale(),
        translate: this.flat.translate(),
        mapHeight: bottom - top,
      };
    }
    const fit = this.flatFit;
    const room = Math.max(0, (fit.mapHeight * this.mapZoom - height) / 2 + 12);
    this.mapPanY = Math.max(-room, Math.min(room, this.mapPanY));
    this.flat
      .scale(fit.scale * this.mapZoom)
      .translate([fit.translate[0], fit.translate[1] + this.mapPanY])
      .rotate([this.mapLongitude, 0, 0]);
  }

  /** Screen point of a lon/lat at a height above the surface, or null when it is out of sight. */
  private point(
    lonLat: [number, number],
    lift: number,
  ): [number, number] | null {
    if (this.mode === "globe") {
      if (geoDistance(lonLat, this.center()) > Math.PI / 2 - 0.02) return null;
      const p = this.orthographic(lonLat);
      if (!p) return null;
      const [cx, cy] = this.orthographic.translate();
      return [cx + (p[0] - cx) * (1 + lift), cy + (p[1] - cy) * (1 + lift)];
    }
    const p = this.flat(lonLat);
    if (!p || !Number.isFinite(p[0])) return null;
    return [p[0], p[1] - lift * this.flat.scale() * 1.3];
  }

  /** Paints the current path in a color class: a deeper red for more attempts. */
  private fillClass(k: number, rect?: [number, number, number, number]): void {
    const ctx = this.ctx!;
    const [cover, shade] = this.ramp[k]!;
    const paint = () => (rect ? ctx.fillRect(...rect) : ctx.fill());
    ctx.globalAlpha = cover;
    ctx.fillStyle = this.colors.attack;
    paint();
    if (shade > 0) {
      ctx.globalAlpha = shade;
      ctx.fillStyle = "#000";
      paint();
    }
  }

  private draw(now: number): void {
    const ctx = this.ctx;
    if (!ctx || !this.width || !this.height) return;
    const { width, height, colors } = this;
    this.place();
    const projection = this.projection;
    const path = geoPath(projection, ctx);
    const scale = projection.scale() / 250;

    ctx.clearRect(0, 0, width, height);

    // The sphere or the map's outline.
    ctx.globalAlpha = 1;
    ctx.beginPath();
    path(SPHERE);
    ctx.fillStyle = colors.background;
    ctx.fill();
    ctx.globalAlpha = 0.5;
    ctx.fillStyle = colors.muted;
    ctx.fill();
    ctx.globalAlpha = 1;
    ctx.lineWidth = 1;
    ctx.strokeStyle = colors.border;
    ctx.stroke();

    ctx.beginPath();
    path(GRATICULE);
    ctx.globalAlpha = 0.45;
    ctx.lineWidth = 0.5;
    ctx.strokeStyle = colors.border;
    ctx.stroke();

    ctx.beginPath();
    path(LAND);
    ctx.globalAlpha = 0.16;
    ctx.fillStyle = colors.foreground;
    ctx.fill();

    // Countries by attempts, the busiest last so their edges stay on top.
    const ranked = [...this.counts].sort((a, b) => a[1] - b[1]);
    for (const [cc, count] of ranked) {
      const shapes = SHAPES.get(cc);
      if (!shapes) continue;
      ctx.beginPath();
      for (const shape of shapes) path(shape);
      this.fillClass(this.colorClass(count));
    }

    ctx.beginPath();
    path(BORDERS);
    for (const f of SMALL_COUNTRIES.features)
      if (this.counts.has(f.properties.cc)) path(f);
    ctx.globalAlpha = 0.22;
    ctx.lineWidth = 0.5;
    ctx.strokeStyle = colors.foreground;
    ctx.stroke();

    if (this.hovered && SHAPES.has(this.hovered)) {
      ctx.beginPath();
      for (const s of SHAPES.get(this.hovered)!) path(s);
      ctx.globalAlpha = 0.9;
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = colors.foreground;
      ctx.stroke();
    }

    // Arcs: a fading trail behind a bright head, lifted off the surface.
    const done: Arc[] = [];
    const jump = width / 2;
    for (const arc of this.arcs) {
      const t = (now - arc.start) / arc.duration;
      if (t >= 1) {
        done.push(arc);
        continue;
      }
      const head = Math.max(0, t);
      const style = this.arcStyle;
      // A beam reaches back to where it started; a spark has no tail.
      const tail =
        style === "laser"
          ? 0
          : style === "spark"
            ? head
            : Math.max(0, head - TRAIL);
      const steps = style === "dots" ? 12 : 18;
      const points: Array<[number, number] | null> = [];
      for (let i = 0; i <= steps; i++) {
        const u = tail + ((head - tail) * i) / steps;
        points.push(
          this.point(arc.interpolate(u), Math.sin(Math.PI * u) * arc.lift),
        );
      }
      const strength = arc.fresh ? 1 : 0.8;
      if (style === "dots") {
        // Packets: dots along the way, bigger and brighter towards the head.
        for (let i = 0; i < steps; i++) {
          const p = points[i];
          if (!p) continue;
          const k = (i + 1) / steps;
          ctx.beginPath();
          ctx.arc(
            p[0],
            p[1],
            (arc.fresh ? 1.9 : 1.4) * (0.45 + 0.55 * k),
            0,
            Math.PI * 2,
          );
          ctx.globalAlpha = k * strength;
          ctx.fillStyle = colors.attack;
          ctx.fill();
        }
      } else if (style !== "spark") {
        // Two passes: a wide faint glow, then the line itself. A comet fades
        // towards its tail, a beam stays even and fades as a whole.
        const fade = style === "laser" ? Math.min(1, (1 - head) * 4) * 0.85 : 1;
        for (const pass of [0, 1]) {
          for (let i = 1; i <= steps; i++) {
            const a = points[i - 1];
            const b = points[i];
            // On the flat map an arc may cross the date line: don't draw across.
            if (!a || !b || Math.abs(a[0] - b[0]) > jump) continue;
            const k = style === "laser" ? 1 : i / steps;
            ctx.beginPath();
            ctx.moveTo(a[0], a[1]);
            ctx.lineTo(b[0], b[1]);
            if (pass === 0) {
              ctx.globalAlpha = k * 0.18 * strength * fade;
              ctx.lineWidth =
                (arc.fresh ? 7 : 5) * (style === "laser" ? 0.6 : k);
            } else {
              ctx.globalAlpha = k * strength * fade;
              ctx.lineWidth =
                style === "laser"
                  ? arc.fresh
                    ? 1.4
                    : 1
                  : (arc.fresh ? 2.4 : 1.6) * (0.35 + 0.65 * k);
            }
            ctx.strokeStyle = colors.attack;
            ctx.stroke();
          }
        }
      }
      const tip = this.point(
        arc.interpolate(head),
        Math.sin(Math.PI * head) * arc.lift,
      );
      if (tip) {
        if (style === "spark") {
          // A glowing spark: a soft halo around a bright core.
          ctx.beginPath();
          ctx.arc(tip[0], tip[1], arc.fresh ? 8 : 6, 0, Math.PI * 2);
          ctx.globalAlpha = 0.22 * strength;
          ctx.fillStyle = colors.attack;
          ctx.fill();
        }
        ctx.beginPath();
        ctx.arc(
          tip[0],
          tip[1],
          style === "spark" ? (arc.fresh ? 3.2 : 2.4) : arc.fresh ? 2.6 : 1.8,
          0,
          Math.PI * 2,
        );
        ctx.globalAlpha = 1;
        ctx.fillStyle = arc.fresh ? colors.foreground : colors.attack;
        ctx.fill();
      }
    }
    if (done.length) {
      this.arcs = this.arcs.filter((a) => !done.includes(a));
      for (const a of done)
        this.ripples.push({ at: a.to, start: now, fresh: a.fresh });
    }

    // A short ring where an arc lands.
    this.ripples = this.ripples.filter((r) => now - r.start < RIPPLE_MS);
    for (const r of this.ripples) {
      const p = this.point(r.at, 0);
      if (!p) continue;
      const k = (now - r.start) / RIPPLE_MS;
      ctx.beginPath();
      ctx.arc(p[0], p[1], 3 + k * (r.fresh ? 20 : 13), 0, Math.PI * 2);
      ctx.globalAlpha = (1 - k) * (r.fresh ? 0.9 : 0.5);
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = colors.attack;
      ctx.stroke();
    }

    // Hosts: a steady dot in the accent color with a slow pulse.
    const pulse = this.reducedMotion ? 0.5 : (now % 2400) / 2400;
    const dot = Math.max(3, Math.min(5, 4 * Math.sqrt(scale)));
    for (const h of this.data.hosts) {
      const p = this.point([h.lon, h.lat], 0);
      if (!p) continue;
      ctx.beginPath();
      ctx.arc(p[0], p[1], dot + pulse * 10, 0, Math.PI * 2);
      ctx.globalAlpha = 0.6 * (1 - pulse);
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = colors.accent;
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(p[0], p[1], dot, 0, Math.PI * 2);
      ctx.globalAlpha = 1;
      ctx.fillStyle = colors.accent;
      ctx.fill();
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = colors.background;
      ctx.stroke();
    }
    // Labels to the right of each spot, stacked when hosts share one.
    ctx.font = `11px ${this.font}`;
    ctx.textBaseline = "middle";
    const lineHeight = 13;
    for (const label of this.compact ? [] : this.labels) {
      const p = this.point([label.lon, label.lat], 0);
      if (!p) continue;
      const x = p[0] + (label.names.length > 1 ? 16 : 9);
      const top = p[1] - ((label.names.length - 1) * lineHeight) / 2;
      label.names.forEach((name, i) => {
        const y = top + i * lineHeight;
        ctx.globalAlpha = 0.85;
        ctx.lineWidth = 3;
        ctx.strokeStyle = colors.background;
        ctx.strokeText(name, x, y);
        ctx.globalAlpha = 1;
        ctx.fillStyle = colors.foreground;
        ctx.fillText(name, x, y);
      });
    }

    this.drawLegend();
    ctx.globalAlpha = 1;
  }

  /** A scale in the bottom right corner: the fewest attempts on the left, the most on the right. */
  private drawLegend(): void {
    const ctx = this.ctx!;
    if (this.compact || !this.counts.size || this.width < 260) return;
    const sw = 22;
    const sh = 9;
    const w = sw * CLASS_COUNT;
    const x0 = this.width - w - 14;
    const y0 = this.height - 30;
    ctx.font = `10px ${this.font}`;
    ctx.textBaseline = "alphabetic";
    ctx.globalAlpha = 0.75;
    ctx.fillStyle = this.colors.foreground;
    ctx.textAlign = "right";
    ctx.fillText(this.legendTitle, x0 + w, y0 - 6);
    for (let k = 0; k < CLASS_COUNT; k++) {
      const rect: [number, number, number, number] = [x0 + k * sw, y0, sw, sh];
      ctx.globalAlpha = 1;
      ctx.fillStyle = this.colors.background;
      ctx.fillRect(...rect);
      ctx.globalAlpha = 0.16;
      ctx.fillStyle = this.colors.foreground;
      ctx.fillRect(...rect);
      this.fillClass(k, rect);
    }
    ctx.globalAlpha = 0.75;
    ctx.fillStyle = this.colors.foreground;
    ctx.textAlign = "left";
    ctx.fillText(this.formatCount(this.minCount), x0, y0 + sh + 11);
    ctx.textAlign = "right";
    ctx.fillText(this.formatCount(this.maxCount), x0 + w, y0 + sh + 11);
    ctx.textAlign = "left";
  }
}
