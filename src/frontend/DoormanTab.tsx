/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  DoorClosed,
  Film,
  Globe,
  List,
  Map as MapIcon,
  Maximize2,
  Minimize2,
  Palette,
  Pause,
  Play,
  Radar,
  Settings2,
  ShieldBan,
  ShieldCheck,
  Volume2,
  VolumeX,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  useToast,
  useTranslation,
  type TabProps,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  LoadingState,
  NoticePanel,
  PanelFrame,
  PanelShell,
  RefreshButton,
  Segmented,
  StatTile,
  TileFrame,
  TileStack,
  TileWall,
  ToolbarSelect,
  useConfirm,
} from "@termix-ssh/plugin-sdk/ui";
import {
  BAN_DURATIONS,
  CATEGORIES,
  CATEGORY_KINDS,
  RANGES,
  type Category,
  type BanDuration,
  type EventRow,
  type LiveEvent,
  type Timelapse,
  type Range,
  type SetupResult,
  type Summary,
} from "../shared/types";
import { AUTHOR, COPYRIGHT_YEAR, PROJECT_URL } from "../shared/about";
import {
  ago,
  clockTime,
  countryName,
  detailText,
  errorText,
  formatNumber,
  locale,
} from "./format";
import { AttackersView } from "./Attackers";
import { IpDetailDialog } from "./IpDetail";
import { MuteButton } from "./Mutes";
import { RecordsTiles } from "./Records";
import { createPinger } from "./sound";
import {
  LAPSE_STEP_MS,
  lapseGlobe,
  TimelapseBar,
  useLapsePlayer,
} from "./Timelapse";
import { GlobeView } from "./GlobeView";
import {
  LIVE_WINDOW_MS,
  liveGlobe,
  useLive,
  type FeedEvent,
  type LiveState,
} from "./Live";
import { SetupView } from "./Setup";
import { YearCalendarTile } from "./YearCalendar";
import {
  ARC_STYLES,
  GLOBE_THEMES,
  type ArcStyle,
  type GlobeData,
  type GlobeTheme,
  type ViewMode,
} from "./globe";

const REFRESH_MS = 30_000;
const VIEW_KEY = "doorman.view";
const SOUND_KEY = "doorman.sound";
/** Set by the host menu's "Show attacks": which host to show, and when. */
export const FOCUS_KEY = "doorman.focus";
/** A focus older than this is left over and ignored when the tab opens. */
const FOCUS_FRESH_MS = 60_000;
const SPIN_KEY = "doorman.spin";
const LIVE_KEY = "doorman.live";
const DURATION_KEY = "doorman.banDuration";
const NOISE_KEY = "doorman.noise";
const THEME_KEY = "doorman.theme";
const ARC_KEY = "doorman.arcs";

/** A choice kept in the frame's localStorage, which may be missing or full. */
function stored<T extends string>(
  key: string,
  allowed: readonly T[],
  fallback: T,
): T {
  try {
    const v = localStorage.getItem(key);
    return v && (allowed as readonly string[]).includes(v)
      ? (v as T)
      : fallback;
  } catch {
    return fallback;
  }
}

function store(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Not kept, that's all.
  }
}

type T = (key: string, options?: Record<string, unknown>) => string;

/** "app:Vaultwarden" → "Vaultwarden", "web:access.log" → "Web · access.log", "sshd" → "SSH". */
export function sourceLabel(source: string, t: T): string {
  const [kind, ...rest] = source.split(":");
  const name = rest.join(":");
  if (!source || kind === "sshd") return "SSH";
  if (kind === "firewall") return t("tab.categories.firewall");
  if (kind === "pot") return name ? `Honeypot · ${name}` : "Honeypot";
  if (kind === "trap")
    return name
      ? `${t("tab.categories.trap")} · ${name}`
      : t("tab.categories.trap");
  if (kind === "web")
    return name
      ? `${t("tab.categories.web")} · ${name}`
      : t("tab.categories.web");
  return name || source;
}

/** A warning key, or "custom-invalid:3,5" with the line numbers. */
function warningText(w: string, t: T): string {
  const [key, lines] = w.split(":");
  return t(`tab.warnings.${key}`, { lines: lines ?? "" });
}

const eventKey = (e: EventRow) =>
  `${e.at}|${e.hostId}|${e.ip}|${e.kind}|${e.detail}`;

function Bar({ value, max }: { value: number; max: number }) {
  const pct = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
  return (
    <div className="h-1 w-full bg-muted">
      <div className="h-1 bg-destructive/70" style={{ width: `${pct}%` }} />
    </div>
  );
}

function Rows({ children }: { children: ReactNode }) {
  return (
    <ul className="flex flex-col divide-y divide-border text-xs">{children}</ul>
  );
}

function CountList({
  rows,
  label,
  mono,
}: {
  rows: Array<{ key: string; count: number }>;
  label?: (key: string) => string;
  mono?: boolean;
}) {
  const { language } = useTranslation();
  const max = rows[0]?.count ?? 0;
  return (
    <Rows>
      {rows.map((r) => (
        <li key={r.key} className="flex flex-col gap-1 px-3 py-1.5">
          <div className="flex items-center justify-between gap-2">
            <span
              className={`truncate ${mono ? "font-mono" : ""}`}
              title={r.key}
            >
              {label ? label(r.key) : r.key}
            </span>
            <span className="shrink-0 tabular-nums text-muted-foreground">
              {formatNumber(r.count, language)}
            </span>
          </div>
          <Bar value={r.count} max={max} />
        </li>
      ))}
    </Rows>
  );
}

/**
 * When attacks come: attempts by weekday and hour of the day, in the
 * viewer's time zone, from the hourly counts of the time range.
 */
export function heatmapCells(hourly: Array<[number, number]>): {
  cells: number[][];
  max: number;
} {
  const cells = Array.from({ length: 7 }, () => new Array<number>(24).fill(0));
  let max = 0;
  for (const [t, count] of hourly) {
    const d = new Date(t);
    const day = (d.getDay() + 6) % 7; // Monday first
    const v = (cells[day]![d.getHours()]! += count);
    if (v > max) max = v;
  }
  return { cells, max };
}

function Heatmap({ hourly, t }: { hourly: Array<[number, number]>; t: T }) {
  const { language } = useTranslation();
  const { cells, max } = useMemo(() => heatmapCells(hourly), [hourly]);
  const days = useMemo(() => {
    const fmt = new Intl.DateTimeFormat(locale(language), { weekday: "short" });
    // 2024-01-01 was a Monday.
    return Array.from({ length: 7 }, (_, i) =>
      fmt.format(new Date(2024, 0, 1 + i)),
    );
  }, [language]);
  if (!max) return null;
  return (
    <div className="flex flex-col gap-1 px-3 py-2 text-[10px] text-muted-foreground">
      {cells.map((row, day) => (
        <div key={day} className="flex items-center gap-1">
          <span className="w-6 shrink-0">{days[day]}</span>
          <div className="grid flex-1 grid-cols-[repeat(24,minmax(0,1fr))] gap-px">
            {row.map((count, hour) => (
              <span
                key={hour}
                className="h-3 bg-accent-brand"
                style={{
                  opacity: count ? 0.15 + 0.85 * (count / max) : 0.05,
                }}
                title={t("tab.heatmap.cell", {
                  day: days[day],
                  hour,
                  count: formatNumber(count, language),
                })}
              />
            ))}
          </div>
        </div>
      ))}
      <div className="flex justify-between pl-7">
        {[0, 6, 12, 18, 23].map((h) => (
          <span key={h}>{h}</span>
        ))}
      </div>
    </div>
  );
}

function Timeline({ data, t }: { data: Summary; t: T }) {
  const { language } = useTranslation();
  const bars = useMemo(() => {
    const byT = new Map(data.timeline.map((p) => [p.t, p.count]));
    const first = data.since - (data.since % data.bucketMs);
    const out: Array<{ t: number; count: number }> = [];
    for (let t0 = first; t0 <= data.now; t0 += data.bucketMs) {
      out.push({ t: t0, count: byT.get(t0) ?? 0 });
    }
    return out;
  }, [data]);
  const max = Math.max(1, ...bars.map((b) => b.count));
  const long = data.bucketMs >= 86_400_000 / 4;
  return (
    <div className="flex h-20 items-end gap-px px-3 pb-2 pt-3">
      {bars.map((b) => (
        <div
          key={b.t}
          className="min-w-0 flex-1 bg-destructive/60 hover:bg-destructive"
          style={{
            height: `${Math.max(b.count ? 4 : 1, (b.count / max) * 100)}%`,
          }}
          title={`${clockTime(b.t, language, long)}: ${t("tab.attempts", { count: b.count, n: formatNumber(b.count, language) })}`}
        />
      ))}
    </div>
  );
}

/** A live attempt's time, to the second. */
function liveTime(at: number, language: string): string {
  try {
    return new Intl.DateTimeFormat(locale(language), {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(new Date(at));
  } catch {
    return new Date(at).toISOString().slice(11, 19);
  }
}

/** The live mode's state in a line, and the attempts as they come in. */
function LiveOverlay({
  live,
  feed,
  big,
  t,
  language,
  hostName,
  country,
}: {
  live: LiveState;
  feed: FeedEvent[];
  big: boolean;
  t: T;
  language: string;
  hostName: (id: number) => string;
  country: (cc: string | null | undefined) => string;
}) {
  const hosts = [...live.hosts.values()];
  const liveHosts = hosts.filter((h) => h.state === "live").length;
  const troubled = hosts.filter(
    (h) => h.state === "retrying" || h.state === "error",
  );
  const rows = feed.slice(0, big ? 10 : 6);
  const box =
    "pointer-events-auto border border-border bg-background/80 backdrop-blur-sm";
  return (
    <>
      <div
        className={`absolute left-3 top-3 flex max-w-[min(520px,80%)] flex-col gap-1 ${big ? "text-sm" : "text-xs"}`}
      >
        <div className={`${box} flex items-center gap-2 px-2.5 py-1.5`}>
          <span
            className={`size-2 shrink-0 rounded-full ${
              live.status === "live"
                ? "animate-pulse bg-destructive"
                : "bg-muted-foreground/60"
            }`}
          />
          {live.status === "live" ? (
            <span className="tabular-nums">
              <span className="font-semibold tracking-wider">LIVE</span>
              {" · "}
              {t("tab.live.rate", {
                n: formatNumber(live.perMinute, language),
              })}
              {" · "}
              {t("tab.live.hosts", { count: liveHosts })}
            </span>
          ) : live.status === "unavailable" ? (
            <span>{t("tab.live.unavailable")}</span>
          ) : live.hosts.size === 0 && live.max > 0 ? (
            <span>{t("tab.live.noHosts")}</span>
          ) : (
            <span>{t("tab.live.connecting")}</span>
          )}
        </div>
        {troubled.map((h) => (
          <div
            key={h.name}
            className={`${box} px-2.5 py-1 text-[11px] text-destructive`}
          >
            {t(
              h.state === "error" ? "tab.live.hostError" : "tab.live.retrying",
              { host: h.name, error: h.error ?? "" },
            )}
          </div>
        ))}
        {live.skipped > 0 && (
          <div
            className={`${box} px-2.5 py-1 text-[11px] text-muted-foreground`}
          >
            {t("tab.live.skipped", { count: live.skipped, max: live.max })}
          </div>
        )}
      </div>

      {live.status === "live" && (
        <ul
          className={`pointer-events-none absolute bottom-3 left-3 flex max-w-[min(640px,85%)] flex-col gap-0.5 font-mono ${big ? "text-sm" : "text-[11px]"}`}
          aria-live="polite"
        >
          {rows.length === 0 && (
            <li className={`${box} px-2.5 py-1 text-muted-foreground`}>
              {t("tab.live.waiting")}
            </li>
          )}
          {rows.map((e, i) => (
            <li
              key={e.key}
              className={`${box} flex min-w-0 items-baseline gap-2 px-2.5 py-1`}
              style={{ opacity: Math.max(0.35, 1 - i * 0.11) }}
            >
              <span className="shrink-0 tabular-nums text-muted-foreground">
                {liveTime(e.at, language)}
              </span>
              <span className="w-6 shrink-0" title={country(e.country)}>
                {e.country ?? "??"}
              </span>
              <span className="shrink-0" title={e.provider}>
                {e.ip}
              </span>
              {e.provider && (
                <span className="max-w-[14ch] shrink-0 truncate font-sans text-muted-foreground">
                  {e.provider}
                </span>
              )}
              <span className="shrink-0 text-muted-foreground">
                → {hostName(e.hostId)}
              </span>
              <span className="min-w-0 truncate font-sans text-muted-foreground">
                {t(`tab.kinds.${e.kind}`)}
                {e.detail ? ` · ${detailText(e.detail)}` : ""}
                {e.count > 1 ? ` ×${e.count}` : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export function createTab(app: TermixApp) {
  return function DoormanTab({ isVisible, tab }: TabProps) {
    const { t, language } = useTranslation();
    const toast = useToast();
    const confirm = useConfirm();
    const [range, setRange] = useState<Range>("24h");
    const [category, setCategory] = useState<Category>("all");
    const [view, setView] = useState<ViewMode | "list">(() =>
      stored(VIEW_KEY, ["globe", "map", "list"], "globe"),
    );
    const [spin, setSpin] = useState(
      () => stored(SPIN_KEY, ["on", "off"], "on") === "on",
    );
    const formatCount = useCallback(
      (n: number) => formatNumber(n, language),
      [language],
    );
    const [hostFilter, setHostFilter] = useState("all");
    const [data, setData] = useState<Summary | null>(null);
    const [loading, setLoading] = useState(false);
    const [failed, setFailed] = useState(false);
    const [collecting, setCollecting] = useState(false);
    const [busyIp, setBusyIp] = useState<string | null>(null);
    const [setupOpen, setSetupOpen] = useState(false);
    const [banDuration, setBanDurationState] = useState<BanDuration>(() =>
      stored(DURATION_KEY, [...BAN_DURATIONS], "forever"),
    );
    const setBanDuration = (d: BanDuration) => {
      setBanDurationState(d);
      store(DURATION_KEY, d);
    };
    const [liveWanted, setLiveWanted] = useState(
      () => stored(LIVE_KEY, ["on", "off"], "off") === "on",
    );
    const [hideNoise, setHideNoise] = useState(
      () => stored(NOISE_KEY, ["hide", "show"], "show") === "hide",
    );
    const [look, setLook] = useState<GlobeTheme>(() =>
      stored(THEME_KEY, GLOBE_THEMES, "termix"),
    );
    const [arcStyle, setArcStyle] = useState<ArcStyle>(() =>
      stored(ARC_KEY, ARC_STYLES, "comet"),
    );
    const [present, setPresent] = useState(false);
    const liveOn = useRef(false);
    const [openIp, setOpenIp] = useState<string | null>(null);
    const [sound, setSound] = useState(
      () => stored(SOUND_KEY, ["on", "off"] as const, "off") === "on",
    );
    const soundOn = useRef(sound);
    soundOn.current = sound;
    const pinger = useMemo(() => createPinger(), []);
    useEffect(() => () => pinger.close(), [pinger]);
    const [fresh, setFresh] = useState<Array<{ cc: string; hostId: number }>>(
      [],
    );
    const seen = useRef<Set<string> | null>(null);

    // The host menu's "Show attacks" opens the tab on one host, through the
    // tab's data when the shell opens it, or through storage when the tab
    // was open already.
    const [focus, setFocus] = useState<string | null>(null);
    const lastFocus = useRef(0);
    const takeFocus = useCallback((raw: unknown, maxAgeMs?: number) => {
      const f = (raw ?? {}) as { hostId?: unknown; at?: unknown };
      const id = Number(f.hostId);
      const at = Number(f.at);
      if (!Number.isInteger(id) || id <= 0 || !Number.isFinite(at)) return;
      if (at <= lastFocus.current) return;
      if (maxAgeMs !== undefined && Date.now() - at > maxAgeMs) return;
      lastFocus.current = at;
      setFocus(String(id));
    }, []);
    const tabFocus = tab?.data as
      { hostId?: unknown; at?: unknown } | undefined;
    useEffect(() => {
      takeFocus(tabFocus);
    }, [tabFocus?.hostId, tabFocus?.at, takeFocus]);
    useEffect(() => {
      if (!isVisible) return;
      try {
        const stored = localStorage.getItem(FOCUS_KEY);
        if (stored) takeFocus(JSON.parse(stored), FOCUS_FRESH_MS);
      } catch {
        // Storage can be off in a frame.
      }
      const onStorage = (e: StorageEvent) => {
        if (e.key !== FOCUS_KEY || !e.newValue) return;
        try {
          takeFocus(JSON.parse(e.newValue), FOCUS_FRESH_MS);
        } catch {
          // Not ours.
        }
      };
      window.addEventListener("storage", onStorage);
      return () => window.removeEventListener("storage", onStorage);
    }, [isVisible, takeFocus]);

    const load = useCallback(async () => {
      setLoading(true);
      try {
        const query = new URLSearchParams({ range });
        if (hostFilter !== "all") query.set("hostId", hostFilter);
        if (category !== "all") query.set("category", category);
        if (hideNoise) query.set("noise", "hide");
        const { data: summary } = await app.api.get<Summary>(
          `/summary?${query.toString()}`,
        );
        // Attempts we have not shown before fly in as bright arcs.
        const keys = new Set(summary.recent.map(eventKey));
        // In live mode the arcs come from the live socket instead.
        if (seen.current && !liveOn.current) {
          const fresh = summary.recent
            .filter((e) => !seen.current!.has(eventKey(e)) && e.country)
            .map((e) => ({ cc: e.country!, hostId: e.hostId }));
          if (fresh.length) setFresh(fresh);
        }
        seen.current = keys;
        setData(summary);
        setFailed(false);
      } catch {
        setFailed(true);
      } finally {
        setLoading(false);
      }
    }, [range, hostFilter, category, hideNoise]);

    useEffect(() => {
      seen.current = null;
    }, [range, hostFilter, category, hideNoise]);

    useEffect(() => {
      if (!isVisible) return;
      void load();
      const timer = setInterval(() => void load(), REFRESH_MS);
      return () => clearInterval(timer);
    }, [isVisible, load]);

    /** Every watched host, whatever the filter shows. */
    const watched = useMemo(
      () =>
        data?.watched ??
        data?.hosts.map((h) => ({ id: h.id, name: h.name })) ??
        [],
      [data],
    );
    const hostName = useCallback(
      (id: number) => watched.find((h) => h.id === id)?.name ?? `#${id}`,
      [watched],
    );

    useEffect(() => {
      if (focus === null || !data) return;
      if (watched.some((h) => String(h.id) === focus)) setHostFilter(focus);
      else toast.info(t("tab.notWatched"));
      setFocus(null);
    }, [focus, data, watched]);
    const country = (cc: string | null | undefined) =>
      countryName(cc, language, t("tab.unknownCountry"));

    /** Whether a live attempt belongs to what the filters show. */
    const shown = (e: Pick<LiveEvent, "hostId" | "kind" | "scanner">) =>
      (hostFilter === "all" || e.hostId === Number(hostFilter)) &&
      !(hideNoise && e.scanner) &&
      (category === "all" ||
        (CATEGORY_KINDS[category] as readonly string[]).includes(e.kind));

    const [lapse, setLapse] = useState<Timelapse | null>(null);
    const [lapseLoading, setLapseLoading] = useState(false);
    const lapseOn = useRef(false);
    lapseOn.current = !!lapse;
    const player = useLapsePlayer(lapse, (pairs) => setFresh(pairs));
    // A new time range or filter makes the frames stale.
    useEffect(
      () => setLapse(null),
      [range, category, hostFilter, view, hideNoise],
    );

    const startLapse = async () => {
      setLapseLoading(true);
      try {
        const params = new URLSearchParams({ range });
        if (category !== "all") params.set("category", category);
        if (hostFilter !== "all") params.set("hostId", hostFilter);
        if (hideNoise) params.set("noise", "hide");
        const { data: frames } = await app.api.get<Timelapse>(
          `/timelapse?${params.toString()}`,
        );
        if (Array.isArray(frames?.frames) && frames.frames.length) {
          setLapse(frames);
        }
      } catch (error) {
        toast.error(t("tab.lapse.failed", { error: errorText(error) }));
      } finally {
        setLapseLoading(false);
      }
    };

    const live = useLive(
      app,
      liveWanted && isVisible && view !== "list",
      (events) => {
        if (soundOn.current)
          events
            .filter(shown)
            .slice(0, 6)
            .forEach((e) => pinger.ping(e.kind));
        if (lapseOn.current) return;
        const arcs = events
          .filter((e) => e.country && shown(e))
          .map((e) => ({ cc: e.country!, hostId: e.hostId }));
        if (arcs.length) setFresh(arcs.slice(0, 40));
      },
    );
    liveOn.current = live.status !== "off";

    const globeData = useMemo<GlobeData>(() => {
      if (!data) return { hosts: [], countries: [], pairs: [] };
      const hosts = data.hosts
        .filter((h) => h.lon !== null && h.lat !== null)
        .map((h) => ({ id: h.id, name: h.name, lon: h.lon!, lat: h.lat! }));
      if (lapse) return { hosts, ...lapseGlobe(lapse, player.frame) };
      if (liveWanted) {
        // Live shows only what is happening now: nothing from the time range.
        return {
          hosts,
          ...liveGlobe(live.hits.filter(shown), Date.now()),
        };
      }
      return {
        hosts,
        countries: data.byCountry
          .filter((c) => c.key !== "--")
          .map((c) => ({ cc: c.key, count: c.count })),
        pairs: data.pairs
          .filter((p) => p.country !== "--")
          .map((p) => ({ cc: p.country, hostId: p.hostId, count: p.count })),
      };
    }, [
      data,
      liveWanted,
      live.hits,
      hostFilter,
      category,
      lapse,
      player.frame,
    ]);

    useEffect(() => {
      if (!present) return;
      const onKey = (event: KeyboardEvent) => {
        if (event.key === "Escape") setPresent(false);
      };
      window.addEventListener("keydown", onKey);
      return () => window.removeEventListener("keydown", onKey);
    }, [present]);

    const toggleLive = (next: boolean) => {
      setLiveWanted(next);
      store(LIVE_KEY, next ? "on" : "off");
    };

    const collect = async (full = false) => {
      setCollecting(true);
      try {
        const body = {
          ...(hostFilter === "all" ? {} : { hostId: Number(hostFilter) }),
          ...(full ? { full: true } : {}),
        };
        const { data: out } = await app.api.post<{
          results: Array<{
            hostId: number;
            attempts: number;
            error: string | null;
          }>;
        }>("/collect", body);
        let total = 0;
        for (const r of out.results) {
          if (r.error)
            toast.error(
              t("tab.collectFailed", {
                host: hostName(r.hostId),
                error: r.error,
              }),
            );
          else total += r.attempts;
        }
        toast.success(t("tab.collected", { count: total }));
      } catch (error) {
        toast.error(errorText(error));
      } finally {
        setCollecting(false);
      }
      await load();
    };

    const targets = (): number[] =>
      hostFilter !== "all"
        ? [Number(hostFilter)]
        : (data?.hosts.map((h) => h.id) ?? []);

    const banIp = async (ip: string, unban: boolean, only?: number[]) => {
      const ids = only ?? targets();
      if (!ids.length) return;
      const where = ids.length === 1 ? hostName(ids[0]!) : t("tab.allHosts");
      const lasts = t(`tab.durations.${banDuration}`);
      const ok = await confirm({
        title: t(unban ? "tab.unbanTitle" : "tab.banTitle", {
          ip,
          host: where,
        }),
        description: unban
          ? undefined
          : `${t("tab.banDescription")} ${t("tab.banLasts", { duration: lasts })}`,
        confirmLabel: t(unban ? "tab.unban" : "tab.ban"),
        destructive: !unban,
      });
      if (!ok) return;
      setBusyIp(ip);
      try {
        for (const hostId of ids) {
          try {
            const { data: res } = await app.api.post<{ approvalId?: string }>(
              unban ? "/unban" : "/ban",
              unban ? { hostId, ip } : { hostId, ip, duration: banDuration },
            );
            const vars = { ip, host: hostName(hostId) };
            if (res?.approvalId) toast.info(t("tab.pending", vars));
            else
              toast.success(t(unban ? "tab.unbanDone" : "tab.banDone", vars));
          } catch (error) {
            toast.error(
              t(unban ? "tab.unbanFailed" : "tab.banFailed", {
                ip,
                error: errorText(error),
              }),
            );
          }
        }
      } finally {
        setBusyIp(null);
      }
      await load();
    };

    /** Blocks many addresses at once, after one question. */
    const banMany = async (ips: string[]) => {
      const ids = targets();
      if (!ids.length || !ips.length) return;
      const where = ids.length === 1 ? hostName(ids[0]!) : t("tab.allHosts");
      const ok = await confirm({
        title: t("tab.banManyTitle", { count: ips.length, host: where }),
        description: `${t("tab.banDescription")} ${t("tab.banLasts", {
          duration: t(`tab.durations.${banDuration}`),
        })}`,
        confirmLabel: t("tab.ban"),
        destructive: true,
      });
      if (!ok) return;
      let done = 0;
      let failed = 0;
      for (const ip of ips) {
        setBusyIp(ip);
        for (const hostId of ids) {
          try {
            await app.api.post("/ban", { hostId, ip, duration: banDuration });
            done += 1;
          } catch {
            failed += 1;
          }
        }
      }
      setBusyIp(null);
      if (failed) toast.error(t("tab.banManyDone", { done, failed }));
      else toast.success(t("tab.banManyDone", { done, failed }));
      await load();
    };

    const toolbar = (
      <div className="flex flex-wrap items-center gap-2">
        <Segmented
          value={view}
          onChange={(v) => {
            setView(v);
            store(VIEW_KEY, v);
          }}
          options={[
            {
              value: "globe",
              label: t("tab.view.globe"),
              icon: <Globe className="size-3.5" />,
            },
            {
              value: "map",
              label: t("tab.view.map"),
              icon: <MapIcon className="size-3.5" />,
            },
            {
              value: "list",
              label: t("tab.view.list"),
              icon: <List className="size-3.5" />,
            },
          ]}
        />
        {view === "globe" && (
          <Button
            size="sm"
            variant="outline"
            aria-pressed={!spin}
            onClick={() => {
              setSpin(!spin);
              store(SPIN_KEY, spin ? "off" : "on");
            }}
          >
            {spin ? (
              <Pause className="size-3.5" />
            ) : (
              <Play className="size-3.5" />
            )}
            {spin ? t("tab.spin.stop") : t("tab.spin.start")}
          </Button>
        )}
        {view !== "list" && (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button size="sm" variant="outline" title={t("look.title")}>
                <Palette className="size-3.5" />
                {t("look.button")}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="min-w-[200px]">
              <DropdownMenuLabel>{t("look.themes")}</DropdownMenuLabel>
              <DropdownMenuRadioGroup
                value={look}
                onValueChange={(v) => {
                  const next = v as GlobeTheme;
                  setLook(next);
                  store(THEME_KEY, next);
                }}
              >
                {GLOBE_THEMES.map((x) => (
                  <DropdownMenuRadioItem key={x} value={x}>
                    {t(`look.theme.${x}`)}
                  </DropdownMenuRadioItem>
                ))}
              </DropdownMenuRadioGroup>
              <DropdownMenuSeparator />
              <DropdownMenuLabel>{t("look.arcs")}</DropdownMenuLabel>
              <DropdownMenuRadioGroup
                value={arcStyle}
                onValueChange={(v) => {
                  const next = v as ArcStyle;
                  setArcStyle(next);
                  store(ARC_KEY, next);
                }}
              >
                {ARC_STYLES.map((x) => (
                  <DropdownMenuRadioItem key={x} value={x}>
                    {t(`look.arc.${x}`)}
                  </DropdownMenuRadioItem>
                ))}
              </DropdownMenuRadioGroup>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
        {data && data.hosts.length > 0 && view !== "list" && (
          <Button
            size="sm"
            variant={lapse ? "secondary" : "outline"}
            aria-pressed={!!lapse}
            disabled={lapseLoading}
            title={t("tab.lapse.title")}
            onClick={() => (lapse ? setLapse(null) : void startLapse())}
          >
            <Film className="size-3.5" />
            {t("tab.lapse.button")}
          </Button>
        )}
        {data && data.hosts.length > 0 && view !== "list" && (
          <Button
            size="sm"
            variant={liveWanted ? "secondary" : "outline"}
            aria-pressed={liveWanted}
            title={t("tab.live.title")}
            onClick={() => toggleLive(!liveWanted)}
          >
            <span
              className={`size-2 rounded-full ${
                live.status === "live"
                  ? "animate-pulse bg-destructive"
                  : liveWanted
                    ? "bg-muted-foreground"
                    : "bg-muted-foreground/40"
              }`}
            />
            {t("tab.live.button")}
          </Button>
        )}
        {liveWanted && view !== "list" && (
          <Button
            size="icon-sm"
            variant={sound ? "secondary" : "ghost"}
            aria-pressed={sound}
            title={t(sound ? "tab.live.soundOff" : "tab.live.soundOn")}
            aria-label={t(sound ? "tab.live.soundOff" : "tab.live.soundOn")}
            onClick={() => {
              if (!sound) pinger.unlock();
              setSound(!sound);
              store(SOUND_KEY, sound ? "off" : "on");
            }}
          >
            {sound ? (
              <Volume2 className="size-4" />
            ) : (
              <VolumeX className="size-4" />
            )}
          </Button>
        )}
        <Segmented
          value={range}
          onChange={(v) => setRange(v)}
          options={RANGES.map((r) => ({
            value: r,
            label: t(`tab.range.${r}`),
          }))}
        />
        {data && data.hosts.length > 0 && (
          <ToolbarSelect
            label={t("tab.categories.label")}
            value={category}
            onChange={(v) => setCategory(v as Category)}
            options={CATEGORIES.map((c) => ({
              value: c,
              label: t(`tab.categories.${c}`),
            }))}
          />
        )}
        {watched.length > 1 && (
          <ToolbarSelect
            label={t("tab.host")}
            value={hostFilter}
            onChange={(v) => setHostFilter(v)}
            options={[
              { value: "all", label: t("tab.allHosts") },
              ...watched.map((h) => ({
                value: String(h.id),
                label: h.name,
              })),
            ]}
          />
        )}
        {data && (data.noise?.addresses > 0 || hideNoise) && (
          <Button
            size="sm"
            variant={hideNoise ? "secondary" : "outline"}
            aria-pressed={hideNoise}
            title={t("noise.toggleTip")}
            onClick={() => {
              setHideNoise(!hideNoise);
              store(NOISE_KEY, hideNoise ? "show" : "hide");
            }}
          >
            <Radar className="size-3.5" />
            {t(hideNoise ? "noise.hidden" : "noise.hide")}
          </Button>
        )}
        {data && data.hosts.length > 0 && (
          <Button
            size="sm"
            variant="outline"
            disabled={collecting}
            onClick={() => void collect()}
          >
            {collecting ? t("tab.collecting") : t("tab.collect")}
          </Button>
        )}
      </div>
    );

    const legal = t("tab.legal", {
      name: AUTHOR,
      year: COPYRIGHT_YEAR,
      url: PROJECT_URL.replace(/^https:\/\//, ""),
    });

    const afterSetup = async (result: SetupResult) => {
      setSetupOpen(false);
      setHostFilter("all");
      if (result.enabled.length) {
        // The first read, now instead of at the next round.
        setCollecting(true);
        try {
          await app.api.post("/collect", {});
        } catch {
          // A host that can't be read says so in the hosts list.
        } finally {
          setCollecting(false);
        }
      }
      await load();
    };

    const shell = (body: ReactNode, withToolbar = true) => (
      <PanelFrame>
        <PanelShell
          icon={<DoorClosed className="size-4" />}
          title={t("tab.title")}
          status={
            <span className="normal-case" title={legal}>
              {t("tab.credit", { name: AUTHOR })}
            </span>
          }
          actions={
            <>
              {data &&
                data.hosts.length > 0 &&
                !setupOpen &&
                view !== "list" && (
                  <Button
                    size="icon-sm"
                    variant={present ? "secondary" : "ghost"}
                    title={t(
                      present ? "tab.live.presentExit" : "tab.live.present",
                    )}
                    aria-label={t(
                      present ? "tab.live.presentExit" : "tab.live.present",
                    )}
                    aria-pressed={present}
                    onClick={() => {
                      if (!present) toggleLive(true);
                      setPresent(!present);
                    }}
                  >
                    {present ? (
                      <Minimize2 className="size-4" />
                    ) : (
                      <Maximize2 className="size-4" />
                    )}
                  </Button>
                )}
              {data && data.hosts.length > 0 && !setupOpen && (
                <MuteButton
                  app={app}
                  isVisible={isVisible}
                  hostFilter={hostFilter}
                  hosts={watched}
                  canBan={data.canBan}
                />
              )}
              <Button
                size="icon-sm"
                variant={setupOpen ? "secondary" : "ghost"}
                title={t("setup.open")}
                aria-label={t("setup.open")}
                aria-pressed={setupOpen}
                onClick={() => setSetupOpen((open) => !open)}
              >
                <Settings2 className="size-4" />
              </Button>
              <RefreshButton onClick={() => void load()} loading={loading} />
            </>
          }
          toolbar={withToolbar ? toolbar : undefined}
          scroll={false}
        >
          {body}
        </PanelShell>
      </PanelFrame>
    );

    if (setupOpen) {
      return shell(
        <SetupView
          app={app}
          onCancel={() => setSetupOpen(false)}
          onSaved={(result) => void afterSetup(result)}
        />,
        false,
      );
    }

    if (!data) {
      return shell(
        failed ? (
          <NoticePanel tone="destructive" title={t("tab.error")} />
        ) : (
          <LoadingState />
        ),
      );
    }

    if (!data.hosts.length) {
      // Nothing watched yet: the setup is the first thing to see.
      return shell(
        <SetupView app={app} onSaved={(result) => void afterSetup(result)} />,
        false,
      );
    }

    const ipDialog = (
      <IpDetailDialog
        app={app}
        ip={openIp}
        onClose={() => setOpenIp(null)}
        onBan={(ip) => banIp(ip, false)}
        onUnban={(ip, hostIds) => banIp(ip, true, hostIds)}
        onChanged={() => void load()}
        kindLabel={(k) => t(`tab.kinds.${k}`)}
      />
    );

    if (view === "list") {
      return shell(
        <>
          {ipDialog}
          <AttackersView
            app={app}
            range={range}
            category={category}
            hostFilter={hostFilter}
            isVisible={isVisible}
            hostName={hostName}
            bans={data.bans}
            canBan={data.canBan}
            busyIp={busyIp}
            targetCount={targets().length}
            onBan={banIp}
            onBanMany={banMany}
            banDuration={banDuration}
            onBanDuration={setBanDuration}
            onOpenIp={setOpenIp}
            onCollect={collect}
            collecting={collecting}
            hideNoise={hideNoise}
            topCountries={data.byCountry
              .filter((c) => c.key !== "--")
              .map((c) => c.key)}
          />
        </>,
      );
    }

    const now = data.now;
    const withDate = data.range !== "1h" && data.range !== "24h";
    const unplaced = data.hosts.filter((h) => h.lon === null).length;
    const bannedHere = (bannedOn: number[]) => {
      const ids = targets();
      return ids.length > 0 && ids.every((id) => bannedOn.includes(id));
    };

    const globeArea = (
      <>
        <GlobeView
          data={globeData}
          fresh={fresh}
          freshSpreadMs={
            lapse
              ? LAPSE_STEP_MS / Number(player.speed)
              : liveOn.current
                ? 600
                : 8000
          }
          running={isVisible}
          mode={view}
          autoRotate={spin}
          look={look}
          arcStyle={arcStyle}
          label={
            liveWanted
              ? t(
                  view === "globe"
                    ? "tab.live.globeLabel"
                    : "tab.live.mapLabel",
                  {
                    minutes: LIVE_WINDOW_MS / 60_000,
                  },
                )
              : t(view === "globe" ? "tab.globe.label" : "tab.globe.mapLabel")
          }
          legendTitle={
            lapse
              ? t("tab.lapse.legend")
              : liveWanted
                ? t("tab.live.legend", { minutes: LIVE_WINDOW_MS / 60_000 })
                : t("tab.globe.legend")
          }
          formatCount={formatCount}
          tooltip={(cc, count) => (
            <>
              <span className="font-medium">{country(cc)}</span>
              <span className="text-muted-foreground">
                {" "}
                · {t("tab.attempts", { count, n: formatCount(count) })}
              </span>
            </>
          )}
        />
        {lapse ? (
          <TimelapseBar
            lapse={lapse}
            player={player}
            onClose={() => setLapse(null)}
          />
        ) : liveWanted ? (
          <LiveOverlay
            live={live}
            feed={live.feed.filter(shown)}
            big={present}
            t={t}
            language={language}
            hostName={hostName}
            country={country}
          />
        ) : (
          <div className="pointer-events-none absolute bottom-2 left-3 flex flex-col gap-1 text-[11px] text-muted-foreground">
            {unplaced > 0 && (
              <span>{t("tab.globe.unknownLocation", { count: unplaced })}</span>
            )}
            <span>
              {t(view === "globe" ? "tab.globe.hint" : "tab.globe.mapHint")}
            </span>
          </div>
        )}
        {failed && (
          <div
            className={`absolute right-3 text-xs text-destructive ${liveWanted ? "top-3" : "top-2"}`}
          >
            {t("tab.error")}
          </div>
        )}
        {present && (
          <div className="pointer-events-none absolute right-3 top-3 text-[11px] text-muted-foreground">
            {t("tab.live.presentHint")}
          </div>
        )}
      </>
    );

    if (present) {
      return shell(
        <div className="relative h-full min-h-[360px]">{globeArea}</div>,
        false,
      );
    }

    return shell(
      <div className="flex h-full min-h-0 flex-col lg:flex-row">
        <div className="relative min-h-[360px] flex-1 border-b border-border lg:border-b-0 lg:border-r">
          {globeArea}
        </div>

        <div className="min-h-0 overflow-y-auto lg:w-[400px] lg:shrink-0">
          <TileStack>
            <TileWall minWidth={150}>
              <StatTile
                label={t("tab.stats.attempts")}
                value={formatNumber(data.attempts, language)}
                tone={data.attempts ? "bad" : "default"}
              />
              <StatTile
                label={t("tab.stats.ips")}
                value={formatNumber(data.ips, language)}
              />
              <StatTile
                label={t("tab.stats.countries")}
                value={formatNumber(data.countries, language)}
              />
              <StatTile
                label={t("tab.stats.banned")}
                value={formatNumber(data.bans.length, language)}
              />
            </TileWall>
            {data.noise?.addresses > 0 && (
              <p className="px-3 pt-2 text-[11px] text-muted-foreground">
                {t(data.noise.hidden ? "noise.shareHidden" : "noise.share", {
                  attempts: formatNumber(data.noise.attempts, language),
                  addresses: formatNumber(data.noise.addresses, language),
                  percent: Math.round(
                    (100 * data.noise.attempts) /
                      Math.max(
                        1,
                        data.noise.hidden
                          ? data.attempts + data.noise.attempts
                          : data.attempts,
                      ),
                  ),
                })}
              </p>
            )}

            {data.attempts === 0 ? (
              <p className="p-3 text-xs text-muted-foreground">
                {t("tab.noAttempts")}
              </p>
            ) : (
              <>
                <TileFrame title={t("tab.sections.timeline")}>
                  <Timeline data={data} t={t} />
                </TileFrame>

                {data.hourly?.length > 0 && (
                  <TileFrame title={t("tab.sections.heatmap")}>
                    <Heatmap hourly={data.hourly} t={t} />
                  </TileFrame>
                )}

                <TileFrame title={t("tab.sections.countries")}>
                  <CountList
                    rows={data.byCountry.slice(0, 10)}
                    label={(cc) => country(cc)}
                  />
                </TileFrame>

                {data.providers?.length > 0 && (
                  <TileFrame title={t("tab.sections.providers")}>
                    <CountList
                      rows={data.providers.map((p) => ({
                        key: `AS${p.asn} · ${p.name}`,
                        count: p.count,
                      }))}
                    />
                  </TileFrame>
                )}

                {data.users.length > 0 && (
                  <TileFrame title={t("tab.sections.users")}>
                    <CountList rows={data.users} mono />
                  </TileFrame>
                )}

                {data.paths.length > 0 && (
                  <TileFrame title={t("tab.sections.paths")}>
                    <CountList rows={data.paths} mono />
                  </TileFrame>
                )}

                {data.ports.length > 0 && (
                  <TileFrame title={t("tab.sections.ports")}>
                    <CountList rows={data.ports} mono />
                  </TileFrame>
                )}

                {data.sources.length > 1 && (
                  <TileFrame title={t("tab.sections.sources")}>
                    <CountList
                      rows={data.sources}
                      label={(k) => sourceLabel(k, t)}
                    />
                  </TileFrame>
                )}

                <TileFrame title={t("tab.sections.ips")}>
                  <Rows>
                    {data.topIps.map((r) => {
                      const banned = bannedHere(r.bannedOn);
                      return (
                        <li
                          key={r.ip}
                          className="flex items-center gap-2 px-3 py-1.5"
                        >
                          <div className="flex min-w-0 flex-1 flex-col">
                            <button
                              type="button"
                              className="truncate text-left font-mono hover:underline"
                              title={t("ip.open")}
                              onClick={() => setOpenIp(r.ip)}
                            >
                              {r.ip}
                            </button>
                            <span className="truncate text-muted-foreground">
                              {country(r.country)} ·{" "}
                              {t("tab.attempts", {
                                count: r.count,
                                n: formatNumber(r.count, language),
                              })}
                              {data.hosts.length > 1
                                ? ` · ${t("tab.hostsTried", { count: r.hosts })}`
                                : ""}{" "}
                              · {ago(r.lastAt, now, t)}
                              {r.scanner
                                ? ` · ${t("noise.scanner", { name: r.scanner })}`
                                : ""}
                            </span>
                          </div>
                          {data.canBan &&
                            (banned ? (
                              <Button
                                size="xs"
                                variant="ghost"
                                disabled={busyIp === r.ip}
                                onClick={() =>
                                  void banIp(r.ip, true, r.bannedOn)
                                }
                                title={t("tab.unban")}
                              >
                                <ShieldCheck className="size-3.5" />
                                {t("tab.banned")}
                              </Button>
                            ) : (
                              <Button
                                size="xs"
                                variant="outline"
                                disabled={busyIp === r.ip}
                                onClick={() => void banIp(r.ip, false)}
                              >
                                <ShieldBan className="size-3.5" />
                                {t("tab.ban")}
                              </Button>
                            ))}
                        </li>
                      );
                    })}
                  </Rows>
                </TileFrame>

                <TileFrame title={t("tab.sections.recent")}>
                  <Rows>
                    {data.recent.slice(0, 25).map((e) => (
                      <li
                        key={eventKey(e)}
                        className="flex items-baseline gap-2 px-3 py-1"
                      >
                        <span className="shrink-0 whitespace-nowrap tabular-nums text-muted-foreground">
                          {clockTime(e.at, language, withDate)}
                        </span>
                        <span
                          className="w-6 shrink-0 font-mono text-muted-foreground"
                          title={country(e.country)}
                        >
                          {e.country ?? "??"}
                        </span>
                        <span className="min-w-0 flex-1 truncate">
                          <button
                            type="button"
                            className="font-mono hover:underline"
                            onClick={() => setOpenIp(e.ip)}
                          >
                            {e.ip}
                          </button>
                          <span className="text-muted-foreground">
                            {" · "}
                            {t(`tab.kinds.${e.kind}`)}
                            {["app", "mail", "custom"].includes(e.kind) &&
                            e.source
                              ? ` · ${sourceLabel(e.source, t)}`
                              : ""}
                            {e.detail ? ` · ${detailText(e.detail)}` : ""}
                            {data.hosts.length > 1
                              ? ` → ${hostName(e.hostId)}`
                              : ""}
                          </span>
                        </span>
                        {e.count > 1 && (
                          <span className="shrink-0 tabular-nums text-muted-foreground">
                            ×{e.count}
                          </span>
                        )}
                      </li>
                    ))}
                  </Rows>
                </TileFrame>
              </>
            )}

            {data.logins.length > 0 && (
              <TileFrame title={t("tab.sections.logins")}>
                <Rows>
                  {data.logins.map((e) => (
                    <li
                      key={eventKey(e)}
                      className="flex items-baseline gap-2 px-3 py-1"
                    >
                      <span className="shrink-0 whitespace-nowrap tabular-nums text-muted-foreground">
                        {clockTime(e.at, language, withDate)}
                      </span>
                      <span className="flex min-w-0 flex-1 flex-col">
                        <span className="truncate">
                          <span className="font-mono">{e.detail}</span>
                          <span className="text-muted-foreground">
                            {" · "}
                            <button
                              type="button"
                              className="hover:underline"
                              onClick={() => setOpenIp(e.ip)}
                            >
                              {e.ip}
                            </button>{" "}
                            · {country(e.country)}
                            {data.hosts.length > 1
                              ? ` → ${hostName(e.hostId)}`
                              : ""}
                          </span>
                        </span>
                        {e.failedBefore >= 5 && (
                          <span
                            className="font-medium text-destructive"
                            title={t("tab.afterFailuresTip")}
                          >
                            {t("tab.afterFailures", { count: e.failedBefore })}
                          </span>
                        )}
                      </span>
                    </li>
                  ))}
                </Rows>
              </TileFrame>
            )}

            {data.bans.length > 0 && (
              <TileFrame title={t("tab.sections.bans")}>
                <Rows>
                  {data.bans.map((b) => (
                    <li
                      key={b.id}
                      className="flex items-center gap-2 px-3 py-1.5"
                    >
                      <div className="flex min-w-0 flex-1 flex-col">
                        <span className="truncate font-mono">{b.ip}</span>
                        <span className="truncate text-muted-foreground">
                          {country(b.country)} · {hostName(b.hostId)} ·{" "}
                          {b.method} · {ago(b.createdAt, now, t)}
                        </span>
                      </div>
                      {data.canBan && (
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={busyIp === b.ip}
                          onClick={() => void banIp(b.ip, true, [b.hostId])}
                        >
                          {t("tab.unban")}
                        </Button>
                      )}
                    </li>
                  ))}
                </Rows>
              </TileFrame>
            )}

            <RecordsTiles
              app={app}
              isVisible={isVisible}
              reload={data.now}
              onOpenIp={setOpenIp}
            />

            <YearCalendarTile
              app={app}
              hostFilter={hostFilter}
              isVisible={isVisible}
              reload={data.now}
            />

            <TileFrame title={t("tab.sections.hosts")}>
              <Rows>
                {data.hosts.map((h) => (
                  <li key={h.id} className="flex flex-col gap-0.5 px-3 py-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate">
                        {h.name}
                        <span className="text-muted-foreground">
                          {" "}
                          · {country(h.country)}
                        </span>
                      </span>
                      <span className="shrink-0 tabular-nums text-muted-foreground">
                        {formatNumber(h.attempts, language)}
                      </span>
                    </div>
                    <span className="text-muted-foreground">
                      {h.lastCollectAt
                        ? t("tab.lastRead", {
                            time: ago(h.lastCollectAt, now, t),
                          })
                        : t("tab.neverRead")}
                      {h.sources.length ? ` · ${h.sources.join(", ")}` : ""}
                    </span>
                    {h.lastError && (
                      <span className="text-destructive">{h.lastError}</span>
                    )}
                    {h.warnings.map((w) => (
                      <span key={w} className="text-muted-foreground">
                        {warningText(w, t)}
                      </span>
                    ))}
                  </li>
                ))}
              </Rows>
            </TileFrame>

            <p className="px-3 py-2 text-[11px] leading-relaxed text-muted-foreground">
              {legal}
            </p>
          </TileStack>
          {ipDialog}
        </div>
      </div>,
    );
  };
}
