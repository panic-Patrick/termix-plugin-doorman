/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { useEffect, useMemo, useState } from "react";
import {
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import { TileFrame } from "@termix-ssh/plugin-sdk/ui";
import type { YearCalendar } from "../shared/types";
import { locale } from "./format";

const DAY = 86_400_000;
const WEEKS = 53;
const CELL = 10;
const GAP = 2;
/** How strongly each level shows, from few attempts to many. */
export const LEVEL_OPACITY = [0.22, 0.42, 0.62, 0.82, 1];

/**
 * The year as weeks (columns, Monday on top) of days, each with its
 * attempts and a level from 0 (none) to 5 by the year's own spread.
 */
export function yearGrid(
  days: Array<[number, number]>,
  now: number,
): {
  weeks: Array<Array<{ t: number; count: number; level: number } | null>>;
  months: Array<{ week: number; t: number }>;
  total: number;
  best: { t: number; count: number } | null;
} {
  const today = now - (now % DAY);
  const counts = new Map(days.map(([t, n]) => [t - (t % DAY), n]));
  // The first column starts on the Monday 52 weeks back.
  const weekday = (new Date(today).getUTCDay() + 6) % 7;
  const start = today - weekday * DAY - (WEEKS - 1) * 7 * DAY;
  // Levels follow the rank among the days with attempts, so the year shows
  // its quiet and busy stretches whatever the numbers: the quietest day is
  // level 1, the busiest level 5.
  const sorted = [...counts.values()]
    .filter((n) => n > 0)
    .sort((a, b) => a - b);
  const below = (n: number) => {
    let lo = 0;
    let hi = sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (sorted[mid]! < n) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
  const levelOf = (count: number) =>
    count <= 0
      ? 0
      : sorted.length <= 1
        ? 5
        : 1 + Math.round((4 * below(count)) / (sorted.length - 1));
  const weeks: Array<
    Array<{ t: number; count: number; level: number } | null>
  > = [];
  const months: Array<{ week: number; t: number }> = [];
  let total = 0;
  let best: { t: number; count: number } | null = null;
  let lastMonth = -1;
  for (let w = 0; w < WEEKS; w++) {
    const col: Array<{ t: number; count: number; level: number } | null> = [];
    for (let d = 0; d < 7; d++) {
      const t = start + (w * 7 + d) * DAY;
      if (t > today) {
        col.push(null);
        continue;
      }
      const count = counts.get(t) ?? 0;
      col.push({ t, count, level: levelOf(count) });
      total += count;
      if (count > 0 && (!best || count > best.count)) best = { t, count };
      const month = new Date(t).getUTCMonth();
      if (d === 0 && month !== lastMonth) {
        months.push({ week: w, t });
        lastMonth = month;
      }
    }
    weeks.push(col);
  }
  // Labels too close to the next one or to the right edge would overlap.
  const shown = months.filter(
    (m, i) =>
      m.week <= WEEKS - 3 &&
      !(months[i + 1] && months[i + 1]!.week - m.week < 3),
  );
  return { weeks, months: shown, total, best };
}

/**
 * A year of attempts in one picture, a square per day like a contribution
 * graph. The days outlive the attempts themselves, which are only kept for
 * the retention time.
 */
export function YearCalendarTile({
  app,
  hostFilter,
  isVisible,
  reload,
}: {
  app: TermixApp;
  hostFilter: string;
  isVisible: boolean;
  reload: number;
}) {
  const { t, language } = useTranslation();
  const [data, setData] = useState<(YearCalendar & { now: number }) | null>(
    null,
  );

  useEffect(() => {
    if (!isVisible) return;
    let live = true;
    const params = new URLSearchParams();
    if (hostFilter !== "all") params.set("hostId", hostFilter);
    app.api
      .get<YearCalendar & { now: number }>(`/calendar?${params.toString()}`)
      .then(({ data: d }) => {
        if (live && Array.isArray(d?.days)) setData(d);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
    // The calendar changes by the day: the summary's refresh is plenty.
  }, [isVisible, hostFilter, Math.floor(reload / 600_000)]);

  const grid = useMemo(
    () => (data ? yearGrid(data.days, data.now) : null),
    [data],
  );
  if (!data || !grid) return null;
  const fmt = new Intl.DateTimeFormat(locale(language), {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC",
  });
  const month = new Intl.DateTimeFormat(locale(language), {
    month: "short",
    timeZone: "UTC",
  });
  const full = new Intl.NumberFormat(locale(language));
  const width = WEEKS * (CELL + GAP) - GAP;
  const height = 7 * (CELL + GAP) - GAP;
  return (
    <TileFrame title={t("calendar.title")}>
      <div className="flex flex-col gap-1.5 px-3 py-2">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="block h-auto w-full"
          role="img"
          aria-label={t("calendar.label", {
            n: full.format(grid.total),
          })}
        >
          {grid.weeks.map((col, w) =>
            col.map((day, d) =>
              day ? (
                <rect
                  key={`${w}-${d}`}
                  x={w * (CELL + GAP)}
                  y={d * (CELL + GAP)}
                  width={CELL}
                  height={CELL}
                  rx={1.5}
                  className={
                    day.level ? "text-destructive" : "text-muted-foreground"
                  }
                  fill="currentColor"
                  fillOpacity={day.level ? LEVEL_OPACITY[day.level - 1] : 0.12}
                >
                  <title>
                    {`${fmt.format(day.t)}: ${t("tab.attempts", {
                      count: day.count,
                      n: full.format(day.count),
                    })}`}
                  </title>
                </rect>
              ) : null,
            ),
          )}
        </svg>
        <div className="relative h-3 text-[10px] text-muted-foreground">
          {grid.months.map((m) => (
            <span
              key={m.t}
              className="absolute top-0 whitespace-nowrap"
              style={{ left: `${(100 * m.week) / WEEKS}%` }}
            >
              {month.format(m.t)}
            </span>
          ))}
        </div>
        <span className="text-[11px] text-muted-foreground">
          {t("calendar.total", { n: full.format(grid.total) })}
          {grid.best
            ? ` · ${t("calendar.best", {
                day: fmt.format(grid.best.t),
                n: full.format(grid.best.count),
              })}`
            : ""}
          {data.since && data.since > data.now - 360 * DAY
            ? ` · ${t("calendar.since", { day: fmt.format(data.since) })}`
            : ""}
        </span>
      </div>
    </TileFrame>
  );
}
