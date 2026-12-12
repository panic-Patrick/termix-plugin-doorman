/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { useEffect, useState } from "react";
import {
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import { TileFrame } from "@termix-ssh/plugin-sdk/ui";
import { milestoneOf, type Records, type TrapStats } from "../shared/types";
import { countryName, formatNumber, locale } from "./format";

type T = (key: string, options?: Record<string, unknown>) => string;

/** "3 d 4 h", "2 h 13 min", "45 s": a stretch of time, short. */
export function duration(seconds: number, t: T): string {
  const s = Math.round(seconds);
  if (s < 60) return t("records.time.s", { n: s });
  const m = Math.floor(s / 60);
  if (m < 60) return t("records.time.m", { n: m });
  const h = Math.floor(m / 60);
  if (h < 48) return t("records.time.hm", { h, m: m % 60 });
  return t("records.time.dh", { d: Math.floor(h / 24), h: h % 24 });
}

/**
 * Records: what Doorman counted since it started, the busiest day and
 * address, the next milestone, and the time bots wasted in a tarpit.
 */
export function RecordsTiles({
  app,
  isVisible,
  reload,
  onOpenIp,
}: {
  app: TermixApp;
  isVisible: boolean;
  /** Changes when the tab loaded new numbers. */
  reload: unknown;
  onOpenIp: (ip: string) => void;
}) {
  const { t, language } = useTranslation();
  const [r, setR] = useState<Records | null>(null);

  useEffect(() => {
    if (!isVisible) return;
    let live = true;
    app.api
      .get<Records>("/records")
      .then(({ data }) => live && setR(data))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [app, isVisible, reload]);

  if (!r || (!r.total && !r.trap)) return null;
  const n = (v: number) => formatNumber(v, language);
  /** Records read better in full: 123,456, not 123K. */
  const full = (v: number) => new Intl.NumberFormat(locale(language)).format(v);
  const from = milestoneOf(r.total);
  const progress =
    r.nextMilestone > from
      ? Math.min(1, (r.total - from) / (r.nextMilestone - from))
      : 1;
  const label = "text-muted-foreground";
  return (
    <>
      {r.total > 0 && (
        <TileFrame title={t("records.title")}>
          <div className="flex flex-col gap-2 px-3 py-2 text-xs">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-lg font-semibold tabular-nums">
                {full(r.total)}
              </span>
              <span className={label}>
                {r.since
                  ? t("records.since", {
                      date: new Date(r.since).toLocaleDateString(language),
                    })
                  : ""}
              </span>
            </div>
            <div
              className="h-1 bg-muted"
              title={t("records.next", { n: full(r.nextMilestone) })}
            >
              <div
                className="h-1 bg-accent-brand"
                style={{ width: `${Math.max(2, progress * 100)}%` }}
              />
            </div>
            <span className={label}>
              {t("records.next", { n: full(r.nextMilestone) })}
            </span>
            {r.bestDay && (
              <div className="flex justify-between gap-2">
                <span className={label}>{t("records.bestDay")}</span>
                <span className="tabular-nums">
                  {new Date(r.bestDay.t).toLocaleDateString(language)}
                  {" · "}
                  {full(r.bestDay.count)}
                </span>
              </div>
            )}
            {r.attackerOfDay && (
              <div className="flex justify-between gap-2">
                <span className={label}>{t("records.attackerOfDay")}</span>
                <button
                  type="button"
                  className="min-w-0 truncate text-right font-mono hover:underline"
                  onClick={() => onOpenIp(r.attackerOfDay!.ip)}
                  title={[
                    r.attackerOfDay.country
                      ? countryName(r.attackerOfDay.country, language, "")
                      : null,
                    r.attackerOfDay.provider,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                >
                  {r.attackerOfDay.ip}
                  <span className="font-sans text-muted-foreground">
                    {" · "}
                    {n(r.attackerOfDay.count)}
                  </span>
                </button>
              </div>
            )}
          </div>
        </TileFrame>
      )}
      {r.trap && (
        <TrapTile trap={r.trap} t={t} language={language} onOpenIp={onOpenIp} />
      )}
    </>
  );
}

function TrapTile({
  trap,
  t,
  language,
  onOpenIp,
}: {
  trap: TrapStats;
  t: T;
  language: string;
  onOpenIp: (ip: string) => void;
}) {
  const n = (v: number) => formatNumber(v, language);
  return (
    <TileFrame title={t("records.trap.title")}>
      <div className="flex flex-col gap-2 px-3 py-2 text-xs">
        <div className="flex items-baseline justify-between gap-2">
          <span className="text-lg font-semibold tabular-nums text-accent-brand">
            {duration(trap.seconds, t)}
          </span>
          <span className="text-muted-foreground">
            {t("records.trap.wasted")}
          </span>
        </div>
        <div className="flex justify-between gap-2">
          <span className="text-muted-foreground">
            {t("records.trap.visits")}
          </span>
          <span className="tabular-nums">{n(trap.connections)}</span>
        </div>
        {trap.longest && (
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">
              {t("records.trap.longest")}
            </span>
            <button
              type="button"
              className="truncate text-right hover:underline"
              onClick={() => onOpenIp(trap.longest!.ip)}
            >
              <span className="font-mono">{trap.longest.ip}</span>
              {" · "}
              {duration(trap.longest.seconds, t)}
            </button>
          </div>
        )}
      </div>
    </TileFrame>
  );
}
