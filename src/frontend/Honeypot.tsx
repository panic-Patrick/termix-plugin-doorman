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
import {
  LoadingState,
  NoticePanel,
  StatTile,
  TileWall,
} from "@termix-ssh/plugin-sdk/ui";
import type { CountRow, HoneypotStats, Range } from "../shared/types";
import { clockTime, formatNumber } from "./format";

const REFRESH_MS = 60_000;
const HEAD =
  "text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";

/** A top list with thin bars, the busiest on top. */
function TopList({
  title,
  rows,
  language,
  empty,
}: {
  title: string;
  rows: CountRow[];
  language: string;
  empty: string;
}) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <section className="flex min-w-0 flex-col gap-1.5 border border-border p-3">
      <span className={HEAD}>{title}</span>
      {rows.length === 0 ? (
        <span className="text-xs text-muted-foreground">{empty}</span>
      ) : (
        <ul className="flex flex-col gap-1">
          {rows.map((r) => (
            <li key={r.key} className="flex flex-col gap-0.5 text-xs">
              <span className="flex items-baseline justify-between gap-2">
                <span className="min-w-0 truncate font-mono" title={r.key}>
                  {r.key === "" ? "''" : r.key}
                </span>
                <span className="shrink-0 tabular-nums text-muted-foreground">
                  {formatNumber(r.count, language)}
                </span>
              </span>
              <span className="h-1 bg-muted">
                <span
                  className="block h-1 bg-destructive"
                  style={{ width: `${(100 * r.count) / max}%`, opacity: 0.75 }}
                />
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/**
 * What attackers try and type in a Cowrie honeypot: the user names and
 * passwords they guess, and the commands they run once "in".
 */
export function HoneypotView({
  app,
  range,
  hostFilter,
  isVisible,
  hostName,
  onOpenIp,
}: {
  app: TermixApp;
  range: Range;
  hostFilter: string;
  isVisible: boolean;
  hostName: (id: number) => string;
  onOpenIp: (ip: string) => void;
}) {
  const { t, language } = useTranslation();
  const [stats, setStats] = useState<HoneypotStats | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!isVisible) return;
    let live = true;
    const load = async () => {
      const params = new URLSearchParams({ range });
      if (hostFilter !== "all") params.set("hostId", hostFilter);
      try {
        const { data } = await app.api.get<{ stats: HoneypotStats }>(
          `/honeypot?${params.toString()}`,
        );
        if (!live) return;
        if (!data?.stats || !Array.isArray(data.stats.users))
          throw new Error("Not stats");
        setStats(data.stats);
        setFailed(false);
      } catch {
        if (live) setFailed(true);
      }
    };
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [isVisible, range, hostFilter]);

  if (failed && !stats)
    return <NoticePanel tone="destructive" title={t("tab.list.loadFailed")} />;
  if (!stats) return <LoadingState />;
  const n = (v: number) => formatNumber(v, language);

  if (!stats.hosts.length && !stats.attempts) {
    return (
      <div className="flex max-w-2xl flex-col gap-2 p-4 text-xs">
        <p className="text-sm font-medium">{t("honeypot.emptyTitle")}</p>
        <p className="text-muted-foreground">{t("honeypot.emptyText")}</p>
        <p className="text-muted-foreground">{t("honeypot.emptyWhere")}</p>
        <p className="text-muted-foreground">{t("honeypot.emptyTip")}</p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3 p-3">
      <TileWall minWidth={150}>
        <StatTile
          label={t("honeypot.attempts")}
          value={n(stats.attempts)}
          tone={stats.attempts ? "bad" : "default"}
        />
        <StatTile label={t("honeypot.addresses")} value={n(stats.addresses)} />
        <StatTile
          label={t("honeypot.commandCount")}
          value={n(stats.commandCount)}
        />
      </TileWall>
      {stats.hosts.length > 0 && (
        <p className="text-xs text-muted-foreground">
          {t("honeypot.found", {
            hosts: stats.hosts
              .map(
                (h) =>
                  `${h.name} (${h.sources
                    .map((x) => x.replace(/^honeypot:\s*/, ""))
                    .join(", ")})`,
              )
              .join(" · "),
          })}
        </p>
      )}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <TopList
          title={t("honeypot.users")}
          rows={stats.users}
          language={language}
          empty={t("honeypot.nothing")}
        />
        <TopList
          title={t("honeypot.passwords")}
          rows={stats.passwords}
          language={language}
          empty={t("honeypot.nothing")}
        />
        <TopList
          title={t("honeypot.pairs")}
          rows={stats.pairs}
          language={language}
          empty={t("honeypot.nothing")}
        />
        <TopList
          title={t("honeypot.commands")}
          rows={stats.commands.slice(0, 15)}
          language={language}
          empty={t("honeypot.noCommands")}
        />
      </div>
      <section className="flex flex-col gap-1.5 border border-border p-3">
        <span className={HEAD}>{t("honeypot.recent")}</span>
        {stats.recent.length === 0 ? (
          <span className="text-xs text-muted-foreground">
            {t("honeypot.noCommands")}
          </span>
        ) : (
          <ul className="flex flex-col font-mono text-xs">
            {stats.recent.map((c, i) => (
              <li key={`${c.at}${i}`} className="flex gap-2 py-0.5">
                <span className="shrink-0 font-sans tabular-nums text-muted-foreground">
                  {clockTime(c.at, language, true)}
                </span>
                <button
                  type="button"
                  className="shrink-0 hover:underline"
                  onClick={() => onOpenIp(c.ip)}
                >
                  {c.ip}
                </button>
                <span className="min-w-0 flex-1 truncate" title={c.command}>
                  {c.command}
                </span>
                {stats.hosts.length > 1 && (
                  <span className="shrink-0 font-sans text-muted-foreground">
                    {hostName(c.hostId)}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
      {stats.ips.length > 0 && (
        <section className="flex flex-col gap-1.5 border border-border p-3">
          <span className={HEAD}>{t("honeypot.busiest")}</span>
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
            {stats.ips.map((x) => (
              <button
                key={x.ip}
                type="button"
                className="font-mono hover:underline"
                onClick={() => onOpenIp(x.ip)}
              >
                {x.ip}
                <span className="ml-1 font-sans text-muted-foreground">
                  {x.country ?? "??"} · {n(x.count)}
                </span>
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
