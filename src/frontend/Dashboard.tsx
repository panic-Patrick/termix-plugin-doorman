/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { ArrowUpRight } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  useTranslation,
  type DashboardCardProps,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import { Button, LoadingState } from "@termix-ssh/plugin-sdk/ui";
import type { Summary } from "../shared/types";
import { countryName, formatNumber } from "./format";
import type { GlobeData } from "./globe";
import { GlobeView } from "./GlobeView";

const REFRESH_MS = 60_000;

/**
 * The dashboard card: the last 24 hours at a glance, a small map and the
 * busiest countries, with a way into the full tab.
 */
export function createDashboardCard(app: TermixApp, tabId: string) {
  return function DoormanCard({ isVisible, shell }: DashboardCardProps) {
    const { t, language } = useTranslation();
    const [data, setData] = useState<Summary | null>(null);
    const [failed, setFailed] = useState(false);

    const load = useCallback(async () => {
      try {
        const { data: summary } =
          await app.api.get<Summary>("/summary?range=24h");
        setData(summary);
        setFailed(false);
      } catch {
        setFailed(true);
      }
    }, []);

    useEffect(() => {
      if (!isVisible) return;
      void load();
      const timer = setInterval(() => void load(), REFRESH_MS);
      return () => clearInterval(timer);
    }, [isVisible, load]);

    const globe = useMemo<GlobeData>(
      () =>
        data
          ? {
              hosts: data.hosts
                .filter((h) => h.lon !== null && h.lat !== null)
                .map((h) => ({
                  id: h.id,
                  name: h.name,
                  lon: h.lon!,
                  lat: h.lat!,
                })),
              countries: data.byCountry
                .filter((c) => c.key !== "--")
                .map((c) => ({ cc: c.key, count: c.count })),
              pairs: data.pairs
                .filter((p) => p.country !== "--")
                .map((p) => ({
                  cc: p.country,
                  hostId: p.hostId,
                  count: p.count,
                })),
            }
          : { hosts: [], countries: [], pairs: [] },
      [data],
    );

    const open = () => shell.openTab(null, tabId);
    const n = (v: number) => formatNumber(v, language);

    if (failed && !data)
      return (
        <p className="p-3 text-sm text-muted-foreground">
          {t("dashboard.failed")}
        </p>
      );
    if (!data) return <LoadingState />;
    if (data.hosts.length === 0)
      return (
        <div className="flex h-full flex-col items-start gap-2 p-3 text-sm">
          <p className="text-muted-foreground">{t("dashboard.noHosts")}</p>
          <Button size="sm" variant="outline" onClick={open}>
            {t("dashboard.setUp")}
          </Button>
        </div>
      );

    const top = data.byCountry.filter((c) => c.key !== "--").slice(0, 5);
    const max = top[0]?.count ?? 1;
    const blocked = data.bans.length;
    return (
      <div className="flex h-full min-h-[180px] gap-3 p-2 text-xs">
        <div className="relative min-w-0 flex-[3]">
          <GlobeView
            data={globe}
            fresh={[]}
            running={isVisible}
            mode="map"
            autoRotate={false}
            compact
            label={t("tab.globe.mapLabel")}
            legendTitle={t("tab.globe.legend")}
            formatCount={n}
            tooltip={(cc, count) =>
              `${countryName(cc, language, t("tab.unknownCountry"))}: ${n(count)}`
            }
          />
        </div>
        <div className="flex min-w-[170px] flex-[2] flex-col gap-2">
          <span className="text-[10px] uppercase tracking-wider text-muted-foreground">
            {t("dashboard.lastDay")}
          </span>
          <div className="grid grid-cols-3 gap-1">
            {[
              [t("dashboard.attempts"), data.attempts],
              [t("dashboard.addresses"), data.ips],
              [t("dashboard.blocked"), blocked],
            ].map(([label, value]) => (
              <div key={String(label)} className="flex flex-col">
                <span className="text-base font-semibold tabular-nums">
                  {n(Number(value))}
                </span>
                <span className="truncate text-muted-foreground">{label}</span>
              </div>
            ))}
          </div>
          <ul className="flex flex-col gap-1">
            {top.map((c) => (
              <li key={c.key} className="flex flex-col gap-0.5">
                <div className="flex justify-between gap-2">
                  <span className="truncate">
                    {countryName(c.key, language, t("tab.unknownCountry"))}
                  </span>
                  <span className="tabular-nums text-muted-foreground">
                    {n(c.count)}
                  </span>
                </div>
                <div className="h-1 bg-muted">
                  <div
                    className="h-1 bg-destructive"
                    style={{ width: `${Math.max(4, (c.count / max) * 100)}%` }}
                  />
                </div>
              </li>
            ))}
            {top.length === 0 && (
              <li className="text-muted-foreground">{t("dashboard.quiet")}</li>
            )}
          </ul>
          <Button
            size="xs"
            variant="outline"
            className="mt-auto self-start"
            onClick={open}
          >
            <ArrowUpRight className="size-3.5" />
            {t("dashboard.open")}
          </Button>
        </div>
      </div>
    );
  };
}
