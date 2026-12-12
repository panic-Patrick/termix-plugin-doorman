/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { ShieldBan, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import {
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Badge,
  Button,
  LoadingState,
  NoticePanel,
} from "@termix-ssh/plugin-sdk/ui";
import type { Range, TargetedRow } from "../shared/types";
import {
  ago,
  clockTime,
  countryName,
  detailText,
  formatNumber,
} from "./format";

const REFRESH_MS = 60_000;

/**
 * Addresses that tried more than one service of the same hosts: SSH and
 * the web server, mail and a web app. Scanners that sweep the internet
 * rarely do that; known ones are left out.
 */
export function TargetedView({
  app,
  range,
  hostFilter,
  isVisible,
  hostName,
  canBan,
  busyIp,
  targetCount,
  onBan,
  onOpenIp,
  onCount,
}: {
  app: TermixApp;
  range: Range;
  hostFilter: string;
  isVisible: boolean;
  hostName: (id: number) => string;
  canBan: boolean;
  busyIp: string | null;
  targetCount: number;
  onBan: (ip: string, unban: boolean, only?: number[]) => Promise<void>;
  onOpenIp: (ip: string) => void;
  /** Tells the list how many there are, for its tab. */
  onCount?: (n: number) => void;
}) {
  const { t, language } = useTranslation();
  const [rows, setRows] = useState<TargetedRow[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    if (!isVisible) return;
    let live = true;
    const load = async () => {
      const params = new URLSearchParams({ range });
      if (hostFilter !== "all") params.set("hostId", hostFilter);
      try {
        const { data } = await app.api.get<{ rows: TargetedRow[] }>(
          `/targeted?${params.toString()}`,
        );
        if (!live) return;
        if (!Array.isArray(data?.rows)) throw new Error("Not a list");
        setRows(data.rows);
        onCount?.(data.rows.length);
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
  }, [isVisible, range, hostFilter, reload]);

  const head =
    "sticky top-0 z-[1] bg-background px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";
  const cell = "px-3 py-2 align-top";
  const now = Date.now();

  if (failed && !rows)
    return <NoticePanel tone="destructive" title={t("tab.list.loadFailed")} />;
  if (!rows) return <LoadingState />;
  return (
    <div className="flex flex-col">
      <p className="px-3 pt-3 text-xs text-muted-foreground">
        {t("targeted.intro")}
      </p>
      {rows.length === 0 ? (
        <p className="p-4 text-sm text-muted-foreground">
          {t("targeted.none")}
        </p>
      ) : (
        <table className="mt-2 w-full min-w-[860px] border-collapse text-xs">
          <thead>
            <tr className="border-b border-border">
              <th className={head}>{t("tab.list.columns.address")}</th>
              <th className={head}>{t("targeted.services")}</th>
              <th className={`${head} text-right`}>
                {t("tab.list.columns.attempts")}
              </th>
              <th className={head}>{t("tab.list.columns.tried")}</th>
              <th className={head}>{t("tab.list.columns.hosts")}</th>
              <th className={head}>{t("tab.list.columns.last")}</th>
              <th className={`${head} text-right`}>
                {t("tab.list.columns.status")}
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const blocked =
                r.bannedOn.length > 0 && r.bannedOn.length >= targetCount;
              const tried = r.details.map((d) => detailText(d.detail));
              const hosts = r.hosts.map((h) => hostName(h.hostId));
              return (
                <tr
                  key={r.ip}
                  className="border-b border-border hover:bg-muted/30"
                >
                  <td className={cell}>
                    <button
                      type="button"
                      className="font-mono text-sm hover:underline"
                      title={t("ip.open")}
                      onClick={() => onOpenIp(r.ip)}
                    >
                      {r.ip}
                    </button>
                    <div className="text-muted-foreground">
                      {r.country ?? "??"} ·{" "}
                      {countryName(
                        r.country,
                        language,
                        t("tab.unknownCountry"),
                      )}
                    </div>
                    {r.provider && (
                      <div
                        className="max-w-[220px] truncate text-muted-foreground"
                        title={`AS${r.provider.asn} ${r.provider.name}`}
                      >
                        AS{r.provider.asn} · {r.provider.name}
                      </div>
                    )}
                  </td>
                  <td className={cell}>
                    <div className="flex flex-wrap gap-1">
                      {r.groups.map((g) => (
                        <Badge key={g} variant="destructive">
                          {t(`targeted.groups.${g}`)}
                        </Badge>
                      ))}
                    </div>
                  </td>
                  <td className={`${cell} text-right tabular-nums`}>
                    {formatNumber(r.count, language)}
                  </td>
                  <td
                    className={`${cell} max-w-[260px] truncate font-mono`}
                    title={tried.join(", ")}
                  >
                    {tried.join(", ") || "–"}
                  </td>
                  <td
                    className={`${cell} max-w-[180px] truncate`}
                    title={hosts.join(", ")}
                  >
                    {hosts.slice(0, 2).join(", ")}
                    {hosts.length > 2
                      ? ` ${t("tab.list.moreHosts", { count: hosts.length - 2 })}`
                      : ""}
                  </td>
                  <td className={`${cell} whitespace-nowrap`}>
                    <div>{ago(r.lastAt, now, t)}</div>
                    <div className="text-muted-foreground">
                      {t("tab.list.firstSeen", {
                        time: clockTime(r.firstAt, language, true),
                      })}
                    </div>
                  </td>
                  <td className={`${cell} text-right`}>
                    <div className="flex items-center justify-end gap-2">
                      {r.bannedOn.length > 0 && (
                        <Badge variant="destructive">
                          {blocked
                            ? t("tab.banned")
                            : t("tab.list.bannedOn", {
                                count: r.bannedOn.length,
                                total: targetCount,
                              })}
                        </Badge>
                      )}
                      {canBan &&
                        (blocked ? (
                          <Button
                            size="xs"
                            variant="ghost"
                            disabled={busyIp === r.ip}
                            onClick={async () => {
                              await onBan(r.ip, true, r.bannedOn);
                              setReload((n) => n + 1);
                            }}
                          >
                            <ShieldCheck className="size-3.5" />
                            {t("tab.unban")}
                          </Button>
                        ) : (
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={busyIp === r.ip}
                            onClick={async () => {
                              await onBan(r.ip, false);
                              setReload((n) => n + 1);
                            }}
                          >
                            <ShieldBan className="size-3.5" />
                            {t("tab.ban")}
                          </Button>
                        ))}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}
