/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  useToast,
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import { Badge, Button, useConfirm } from "@termix-ssh/plugin-sdk/ui";
import {
  ipSortKey,
  type ExternalBan,
  type ExternalState,
  type SortDir,
} from "../shared/types";
import { compareBy, SortTh, useSort } from "./sorting";

type ExtSort = "address" | "host" | "by" | "ends";
const EXT_SORTS: readonly ExtSort[] = ["address", "host", "by", "ends"];
const EXT_FIRST: Record<ExtSort, SortDir> = {
  address: "asc",
  host: "asc",
  by: "asc",
  ends: "asc",
};
import { countryName } from "./format";

export interface ExternalData {
  hosts: ExternalState[];
  bans: ExternalBan[];
}

/** fail2ban and CrowdSec bans, as last read, for the hosts in view. */
export function useExternal(
  app: TermixApp,
  isVisible: boolean,
  hostFilter: string,
  reload: unknown,
) {
  const [data, setData] = useState<ExternalData | null>(null);
  const load = useCallback(async () => {
    const q = hostFilter === "all" ? "" : `?hostId=${hostFilter}`;
    try {
      const { data: d } = await app.api.get<ExternalData>(`/external${q}`);
      setData({
        hosts: Array.isArray(d?.hosts) ? d.hosts : [],
        bans: Array.isArray(d?.bans) ? d.bans : [],
      });
    } catch {
      setData({ hosts: [], bans: [] });
    }
  }, [app, hostFilter]);
  useEffect(() => {
    if (isVisible) void load();
  }, [isVisible, load, reload]);
  return { data, load };
}

/**
 * The Blocked part's second list: what fail2ban and CrowdSec hold on the
 * hosts, with a button to lift a ban there.
 */
export function ExternalBans({
  app,
  data,
  onChanged,
  canBan,
  hostName,
  query,
  onOpenIp,
}: {
  app: TermixApp;
  data: ExternalData | null;
  onChanged: () => Promise<void>;
  canBan: boolean;
  hostName: (id: number) => string;
  query: string;
  onOpenIp: (ip: string) => void;
}) {
  const { t, language } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState<string | null>(null);
  const { sort, toggle } = useSort<ExtSort>(
    "doorman.sort.external",
    EXT_SORTS,
    EXT_FIRST,
    "address",
  );
  if (!data) return null;
  const running = data.hosts.filter(
    (h) => h.fail2ban === "active" || h.crowdsec === "active",
  );
  if (!running.length) return null;
  const q = query.trim().toLowerCase();
  const bans = compareBy(
    data.bans.filter(
      (b) =>
        !q ||
        b.ip.toLowerCase().includes(q) ||
        (b.country ?? "").toLowerCase() === q,
    ),
    (b) =>
      sort.key === "address"
        ? ipSortKey(b.ip)
        : sort.key === "host"
          ? hostName(b.hostId)
          : sort.key === "by"
            ? `${b.via} ${b.reason}`
            : b.until,
    sort.dir,
  );
  const needsRoot = data.hosts.filter((h) => h.needsRoot);
  const head =
    "border-b border-border px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";
  const cell = "px-3 py-2 align-top";

  const lift = async (b: ExternalBan) => {
    const ok = await confirm({
      title: t("external.liftTitle", { ip: b.ip, host: hostName(b.hostId) }),
      description: t(`external.liftText.${b.via}`),
      confirmLabel: t("tab.unban"),
    });
    if (!ok) return;
    const key = `${b.hostId}|${b.via}|${b.ip}`;
    setBusy(key);
    try {
      await app.api.post("/unban-external", {
        hostId: b.hostId,
        ip: b.ip,
        via: b.via,
        ...(b.via === "fail2ban" ? { jail: b.reason } : {}),
      });
      toast.success(t("external.lifted", { ip: b.ip }));
      await onChanged();
    } catch (error) {
      toast.error((error as Error)?.message || t("external.liftFailed"));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="border-t border-border">
      <div className="flex flex-wrap items-baseline gap-2 px-3 pb-1 pt-4">
        <h3 className="text-sm font-semibold">{t("external.title")}</h3>
        <span className="text-xs text-muted-foreground">
          {running
            .map(
              (h) =>
                [
                  h.fail2ban === "active" ? "fail2ban" : null,
                  h.crowdsec === "active" ? "CrowdSec" : null,
                ]
                  .filter(Boolean)
                  .join(" + ") + ` · ${h.name}`,
            )
            .join(", ")}
        </span>
      </div>
      {needsRoot.length > 0 && (
        <p className="px-3 pb-2 text-xs text-muted-foreground">
          {t("external.needsRoot", {
            hosts: needsRoot.map((h) => h.name).join(", "),
          })}
        </p>
      )}
      {bans.length === 0 ? (
        <p className="px-3 pb-4 text-xs text-muted-foreground">
          {t("external.none")}
        </p>
      ) : (
        <table className="w-full min-w-[720px] border-collapse text-xs">
          <thead>
            <tr>
              <SortTh
                className={head}
                label={t("tab.list.columns.address")}
                sortKey="address"
                sort={sort}
                onSort={toggle}
              />
              <SortTh
                className={head}
                label={t("tab.list.columns.host")}
                sortKey="host"
                sort={sort}
                onSort={toggle}
              />
              <SortTh
                className={head}
                label={t("external.by")}
                sortKey="by"
                sort={sort}
                onSort={toggle}
              />
              <SortTh
                className={head}
                label={t("external.ends")}
                sortKey="ends"
                sort={sort}
                onSort={toggle}
              />
              <th className={`${head} text-right`} />
            </tr>
          </thead>
          <tbody>
            {bans.slice(0, 500).map((b) => {
              const key = `${b.hostId}|${b.via}|${b.ip}`;
              return (
                <tr
                  key={key}
                  className="border-b border-border hover:bg-muted/30"
                >
                  <td className={cell}>
                    <button
                      type="button"
                      className="font-mono text-sm hover:underline"
                      onClick={() => onOpenIp(b.ip.split("/")[0]!)}
                    >
                      {b.ip}
                    </button>
                    <div className="text-muted-foreground">
                      {b.country ?? "??"} ·{" "}
                      {countryName(
                        b.country,
                        language,
                        t("tab.unknownCountry"),
                      )}
                    </div>
                  </td>
                  <td className={cell}>{hostName(b.hostId)}</td>
                  <td className={cell}>
                    <Badge variant="secondary">
                      {b.via === "fail2ban" ? "fail2ban" : "CrowdSec"}
                    </Badge>
                    <div className="mt-1 font-mono text-muted-foreground">
                      {b.reason}
                    </div>
                  </td>
                  <td
                    className={`${cell} whitespace-nowrap text-muted-foreground`}
                  >
                    {b.until
                      ? new Date(b.until).toLocaleString(language, {
                          dateStyle: "short",
                          timeStyle: "short",
                        })
                      : t("external.managed")}
                  </td>
                  <td className={`${cell} text-right`}>
                    {canBan && (
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={busy === key}
                        onClick={() => void lift(b)}
                      >
                        <ShieldCheck className="size-3.5" />
                        {t("tab.unban")}
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
