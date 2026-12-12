/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  Copy,
  Download,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Textarea,
  Input,
  LoadingState,
  NoticePanel,
  Segmented,
  ToolbarSelect,
} from "@termix-ssh/plugin-sdk/ui";
import {
  ATTACKER_SORTS,
  BAN_DURATIONS,
  CATEGORIES,
  CATEGORY_KINDS,
  type AttackerPage,
  type AttackerRow,
  type AttackerSort,
  type SortDir,
  ipSortKey,
  isTargeted,
  SORT_FIRST_DIR,
  type BanDuration,
  type Campaign,
  type Finding,
  type HostSecurity,
  type NetworkRow,
  type BanView,
  type Category,
  type Range,
} from "../shared/types";
import {
  ago,
  clockTime,
  countryName,
  detailText,
  formatNumber,
} from "./format";
import { ExternalBans, useExternal } from "./External";
import { compareBy, SortExtra, SortTh, useSort } from "./sorting";
import { GeoRules } from "./GeoRules";
import { ExposureBlock, SessionsBlock, UpdatesBlock } from "./Posture";
import { TargetedView } from "./Targeted";
import { HoneypotView } from "./Honeypot";

const PAGE = 50;

type NetSort = "network" | "addresses" | "attempts" | "countries" | "status";
const NET_SORTS: readonly NetSort[] = [
  "network",
  "addresses",
  "attempts",
  "countries",
  "status",
];
const NET_FIRST: Record<NetSort, SortDir> = {
  network: "asc",
  addresses: "desc",
  attempts: "desc",
  countries: "asc",
  status: "desc",
};
type BanSort = "address" | "host" | "method" | "since" | "ends";
const BAN_SORTS: readonly BanSort[] = [
  "address",
  "host",
  "method",
  "since",
  "ends",
];
const BAN_FIRST: Record<BanSort, SortDir> = {
  address: "asc",
  host: "asc",
  method: "asc",
  since: "desc",
  ends: "asc",
};

type Part =
  | "attackers"
  | "targeted"
  | "networks"
  | "campaigns"
  | "honeypot"
  | "security"
  | "countries"
  | "banned";

const DOT: Record<Finding["level"], string> = {
  high: "bg-destructive",
  medium: "bg-accent-brand",
  low: "bg-muted-foreground/60",
};

/** One host's hardening findings, attacked accounts and login countries. */
function SecurityCard({
  host,
  t,
  language,
  country,
}: {
  host: HostSecurity;
  t: T;
  language: string;
  country: (cc: string | null | undefined) => string;
}) {
  const head =
    "text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";
  return (
    <section className="flex flex-col gap-3 border border-border p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold">{host.name}</h3>
        <span className="text-[11px] text-muted-foreground">
          {host.checkedAt
            ? t(
                host.source === "sshd"
                  ? "tab.list.security.fromSshd"
                  : "tab.list.security.fromConfig",
                { time: ago(host.checkedAt, Date.now(), t) },
              )
            : ""}
          {host.fail2ban
            ? ` · ${t(`tab.list.security.fail2ban.${host.fail2ban}`)}`
            : ""}
          {host.crowdsec && host.crowdsec !== "none"
            ? ` · ${t(`tab.list.security.crowdsec.${host.crowdsec}`)}`
            : ""}
        </span>
      </div>
      {host.findings.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          {t("tab.list.security.allGood")}
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {host.findings.map((f) => (
            <li key={f.id} className="flex gap-2.5 text-xs">
              <span
                className={`mt-1 size-2 shrink-0 rounded-full ${DOT[f.level]}`}
                title={t(`tab.list.security.levels.${f.level}`)}
              />
              <span className="flex flex-col">
                <span className="font-medium">
                  {t(`tab.list.security.findings.${f.id}.title`, {
                    value: f.value,
                  })}
                </span>
                <span className="text-muted-foreground">
                  {t(`tab.list.security.findings.${f.id}.tip`)}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
      <ExposureBlock host={host} t={t} language={language} />
      <UpdatesBlock host={host} t={t} language={language} />
      <SessionsBlock host={host} t={t} language={language} country={country} />
      <div className="flex flex-col gap-1">
        <span className={head}>{t("tab.list.security.targeted")}</span>
        {host.targeted.length === 0 ? (
          <span className="text-xs text-muted-foreground">
            {t("tab.list.security.noTargeted")}
          </span>
        ) : (
          host.targeted.map((u) => (
            <span key={u.user} className="text-xs">
              <span className="font-mono font-medium text-destructive">
                {u.user}
              </span>{" "}
              <span className="text-muted-foreground">
                {t("tab.list.security.targetedRow", {
                  count: formatNumber(u.count, language),
                  addresses: formatNumber(u.addresses, language),
                })}
              </span>
            </span>
          ))
        )}
      </div>
      {host.access && (
        <div className="flex flex-col gap-1">
          <span className={head}>{t("tab.list.security.access")}</span>
          <span className="text-xs">
            {host.access.keys.length
              ? host.access.keys
                  .map((k) =>
                    t("tab.list.security.keys", {
                      user: k.user,
                      count: k.count,
                    }),
                  )
                  .join(" · ")
              : t("tab.list.security.noKeys")}
          </span>
          <span className="text-xs text-muted-foreground">
            {t("tab.list.security.sudo")}:{" "}
            {host.access.sudo.length
              ? host.access.sudo.map((x) => x.split(":")[1]).join(", ")
              : "–"}
            {host.access.uid0.length > 1 && (
              <span className="font-medium text-destructive">
                {" · "}
                {t("tab.list.security.uid0", {
                  users: host.access.uid0.join(", "),
                })}
              </span>
            )}
          </span>
          {!host.access.allKeys && (
            <span className="text-xs text-muted-foreground">
              {t("tab.list.security.ownKeysOnly")}
            </span>
          )}
        </div>
      )}
      <div className="flex flex-col gap-1">
        <span className={head}>{t("tab.list.security.changes")}</span>
        {host.changes.length === 0 ? (
          <span className="text-xs text-muted-foreground">
            {t("tab.list.security.noChanges")}
          </span>
        ) : (
          <ul className="flex flex-col gap-0.5">
            {host.changes.slice(0, 10).map((c, i) => (
              <li key={`${c.at}${i}`} className="flex gap-2 text-xs">
                <span className="shrink-0 tabular-nums text-muted-foreground">
                  {clockTime(c.at, language, true)}
                </span>
                <span
                  className={
                    c.kind.endsWith("-added") || c.kind === "sudoers-changed"
                      ? "text-destructive"
                      : ""
                  }
                >
                  {t(`tab.list.security.change.${c.kind}`, {
                    user: c.user,
                    detail: c.detail,
                  })}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="flex flex-col gap-1">
        <span className={head}>{t("tab.list.security.loginCountries")}</span>
        <span className="text-xs text-muted-foreground">
          {host.loginCountries.length
            ? host.loginCountries
                .map((cc) => `${cc} ${country(cc)}`)
                .join(" · ")
            : t("tab.list.security.noLogins")}
        </span>
      </div>
    </section>
  );
}

/** "3 h", "2 days": how long until something happens. */
function span(ms: number, t: T): string {
  const minutes = Math.max(1, Math.round(ms / 60_000));
  if (minutes < 60) return t("tab.list.span.m", { n: minutes });
  const hours = Math.round(minutes / 60);
  if (hours < 48) return t("tab.list.span.h", { n: hours });
  return t("tab.list.span.d", { n: Math.round(hours / 24) });
}
const REFRESH_MS = 30_000;

type T = (key: string, options?: Record<string, unknown>) => string;

/** "SSH 12 · Web 3": attempts by source, most first. */
export function kindSummary(
  kinds: AttackerRow["kinds"],
  t: T,
  format: (n: number) => string = String,
): string {
  const counts = new Map(kinds.map((k) => [k.key, k.count]));
  return CATEGORIES.filter((c): c is Exclude<Category, "all"> => c !== "all")
    .map((c) => ({
      c,
      n: CATEGORY_KINDS[c].reduce((sum, k) => sum + (counts.get(k) ?? 0), 0),
    }))
    .filter((x) => x.n > 0)
    .sort((a, b) => b.n - a.n)
    .map((x) => `${t(`tab.categories.${x.c}`)} ${format(x.n)}`)
    .join(" · ");
}

/** Whether a block is still in place on its host, from the last check. */
function BanCheckCell({ ban, t }: { ban: BanView; t: T }) {
  const c = ban.check;
  const now = Date.now();
  if (!c) {
    return (
      <span className="text-muted-foreground">{t("tab.list.check.none")}</span>
    );
  }
  const time = ago(c.at, now, t);
  const line =
    c.result === "ok" ? (
      <span>{t("tab.list.check.ok", { time })}</span>
    ) : c.result === "restored" ? (
      <span className="font-medium text-accent-brand">
        {t("tab.list.check.restored", {
          time,
          method: t(`tab.list.methods.${c.method ?? "unknown"}`, {
            defaultValue: c.method ?? "",
          }),
        })}
      </span>
    ) : c.result === "skipped" ? (
      <span className="text-muted-foreground">
        {t("tab.list.check.skipped")}
      </span>
    ) : (
      <span className="text-destructive" title={c.error}>
        {t("tab.list.check.failed", { time })}
      </span>
    );
  return (
    <div className="flex flex-col">
      {line}
      {c.result !== "restored" && c.restoredAt && (
        <span className="text-muted-foreground">
          {t("tab.list.check.restoredBefore", {
            time: ago(c.restoredAt, now, t),
          })}
        </span>
      )}
      {c.result === "failed" && c.error && (
        <span
          className="max-w-[280px] truncate text-muted-foreground"
          title={c.error}
        >
          {c.error}
        </span>
      )}
    </div>
  );
}

/**
 * The attacker list: every address of the time range in a table, with what
 * it tried, where and whether it is blocked, and the blocks themselves.
 */
export function AttackersView({
  app,
  range,
  category,
  hostFilter,
  isVisible,
  hostName,
  bans,
  canBan,
  busyIp,
  targetCount,
  onBan,
  onBanMany,
  banDuration,
  onBanDuration,
  onOpenIp,
  topCountries,
  onCollect,
  collecting,
  hideNoise,
}: {
  app: TermixApp;
  range: Range;
  category: Category;
  hostFilter: string;
  isVisible: boolean;
  hostName: (id: number) => string;
  /** The blocks on the hosts in view, from the summary. */
  bans: BanView[];
  canBan: boolean;
  busyIp: string | null;
  /** How many hosts a block applies to with the current host filter. */
  targetCount: number;
  /** Blocks or unblocks, after asking; resolves when done. */
  onBan: (ip: string, unban: boolean, only?: number[]) => Promise<void>;
  banDuration: BanDuration;
  onBanDuration: (d: BanDuration) => void;
  /** Blocks many addresses after one question. */
  onBanMany: (ips: string[]) => Promise<void>;
  /** Opens an address's detail page. */
  onOpenIp: (ip: string) => void;
  /** Where most attacks came from, for the country rules. */
  topCountries: string[];
  /** Reads the hosts in view now, like the toolbar's button; full asks for updates too. */
  onCollect: (full?: boolean) => Promise<void>;
  collecting: boolean;
  /** Leaves known scanners out. */
  hideNoise: boolean;
}) {
  const { t, language } = useTranslation();
  const [part, setPart] = useState<Part>("attackers");
  const [nets, setNets] = useState<NetworkRow[] | null>(null);
  const [security, setSecurity] = useState<HostSecurity[] | null>(null);
  const [campaigns, setCampaigns] = useState<Campaign[] | null>(null);
  const [targetedCount, setTargetedCount] = useState<number | undefined>();
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const { sort, toggle: sortBy } = useSort<AttackerSort>(
    "doorman.sort.attackers",
    ATTACKER_SORTS,
    SORT_FIRST_DIR,
    "attempts",
  );
  const netSort = useSort<NetSort>(
    "doorman.sort.networks",
    NET_SORTS,
    NET_FIRST,
    "addresses",
  );
  const banSort = useSort<BanSort>(
    "doorman.sort.bans",
    BAN_SORTS,
    BAN_FIRST,
    "since",
  );
  const [onlyBanned, setOnlyBanned] = useState(false);
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<AttackerPage | null>(null);
  const [failed, setFailed] = useState(false);
  const [reload, setReload] = useState(0);
  const [exported, setExported] = useState<{
    name: string;
    text: string;
  } | null>(null);
  const country = (cc: string | null | undefined) =>
    countryName(cc, language, t("tab.unknownCountry"));
  const external = useExternal(
    app,
    isVisible && (part === "attackers" || part === "banned"),
    hostFilter,
    reload,
  );
  /** fail2ban and CrowdSec bans by address, for the badges. */
  const externalBy = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const b of external.data?.bans ?? []) {
      const set = map.get(b.ip) ?? new Set<string>();
      set.add(b.via === "fail2ban" ? "fail2ban" : "CrowdSec");
      map.set(b.ip, set);
    }
    return map;
  }, [external.data]);

  // Searching waits for a pause in typing.
  useEffect(() => {
    const timer = setTimeout(() => setQuery(search.trim()), 300);
    return () => clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    setOffset(0);
  }, [
    range,
    category,
    hostFilter,
    query,
    sort.key,
    sort.dir,
    onlyBanned,
    hideNoise,
  ]);

  useEffect(() => {
    if (!isVisible) return;
    let live = true;
    const load = async () => {
      const params = new URLSearchParams({
        range,
        sort: sort.key,
        dir: sort.dir,
        offset: String(offset),
        limit: String(PAGE),
      });
      if (category !== "all") params.set("category", category);
      if (hostFilter !== "all") params.set("hostId", hostFilter);
      if (query) params.set("q", query);
      if (onlyBanned) params.set("banned", "1");
      if (hideNoise) params.set("noise", "hide");
      try {
        const { data } = await app.api.get<AttackerPage>(
          `/attackers?${params.toString()}`,
        );
        if (!live) return;
        if (!Array.isArray(data?.rows)) throw new Error("Not a list");
        setPage(data);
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
  }, [
    isVisible,
    range,
    category,
    hostFilter,
    query,
    sort.key,
    sort.dir,
    onlyBanned,
    offset,
    reload,
    hideNoise,
  ]);

  useEffect(() => {
    if (!isVisible || part !== "networks") return;
    let live = true;
    const params = new URLSearchParams({ range });
    if (category !== "all") params.set("category", category);
    if (hostFilter !== "all") params.set("hostId", hostFilter);
    app.api
      .get<{ rows: NetworkRow[] }>(`/networks?${params.toString()}`)
      .then(({ data }) => {
        if (live && Array.isArray(data?.rows)) setNets(data.rows);
      })
      .catch(() => {
        if (live) setNets([]);
      });
    return () => {
      live = false;
    };
  }, [isVisible, part, range, category, hostFilter, reload]);

  useEffect(() => {
    if (!isVisible || part !== "security") return;
    let live = true;
    const params = new URLSearchParams({ range });
    if (hostFilter !== "all") params.set("hostId", hostFilter);
    app.api
      .get<{ hosts: HostSecurity[] }>(`/security?${params.toString()}`)
      .then(({ data }) => {
        if (live && Array.isArray(data?.hosts)) setSecurity(data.hosts);
      })
      .catch(() => {
        if (live) setSecurity([]);
      });
    return () => {
      live = false;
    };
  }, [isVisible, part, range, hostFilter, reload]);

  useEffect(() => {
    if (!isVisible || part !== "campaigns") return;
    let live = true;
    const params = new URLSearchParams({ range });
    if (category !== "all") params.set("category", category);
    if (hostFilter !== "all") params.set("hostId", hostFilter);
    app.api
      .get<{ campaigns: Campaign[] }>(`/campaigns?${params.toString()}`)
      .then(({ data }) => {
        if (live && Array.isArray(data?.campaigns))
          setCampaigns(data.campaigns);
      })
      .catch(() => {
        if (live) setCampaigns([]);
      });
    return () => {
      live = false;
    };
  }, [isVisible, part, range, category, hostFilter, reload]);

  const act = async (ip: string, unban: boolean, only?: number[]) => {
    await onBan(ip, unban, only);
    setReload((n) => n + 1);
  };

  const shownBans = useMemo(() => {
    const q = query.toLowerCase();
    const found = bans.filter(
      (b) =>
        !q ||
        b.ip.toLowerCase().includes(q) ||
        (b.country ?? "").toLowerCase() === q,
    );
    const { key, dir } = banSort.sort;
    return compareBy(
      found,
      (b) =>
        key === "address"
          ? ipSortKey(b.ip)
          : key === "host"
            ? hostName(b.hostId)
            : key === "method"
              ? b.method
              : key === "ends"
                ? (b.expiresAt ?? Number.MAX_SAFE_INTEGER)
                : b.createdAt,
      dir,
    );
  }, [bans, query, banSort.sort, hostName]);
  const sortedNets = useMemo(() => {
    if (!nets) return null;
    const { key, dir } = netSort.sort;
    return compareBy(
      nets,
      (n) =>
        key === "network"
          ? ipSortKey(n.net)
          : key === "attempts"
            ? n.count
            : key === "countries"
              ? (n.countries[0]?.key ?? null)
              : key === "status"
                ? n.bannedOn.length
                : n.addresses,
      dir,
    );
  }, [nets, netSort.sort]);

  /**
   * Saves an export. Older Termix cores cannot download from a route, so
   * there the file opens in a box to copy from.
   */
  const download = async (
    file: "attackers.csv" | "blocklist.txt",
    what?: string,
  ) => {
    const params = new URLSearchParams({ range });
    if (category !== "all") params.set("category", category);
    if (hostFilter !== "all") params.set("hostId", hostFilter);
    if (what) params.set("what", what);
    const path = `/export/${file}?${params.toString()}`;
    const name = `doorman-${what ?? (file === "attackers.csv" ? "attackers" : "blocklist")}.${file.split(".")[1]}`;
    if (typeof app.downloadFromApi === "function") {
      try {
        await app.downloadFromApi(path, { fileName: name });
        return;
      } catch {
        // Falls through to the box below.
      }
    }
    try {
      const { data } = await app.api.get<string>(path, {
        responseType: "text",
        transformResponse: [(x: unknown) => x],
      });
      setExported({
        name,
        text: String(data ?? "").replace(/^\uFEFF/, ""),
      });
    } catch {
      setExported({ name, text: t("tab.list.export.failed") });
    }
  };

  const now = page?.now ?? Date.now();
  const head =
    "sticky top-0 z-[1] bg-background px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";
  const cell = "px-3 py-2 align-top";

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-border px-3 py-2">
        <Segmented<Part>
          value={part}
          onChange={setPart}
          options={[
            {
              value: "attackers",
              label: t("tab.list.attackers"),
              count: page?.total,
            },
            {
              value: "targeted",
              label: t("targeted.label"),
              count: targetedCount || undefined,
            },
            {
              value: "networks",
              label: t("tab.list.networks"),
              count: nets?.length,
            },
            {
              value: "campaigns",
              label: t("tab.list.campaigns.label"),
              count: campaigns?.length,
            },
            {
              value: "honeypot",
              label: t("honeypot.label"),
            },
            {
              value: "security",
              label: t("tab.list.security.label"),
              count: security
                ? security.reduce(
                    (n, h) =>
                      n + h.findings.filter((f) => f.level === "high").length,
                    0,
                  ) || undefined
                : undefined,
            },
            {
              value: "countries",
              label: t("geo.label"),
            },
            {
              value: "banned",
              label: t("tab.list.banned"),
              count:
                bans.length + (external.data?.bans.length ?? 0) || undefined,
            },
          ]}
        />
        {part !== "security" &&
          part !== "countries" &&
          part !== "targeted" &&
          part !== "honeypot" && (
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("tab.list.search")}
              aria-label={t("tab.list.search")}
              className="h-8 w-56 font-mono text-xs"
            />
          )}
        {part === "attackers" && (
          <>
            <label className="flex cursor-pointer items-center gap-2 text-xs">
              <Checkbox
                checked={onlyBanned}
                onCheckedChange={(v) => setOnlyBanned(v === true)}
              />
              {t("tab.list.onlyBanned")}
            </label>
          </>
        )}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="sm" variant="outline" className="ml-auto">
              <Download className="size-3.5" />
              {t("tab.list.export.label")}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="min-w-[260px]">
            <DropdownMenuItem onSelect={() => void download("attackers.csv")}>
              {t("tab.list.export.csv")}
            </DropdownMenuItem>
            <DropdownMenuItem
              onSelect={() => void download("blocklist.txt", "attackers")}
            >
              {t("tab.list.export.addresses")}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => void download("blocklist.txt")}>
              {t("tab.list.export.blocks")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        {canBan && part !== "banned" && (
          <ToolbarSelect<BanDuration>
            label={t("tab.list.duration")}
            value={banDuration}
            onChange={onBanDuration}
            options={BAN_DURATIONS.map((d) => ({
              value: d,
              label: t(`tab.durations.${d}`),
            }))}
          />
        )}
      </div>

      <Dialog
        open={exported !== null}
        onOpenChange={(o) => !o && setExported(null)}
      >
        <DialogContent className="max-w-2xl content-start">
          <DialogHeader>
            <DialogTitle>{exported?.name}</DialogTitle>
            <DialogDescription>
              {t("tab.list.export.copyHint")}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            readOnly
            value={exported?.text ?? ""}
            className="h-72 font-mono text-xs"
            onFocus={(e) => e.currentTarget.select()}
          />
          <DialogFooter>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                void navigator.clipboard
                  ?.writeText(exported?.text ?? "")
                  .catch(() => undefined);
              }}
            >
              <Copy className="size-3.5" />
              {t("tab.list.export.copy")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <div className="min-h-0 flex-1 overflow-auto">
        {part === "attackers" ? (
          failed && !page ? (
            <NoticePanel tone="destructive" title={t("tab.list.loadFailed")} />
          ) : !page ? (
            <LoadingState />
          ) : page.rows.length === 0 ? (
            <p className="p-4 text-sm text-muted-foreground">
              {query || onlyBanned
                ? t("tab.list.noMatch")
                : t("tab.noAttempts")}
            </p>
          ) : (
            <table className="w-full min-w-[920px] border-collapse text-xs">
              <thead>
                <tr className="border-b border-border">
                  <SortTh
                    className={head}
                    label={t("tab.list.columns.address")}
                    sortKey="address"
                    sort={sort}
                    onSort={sortBy}
                  >
                    <SortExtra
                      label={t("tab.list.columns.country")}
                      sortKey="country"
                      sort={sort}
                      onSort={sortBy}
                    />
                  </SortTh>
                  <SortTh
                    className={`${head} text-right`}
                    right
                    label={t("tab.list.columns.attempts")}
                    sortKey="attempts"
                    sort={sort}
                    onSort={sortBy}
                  />
                  <th className={head}>{t("tab.list.columns.kinds")}</th>
                  <th className={head}>{t("tab.list.columns.tried")}</th>
                  <SortTh
                    className={head}
                    label={t("tab.list.columns.hosts")}
                    sortKey="hosts"
                    sort={sort}
                    onSort={sortBy}
                  />
                  <SortTh
                    className={head}
                    label={t("tab.list.columns.last")}
                    sortKey="last"
                    sort={sort}
                    onSort={sortBy}
                  >
                    <SortExtra
                      label={t("tab.list.columns.first")}
                      sortKey="first"
                      sort={sort}
                      onSort={sortBy}
                    />
                  </SortTh>
                  <th className={`${head} text-right`}>
                    {t("tab.list.columns.status")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.rows.map((r) => {
                  const blockedEverywhere =
                    r.bannedOn.length > 0 && r.bannedOn.length >= targetCount;
                  const tried = r.details
                    .map((d) => detailText(d.detail))
                    .join(", ");
                  const hostNames = r.hosts.map((h) => hostName(h.hostId));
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
                          {r.country ?? "??"} · {country(r.country)}
                        </div>
                        {r.provider && (
                          <div
                            className="max-w-[220px] truncate text-muted-foreground"
                            title={`AS${r.provider.asn} ${r.provider.name}`}
                          >
                            AS{r.provider.asn} · {r.provider.name}
                          </div>
                        )}
                        {(r.scanner ||
                          isTargeted(
                            r.kinds.map((k) => k.key),
                            r.scanner,
                          )) && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {r.scanner ? (
                              <Badge
                                variant="secondary"
                                title={t("noise.scannerTip")}
                              >
                                {t("noise.scanner", { name: r.scanner })}
                              </Badge>
                            ) : (
                              <Badge
                                variant="destructive"
                                title={t("targeted.badgeTip")}
                              >
                                {t("targeted.badge")}
                              </Badge>
                            )}
                          </div>
                        )}
                      </td>
                      <td className={`${cell} text-right tabular-nums`}>
                        {formatNumber(r.count, language)}
                      </td>
                      <td className={cell}>
                        {kindSummary(r.kinds, t, (n) =>
                          formatNumber(n, language),
                        )}
                      </td>
                      <td
                        className={`${cell} max-w-[260px] truncate font-mono`}
                        title={tried}
                      >
                        {tried || "–"}
                      </td>
                      <td
                        className={`${cell} max-w-[200px] truncate`}
                        title={hostNames.join(", ")}
                      >
                        {hostNames.slice(0, 2).join(", ")}
                        {hostNames.length > 2
                          ? ` ${t("tab.list.moreHosts", { count: hostNames.length - 2 })}`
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
                          {[...(externalBy.get(r.ip) ?? [])].map((via) => (
                            <Badge key={via} variant="secondary">
                              {via}
                            </Badge>
                          ))}
                          {r.bannedOn.length > 0 && (
                            <Badge variant="destructive">
                              {blockedEverywhere
                                ? t("tab.banned")
                                : t("tab.list.bannedOn", {
                                    count: r.bannedOn.length,
                                    total: targetCount,
                                  })}
                            </Badge>
                          )}
                          {canBan &&
                            (blockedEverywhere ? (
                              <Button
                                size="xs"
                                variant="ghost"
                                disabled={busyIp === r.ip}
                                onClick={() => void act(r.ip, true, r.bannedOn)}
                              >
                                <ShieldCheck className="size-3.5" />
                                {t("tab.unban")}
                              </Button>
                            ) : (
                              <Button
                                size="xs"
                                variant="outline"
                                disabled={busyIp === r.ip}
                                onClick={() => void act(r.ip, false)}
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
          )
        ) : part === "targeted" ? (
          <TargetedView
            app={app}
            range={range}
            hostFilter={hostFilter}
            isVisible={isVisible}
            hostName={hostName}
            canBan={canBan}
            busyIp={busyIp}
            targetCount={targetCount}
            onBan={onBan}
            onOpenIp={onOpenIp}
            onCount={setTargetedCount}
          />
        ) : part === "honeypot" ? (
          <HoneypotView
            app={app}
            range={range}
            hostFilter={hostFilter}
            isVisible={isVisible}
            hostName={hostName}
            onOpenIp={onOpenIp}
          />
        ) : part === "campaigns" ? (
          !campaigns ? (
            <LoadingState />
          ) : campaigns.length === 0 ? (
            <p className="p-4 text-sm text-muted-foreground">
              {t("tab.list.campaigns.none")}
            </p>
          ) : (
            <div className="flex flex-col gap-3 p-3">
              {campaigns.map((c) => (
                <section
                  key={c.id}
                  className="flex flex-col gap-2 border border-border p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold">
                      {t(`tab.list.campaigns.groups.${c.group}`)}
                      <span className="font-normal text-muted-foreground">
                        {" · "}
                        {t("tab.list.campaigns.summary", {
                          addresses: formatNumber(c.addresses, language),
                          count: formatNumber(c.count, language),
                          first: clockTime(c.firstAt, language, true),
                          last: ago(c.lastAt, Date.now(), t),
                        })}
                      </span>
                    </span>
                    {canBan && (
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={busyIp !== null}
                        onClick={async () => {
                          await onBanMany(c.ips.map((x) => x.ip));
                          setReload((n) => n + 1);
                        }}
                      >
                        <ShieldBan className="size-3.5" />
                        {t("tab.list.campaigns.banAll", {
                          count: c.ips.length,
                        })}
                      </Button>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {c.details.map((d) => (
                      <span
                        key={d}
                        className="border border-border px-1.5 py-0.5 font-mono"
                      >
                        {detailText(d)}
                      </span>
                    ))}
                  </div>
                  <div className="text-muted-foreground">
                    {c.countries
                      .slice(0, 6)
                      .map(
                        (x) =>
                          `${x.key === "--" ? "??" : x.key} ${formatNumber(x.count, language)}`,
                      )
                      .join(" · ")}
                  </div>
                  <div className="font-mono text-muted-foreground">
                    {c.ips
                      .slice(0, 12)
                      .map((x) => x.ip)
                      .join(", ")}
                    {c.ips.length > 12 ? ` +${c.addresses - 12}` : ""}
                  </div>
                </section>
              ))}
            </div>
          )
        ) : part === "security" ? (
          !security ? (
            <LoadingState />
          ) : (
            <div className="flex flex-col">
              <div className="flex flex-wrap items-center gap-3 px-3 pt-3 text-xs">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={collecting}
                  title={t("tab.list.security.checkNowTip")}
                  onClick={async () => {
                    await onCollect(true);
                    setReload((n) => n + 1);
                  }}
                >
                  <RefreshCw
                    className={`size-3.5 ${collecting ? "animate-spin" : ""}`}
                  />
                  {collecting
                    ? t("tab.list.security.checking")
                    : t("tab.list.security.checkNow")}
                </Button>
                <span className="text-muted-foreground">
                  {t("tab.list.security.checkNowTip")}
                </span>
              </div>
              <div className="grid gap-3 p-3 xl:grid-cols-2">
                {security.map((h) => (
                  <SecurityCard
                    key={h.hostId}
                    host={h}
                    t={t}
                    language={language}
                    country={country}
                  />
                ))}
              </div>
            </div>
          )
        ) : part === "networks" ? (
          !sortedNets ? (
            <LoadingState />
          ) : sortedNets.length === 0 ? (
            <p className="p-4 text-sm text-muted-foreground">
              {t("tab.list.noNetworks")}
            </p>
          ) : (
            <table className="w-full min-w-[920px] border-collapse text-xs">
              <thead>
                <tr className="border-b border-border">
                  <SortTh
                    className={head}
                    label={t("tab.list.columns.network")}
                    sortKey="network"
                    sort={netSort.sort}
                    onSort={netSort.toggle}
                  />
                  <SortTh
                    className={`${head} text-right`}
                    right
                    label={t("tab.list.columns.addresses")}
                    sortKey="addresses"
                    sort={netSort.sort}
                    onSort={netSort.toggle}
                  />
                  <SortTh
                    className={`${head} text-right`}
                    right
                    label={t("tab.list.columns.attempts")}
                    sortKey="attempts"
                    sort={netSort.sort}
                    onSort={netSort.toggle}
                  />
                  <SortTh
                    className={head}
                    label={t("tab.list.columns.countries")}
                    sortKey="countries"
                    sort={netSort.sort}
                    onSort={netSort.toggle}
                  />
                  <th className={head}>{t("tab.list.columns.busiest")}</th>
                  <SortTh
                    className={`${head} text-right`}
                    right
                    label={t("tab.list.columns.status")}
                    sortKey="status"
                    sort={netSort.sort}
                    onSort={netSort.toggle}
                  />
                </tr>
              </thead>
              <tbody>
                {sortedNets.map((n) => (
                  <tr
                    key={n.net}
                    className="border-b border-border hover:bg-muted/30"
                  >
                    <td className={cell}>
                      <div className="font-mono text-sm">{n.net}</div>
                      {n.provider && (
                        <div
                          className="max-w-[240px] truncate text-muted-foreground"
                          title={`AS${n.provider.asn} ${n.provider.name}`}
                        >
                          AS{n.provider.asn} · {n.provider.name}
                        </div>
                      )}
                    </td>
                    <td className={`${cell} text-right tabular-nums`}>
                      {formatNumber(n.addresses, language)}
                    </td>
                    <td className={`${cell} text-right tabular-nums`}>
                      {formatNumber(n.count, language)}
                    </td>
                    <td className={cell}>
                      {n.countries
                        .slice(0, 3)
                        .map(
                          (c) =>
                            `${c.key === "--" ? "??" : c.key} ${formatNumber(c.count, language)}`,
                        )
                        .join(" · ")}
                    </td>
                    <td className={`${cell} font-mono`}>
                      {n.top
                        .slice(0, 3)
                        .map((x) => x.ip)
                        .join(", ")}
                    </td>
                    <td className={`${cell} text-right`}>
                      <div className="flex items-center justify-end gap-2">
                        {n.bannedOn.length > 0 && (
                          <Badge variant="destructive">
                            {n.bannedOn.length >= targetCount
                              ? t("tab.banned")
                              : t("tab.list.bannedOn", {
                                  count: n.bannedOn.length,
                                  total: targetCount,
                                })}
                          </Badge>
                        )}
                        {canBan &&
                          (n.bannedOn.length > 0 &&
                          n.bannedOn.length >= targetCount ? (
                            <Button
                              size="xs"
                              variant="ghost"
                              disabled={busyIp === n.net}
                              onClick={() => void act(n.net, true, n.bannedOn)}
                            >
                              <ShieldCheck className="size-3.5" />
                              {t("tab.unban")}
                            </Button>
                          ) : (
                            <Button
                              size="xs"
                              variant="outline"
                              disabled={busyIp === n.net}
                              onClick={() => void act(n.net, false)}
                            >
                              <ShieldBan className="size-3.5" />
                              {t("tab.list.banNetwork")}
                            </Button>
                          ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        ) : part === "countries" ? (
          <GeoRules
            app={app}
            isVisible={isVisible}
            hostFilter={hostFilter}
            topCountries={topCountries}
          />
        ) : (
          <>
            {shownBans.length === 0 ? (
              <p className="p-4 text-sm text-muted-foreground">
                {query ? t("tab.list.noMatch") : t("tab.list.noBans")}
              </p>
            ) : (
              <table className="w-full min-w-[720px] border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border">
                    <SortTh
                      className={head}
                      label={t("tab.list.columns.address")}
                      sortKey="address"
                      sort={banSort.sort}
                      onSort={banSort.toggle}
                    />
                    <SortTh
                      className={head}
                      label={t("tab.list.columns.host")}
                      sortKey="host"
                      sort={banSort.sort}
                      onSort={banSort.toggle}
                    />
                    <SortTh
                      className={head}
                      label={t("tab.list.columns.method")}
                      sortKey="method"
                      sort={banSort.sort}
                      onSort={banSort.toggle}
                    />
                    <SortTh
                      className={head}
                      label={t("tab.list.columns.since")}
                      sortKey="since"
                      sort={banSort.sort}
                      onSort={banSort.toggle}
                    >
                      <SortExtra
                        label={t("tab.list.columns.ends")}
                        sortKey="ends"
                        sort={banSort.sort}
                        onSort={banSort.toggle}
                      />
                    </SortTh>
                    <th className={head}>{t("tab.list.columns.check")}</th>
                    <th className={`${head} text-right`} />
                  </tr>
                </thead>
                <tbody>
                  {shownBans.map((b) => (
                    <tr
                      key={b.id}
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
                          {b.country ?? "??"} · {country(b.country)}
                        </div>
                      </td>
                      <td className={cell}>{hostName(b.hostId)}</td>
                      <td className={`${cell} font-mono`}>
                        <div>
                          {t(`tab.list.methods.${b.method}`, {
                            defaultValue: b.method,
                          })}
                        </div>
                        {b.reason === "auto" && (
                          <Badge variant="secondary" className="mt-1 font-sans">
                            {t("tab.list.auto")}
                          </Badge>
                        )}
                      </td>
                      <td className={`${cell} whitespace-nowrap`}>
                        <div>{clockTime(b.createdAt, language, true)}</div>
                        <div className="text-muted-foreground">
                          {b.expiresAt
                            ? t("tab.list.expiresIn", {
                                time: span(b.expiresAt - Date.now(), t),
                              })
                            : t("tab.list.noExpiry")}
                        </div>
                      </td>
                      <td className={cell}>
                        <BanCheckCell ban={b} t={t} />
                      </td>
                      <td className={`${cell} text-right`}>
                        {canBan && (
                          <Button
                            size="xs"
                            variant="ghost"
                            disabled={busyIp === b.ip}
                            onClick={() => void act(b.ip, true, [b.hostId])}
                          >
                            <ShieldCheck className="size-3.5" />
                            {t("tab.unban")}
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <ExternalBans
              app={app}
              data={external.data}
              onChanged={external.load}
              canBan={canBan}
              hostName={hostName}
              query={query}
              onOpenIp={onOpenIp}
            />
          </>
        )}
      </div>

      {part === "attackers" && page && page.total > page.limit && (
        <div className="flex items-center justify-end gap-2 border-t border-border px-3 py-2 text-xs">
          <span className="tabular-nums text-muted-foreground">
            {t("tab.list.range", {
              from: formatNumber(page.offset + 1, language),
              to: formatNumber(
                Math.min(page.total, page.offset + page.rows.length),
                language,
              ),
              total: formatNumber(page.total, language),
            })}
          </span>
          <Button
            size="xs"
            variant="outline"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - PAGE))}
          >
            {t("tab.list.prev")}
          </Button>
          <Button
            size="xs"
            variant="outline"
            disabled={page.offset + page.rows.length >= page.total}
            onClick={() => setOffset(offset + PAGE)}
          >
            {t("tab.list.next")}
          </Button>
        </div>
      )}
    </div>
  );
}
