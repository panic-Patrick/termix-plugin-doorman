/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  ExternalLink,
  ListPlus,
  Save,
  ShieldBan,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  useToast,
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  LoadingState,
  Textarea,
} from "@termix-ssh/plugin-sdk/ui";
import {
  NOTE_TAGS,
  TARGETED_MIN_GROUPS,
  type IpDetail,
  type NoteTag,
} from "../shared/types";
import {
  ago,
  clockTime,
  countryName,
  detailText,
  formatNumber,
} from "./format";

type T = (key: string, options?: Record<string, unknown>) => string;

/** Tags and their look. */
export const TAG_TONE: Record<NoteTag, string> = {
  pentest: "border-accent-brand/60 text-accent-brand",
  customer: "border-foreground/40 text-foreground",
  known: "border-border text-muted-foreground",
  dangerous: "border-destructive/70 text-destructive",
};

export function NoteTags({ tags, t }: { tags: readonly NoteTag[]; t: T }) {
  return (
    <>
      {tags.map((tag) => (
        <span
          key={tag}
          className={`border px-1.5 py-px text-[10px] uppercase tracking-wider ${TAG_TONE[tag]}`}
        >
          {t(`ip.tags.${tag}`)}
        </span>
      ))}
    </>
  );
}

/**
 * Pages that know more about an address. They open in the browser: Attack
 * Globe itself looks nothing up on the internet.
 */
export function lookupLinks(ip: string): Array<{ name: string; url: string }> {
  const a = encodeURIComponent(ip);
  return [
    { name: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${a}` },
    { name: "GreyNoise", url: `https://viz.greynoise.io/ip/${a}` },
    { name: "Shodan", url: `https://www.shodan.io/host/${a}` },
    { name: "Censys", url: `https://search.censys.io/hosts/${a}` },
    {
      name: "VirusTotal",
      url: `https://www.virustotal.com/gui/ip-address/${a}`,
    },
    { name: "RIPEstat", url: `https://stat.ripe.net/${a}` },
  ];
}

/** Small bars of attempts per day. */
function Days({
  days,
  language,
}: {
  days: IpDetail["days"];
  language: string;
}) {
  if (!days.length) return null;
  const max = Math.max(...days.map((d) => d.count), 1);
  return (
    <div className="flex h-12 items-end gap-px">
      {days.map((d) => (
        <div
          key={d.t}
          className="min-w-[3px] flex-1 bg-destructive/70"
          style={{ height: `${Math.max(4, (d.count / max) * 100)}%` }}
          title={`${new Date(d.t).toLocaleDateString(language)}: ${formatNumber(d.count, language)}`}
        />
      ))}
    </div>
  );
}

/**
 * Everything one address did: where, what, when, its blocks, and a note.
 * Opens from any address in the tab.
 */
export function IpDetailDialog({
  app,
  ip,
  onClose,
  onBan,
  onUnban,
  onChanged,
  kindLabel,
}: {
  app: TermixApp;
  ip: string | null;
  onClose: () => void;
  /** Blocks it on the hosts the tab looks at. */
  onBan: (ip: string) => Promise<void>;
  onUnban: (ip: string, hostIds: number[]) => Promise<void>;
  /** Something changed that the tab shows too. */
  onChanged: () => void;
  kindLabel: (kind: string) => string;
}) {
  const { t, language } = useTranslation();
  const toast = useToast();
  const [d, setD] = useState<IpDetail | null>(null);
  const [failed, setFailed] = useState(false);
  const [text, setText] = useState("");
  const [tags, setTags] = useState<NoteTag[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!ip) return;
    try {
      const { data } = await app.api.get<IpDetail>(
        `/ip?ip=${encodeURIComponent(ip)}`,
      );
      setD(data);
      setText(data.note?.text ?? "");
      setTags(data.note?.tags ?? []);
      setFailed(false);
    } catch {
      setFailed(true);
    }
  }, [app, ip]);

  useEffect(() => {
    setD(null);
    setFailed(false);
    void load();
  }, [load]);

  const n = (v: number) => formatNumber(v, language);
  const head =
    "text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";
  const country = (cc: string | null) =>
    cc
      ? `${cc} · ${countryName(cc, language, t("tab.unknownCountry"))}`
      : t("tab.unknownCountry");

  const saveNote = async () => {
    if (!d) return;
    setBusy(true);
    try {
      await app.api.post("/note", { ip: d.ip, text, tags });
      toast.success(t("ip.noteSaved"));
      await load();
      onChanged();
    } catch (error) {
      toast.error((error as Error)?.message || t("ip.noteFailed"));
    } finally {
      setBusy(false);
    }
  };

  const allow = async () => {
    if (!d) return;
    setBusy(true);
    try {
      await app.api.post("/allowlist", { ip: d.ip });
      toast.success(t("ip.allowed", { ip: d.ip }));
      await load();
    } catch (error) {
      toast.error((error as Error)?.message || t("ip.allowFailed"));
    } finally {
      setBusy(false);
    }
  };

  const blockedOn = d ? d.bans.filter((b) => b.ip === d.ip) : [];

  return (
    <Dialog open={ip !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-3xl content-start">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2 font-mono">
            {ip}
            {d?.note && <NoteTags tags={d.note.tags} t={t} />}
            {d?.allowlisted && (
              <Badge variant="secondary" className="font-sans">
                {t("ip.onAllowlist")}
              </Badge>
            )}
            {d?.scanner && (
              <Badge
                variant="secondary"
                className="font-sans"
                title={t("noise.scannerTip")}
              >
                {t("noise.scanner", { name: d.scanner })}
              </Badge>
            )}
            {d &&
              !d.scanner &&
              (d.groups ?? []).length >= TARGETED_MIN_GROUPS && (
                <Badge
                  variant="destructive"
                  className="font-sans"
                  title={t("targeted.badgeTip")}
                >
                  {t("targeted.badge")}
                </Badge>
              )}
          </DialogTitle>
          <DialogDescription>
            {d
              ? [
                  country(d.country),
                  d.provider
                    ? `AS${d.provider.asn} · ${d.provider.name}`
                    : null,
                  d.public ? null : t("ip.private"),
                ]
                  .filter(Boolean)
                  .join(" · ")
              : " "}
          </DialogDescription>
        </DialogHeader>

        {failed ? (
          <p className="text-sm text-muted-foreground">{t("ip.failed")}</p>
        ) : !d ? (
          <LoadingState />
        ) : (
          <div className="flex flex-col gap-4 text-xs">
            <div className="grid grid-cols-3 gap-3">
              <div className="flex flex-col">
                <span className="text-lg font-semibold tabular-nums text-destructive">
                  {n(d.total)}
                </span>
                <span className="text-muted-foreground">
                  {t("ip.attempts")}
                </span>
              </div>
              <div className="flex flex-col">
                <span className="text-sm tabular-nums">
                  {d.firstAt ? clockTime(d.firstAt, language, true) : "–"}
                </span>
                <span className="text-muted-foreground">
                  {t("ip.firstSeen")}
                </span>
              </div>
              <div className="flex flex-col">
                <span className="text-sm tabular-nums">
                  {d.lastAt ? ago(d.lastAt, Date.now(), t) : "–"}
                </span>
                <span className="text-muted-foreground">
                  {t("ip.lastSeen")}
                </span>
              </div>
            </div>

            <Days days={d.days} language={language} />

            {(d.groups ?? []).length > 0 && (
              <span className="text-muted-foreground">
                {t("ip.services", {
                  list: d.groups
                    .map((g) => t(`targeted.groups.${g}`))
                    .join(", "),
                })}
              </span>
            )}

            <div className="flex flex-wrap gap-2">
              {d.canBan && d.public && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={async () => {
                    await onBan(d.ip);
                    await load();
                  }}
                >
                  <ShieldBan className="size-3.5" />
                  {t("tab.ban")}
                </Button>
              )}
              {d.canBan && blockedOn.length > 0 && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={async () => {
                    await onUnban(
                      d.ip,
                      blockedOn.map((b) => b.hostId),
                    );
                    await load();
                  }}
                >
                  <ShieldCheck className="size-3.5" />
                  {t("tab.unban")}
                </Button>
              )}
              {d.canAllow && !d.allowlisted && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void allow()}
                >
                  <ListPlus className="size-3.5" />
                  {t("ip.allow")}
                </Button>
              )}
            </div>

            {d.public && (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="text-muted-foreground">{t("ip.lookup")}</span>
                {lookupLinks(d.ip).map((l) => (
                  <a
                    key={l.name}
                    href={l.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 hover:underline"
                  >
                    {l.name}
                    <ExternalLink className="size-3" />
                  </a>
                ))}
              </div>
            )}

            <div className="flex flex-col gap-1">
              <span className={head}>{t("ip.hosts")}</span>
              {d.hosts.length === 0 ? (
                <span className="text-muted-foreground">{t("ip.noHosts")}</span>
              ) : (
                <table className="w-full border-collapse">
                  <tbody>
                    {d.hosts.map((h) => {
                      const ext = d.external.filter(
                        (x) => x.hostId === h.hostId,
                      );
                      return (
                        <tr key={h.hostId} className="border-b border-border">
                          <td className="py-1.5 pr-2 font-medium">{h.name}</td>
                          <td className="py-1.5 pr-2 text-right tabular-nums">
                            {n(h.count)}
                          </td>
                          <td className="py-1.5 pr-2 text-muted-foreground">
                            {ago(h.lastAt, Date.now(), t)}
                            {h.logins > 0 && (
                              <span className="ml-2 font-medium text-destructive">
                                {t("ip.logins", { count: h.logins })}
                              </span>
                            )}
                          </td>
                          <td className="py-1.5 text-right">
                            <span className="inline-flex flex-wrap justify-end gap-1">
                              {h.bannedBy.map((b) => (
                                <Badge key={b} variant="destructive">
                                  {b === d.ip ? t("tab.banned") : b}
                                </Badge>
                              ))}
                              {ext.map((x) => (
                                <Badge
                                  key={`${x.via}${x.reason}`}
                                  variant="secondary"
                                >
                                  {x.via === "fail2ban"
                                    ? `fail2ban · ${x.reason}`
                                    : "CrowdSec"}
                                </Badge>
                              ))}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>

            {d.details.length > 0 && (
              <div className="flex flex-col gap-1">
                <span className={head}>{t("ip.tried")}</span>
                <div className="flex flex-wrap gap-1">
                  {d.details.map((x) => (
                    <span
                      key={x.detail}
                      className="border border-border px-1.5 py-0.5 font-mono"
                      title={kindLabel(x.kind)}
                    >
                      {detailText(x.detail)}
                      <span className="ml-1 text-muted-foreground">
                        {n(x.count)}
                      </span>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {(d.commands ?? []).length > 0 && (
              <div className="flex flex-col gap-1">
                <span className={head}>{t("ip.commands")}</span>
                <ul className="flex max-h-40 flex-col overflow-y-auto font-mono">
                  {(d.commands ?? []).map((c) => (
                    <li key={c.key} className="flex gap-2 py-0.5">
                      <span className="min-w-0 flex-1 truncate" title={c.key}>
                        {c.key}
                      </span>
                      <span className="shrink-0 font-sans text-muted-foreground">
                        {n(c.count)}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex flex-col gap-1">
              <span className={head}>{t("ip.recent")}</span>
              <ul className="flex max-h-48 flex-col overflow-y-auto font-mono">
                {d.recent.map((e, i) => (
                  <li key={`${e.at}${i}`} className="flex gap-2 py-0.5">
                    <span className="shrink-0 tabular-nums text-muted-foreground">
                      {clockTime(e.at, language, true)}
                    </span>
                    <span className="shrink-0 font-sans">
                      {kindLabel(e.kind)}
                    </span>
                    <span className="min-w-0 flex-1 truncate">
                      {detailText(e.detail)}
                    </span>
                    <span className="shrink-0 font-sans text-muted-foreground">
                      {d.hosts.find((h) => h.hostId === e.hostId)?.name}
                      {e.count > 1 ? ` ×${e.count}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="flex flex-col gap-2">
              <span className={head}>{t("ip.note")}</span>
              {d.canBan ? (
                <>
                  <div className="flex flex-wrap gap-1.5">
                    {NOTE_TAGS.map((tag) => {
                      const on = tags.includes(tag);
                      return (
                        <button
                          key={tag}
                          type="button"
                          aria-pressed={on}
                          onClick={() =>
                            setTags(
                              on
                                ? tags.filter((x) => x !== tag)
                                : [...tags, tag],
                            )
                          }
                          className={`border px-2 py-0.5 text-[11px] ${
                            on
                              ? TAG_TONE[tag]
                              : "border-border text-muted-foreground opacity-60"
                          }`}
                        >
                          {t(`ip.tags.${tag}`)}
                        </button>
                      );
                    })}
                  </div>
                  <Textarea
                    value={text}
                    maxLength={500}
                    placeholder={t("ip.notePlaceholder")}
                    onChange={(e) => setText(e.target.value)}
                    className="min-h-16 text-xs"
                  />
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">
                      {d.note
                        ? t("ip.noteBy", {
                            time: ago(d.note.at, Date.now(), t),
                          })
                        : ""}
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy}
                      onClick={() => void saveNote()}
                    >
                      <Save className="size-3.5" />
                      {t("ip.saveNote")}
                    </Button>
                  </div>
                </>
              ) : (
                <span className="text-muted-foreground">
                  {d.note?.text || t("ip.noNote")}
                </span>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
