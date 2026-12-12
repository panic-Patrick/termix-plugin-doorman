/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { Bell, BellOff } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  useToast,
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  Input,
  Segmented,
  ToolbarSelect,
} from "@termix-ssh/plugin-sdk/ui";
import { MUTE_DURATIONS, type Mute, type MuteDuration } from "../shared/types";
import { clockTime } from "./format";

/**
 * Quiet times: warnings off for a while, on one host or all of them, for
 * maintenance or a pentest. A bell in the toolbar, crossed out while one
 * covers what the tab shows.
 */
export function MuteButton({
  app,
  isVisible,
  hostFilter,
  hosts,
  canBan,
}: {
  app: TermixApp;
  isVisible: boolean;
  hostFilter: string;
  hosts: Array<{ id: number; name: string }>;
  canBan: boolean;
}) {
  const { t, language } = useTranslation();
  const toast = useToast();
  const [mutes, setMutes] = useState<Mute[]>([]);
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState<string>("all");
  const [duration, setDuration] = useState<MuteDuration>("1h");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const { data } = await app.api.get<{ mutes: Mute[] }>("/mutes");
      setMutes(Array.isArray(data?.mutes) ? data.mutes : []);
    } catch {
      // Without an answer the bell just stays as it is.
    }
  }, [app]);

  useEffect(() => {
    if (!isVisible) return;
    void load();
    const timer = setInterval(() => void load(), 60_000);
    return () => clearInterval(timer);
  }, [isVisible, load]);

  useEffect(() => {
    if (open) setTarget(hostFilter);
  }, [open, hostFilter]);

  const now = Date.now();
  const active = mutes.filter((m) => m.until > now);
  const covering = active.filter(
    (m) =>
      m.hostId === null ||
      hostFilter === "all" ||
      String(m.hostId) === hostFilter,
  );
  const hostName = (id: number | null) =>
    id === null
      ? t("tab.allHosts")
      : (hosts.find((h) => h.id === id)?.name ?? `#${id}`);

  const add = async () => {
    setBusy(true);
    try {
      await app.api.post("/mutes", {
        hostId: target === "all" ? null : Number(target),
        duration,
        reason,
      });
      setReason("");
      toast.success(t("mute.done"));
      await load();
    } catch (error) {
      toast.error((error as Error)?.message || t("mute.failed"));
    } finally {
      setBusy(false);
    }
  };

  const end = async (id: string) => {
    try {
      await app.api.post("/mutes/end", { id });
      await load();
    } catch (error) {
      toast.error((error as Error)?.message || t("mute.failed"));
    }
  };

  return (
    <>
      <Button
        size="icon-sm"
        variant={covering.length ? "secondary" : "ghost"}
        title={
          covering.length
            ? t("mute.activeTitle", {
                time: clockTime(
                  Math.max(...covering.map((m) => m.until)),
                  language,
                  true,
                ),
              })
            : t("mute.title")
        }
        aria-label={t("mute.title")}
        aria-pressed={covering.length > 0}
        onClick={() => setOpen(true)}
      >
        {covering.length ? (
          <BellOff className="size-4 text-accent-brand" />
        ) : (
          <Bell className="size-4" />
        )}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-lg content-start">
          <DialogHeader>
            <DialogTitle>{t("mute.title")}</DialogTitle>
            <DialogDescription>{t("mute.description")}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-4 text-xs">
            {active.length === 0 ? (
              <p className="text-muted-foreground">{t("mute.none")}</p>
            ) : (
              <ul className="flex flex-col divide-y divide-border border border-border">
                {active.map((m) => (
                  <li key={m.id} className="flex items-center gap-2 px-3 py-2">
                    <BellOff className="size-3.5 shrink-0 text-accent-brand" />
                    <span className="min-w-0 flex-1">
                      <span className="font-medium">{hostName(m.hostId)}</span>
                      <span className="text-muted-foreground">
                        {" · "}
                        {t("mute.until", {
                          time: clockTime(m.until, language, true),
                        })}
                        {m.reason ? ` · ${m.reason}` : ""}
                      </span>
                    </span>
                    {canBan && (
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() => void end(m.id)}
                      >
                        {t("mute.end")}
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {canBan ? (
              <div className="flex flex-col gap-2 border-t border-border pt-3">
                <div className="flex flex-wrap items-center gap-2">
                  <ToolbarSelect
                    label={t("tab.host")}
                    value={target}
                    onChange={(v) => setTarget(v)}
                    options={[
                      { value: "all", label: t("tab.allHosts") },
                      ...hosts.map((h) => ({
                        value: String(h.id),
                        label: h.name,
                      })),
                    ]}
                  />
                  <Segmented
                    value={duration}
                    onChange={(v) => setDuration(v)}
                    options={MUTE_DURATIONS.map((d) => ({
                      value: d,
                      label: t(`mute.durations.${d}`),
                    }))}
                  />
                </div>
                <Input
                  value={reason}
                  maxLength={120}
                  placeholder={t("mute.reason")}
                  onChange={(e) => setReason(e.target.value)}
                  className="h-8 text-xs"
                />
                <Button
                  size="sm"
                  className="self-start"
                  disabled={busy}
                  onClick={() => void add()}
                >
                  <BellOff className="size-3.5" />
                  {t("mute.start")}
                </Button>
              </div>
            ) : (
              <p className="text-muted-foreground">{t("mute.noRight")}</p>
            )}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
