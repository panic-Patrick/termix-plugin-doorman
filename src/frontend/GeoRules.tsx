/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { Earth, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  useToast,
  useTranslation,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Button,
  Checkbox,
  Input,
  LoadingState,
  Segmented,
  useConfirm,
} from "@termix-ssh/plugin-sdk/ui";
import type { GeoBlock, GeoMode } from "../shared/types";
import { ago, clockTime, countryName, formatNumber } from "./format";

interface GeoHost {
  hostId: number;
  name: string;
  rule: GeoBlock | null;
  sshPort: number;
  termixCountry: string | null;
  ready: boolean;
  /** What the host has for a rule; null until a reading said. */
  tools: { nft: boolean; ipset: boolean; pm: string | null } | null;
}

interface GeoInfo {
  hosts: GeoHost[];
  countries: string[];
  canBan: boolean;
}

/**
 * The Countries part: per host, block countries on every port or let only
 * some reach SSH, from the offline table, with ipset.
 */
export function GeoRules({
  app,
  isVisible,
  hostFilter,
  topCountries,
}: {
  app: TermixApp;
  isVisible: boolean;
  hostFilter: string;
  /** Where most attacks came from, to pick quickly. */
  topCountries: string[];
}) {
  const { t, language } = useTranslation();
  const [info, setInfo] = useState<GeoInfo | null>(null);
  const [editing, setEditing] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      const { data } = await app.api.get<GeoInfo>("/geo");
      setInfo(data);
    } catch {
      setInfo({ hosts: [], countries: [], canBan: false });
    }
  }, [app]);

  useEffect(() => {
    if (isVisible) void load();
  }, [isVisible, load]);

  if (!info) return <LoadingState />;
  const hosts = info.hosts.filter(
    (h) => hostFilter === "all" || String(h.hostId) === hostFilter,
  );
  const name = (cc: string) => countryName(cc, language, cc);

  return (
    <div className="flex flex-col gap-3 p-3 text-xs">
      <p className="max-w-3xl text-muted-foreground">{t("geo.intro")}</p>
      {hosts.map((h) => (
        <section
          key={h.hostId}
          className="flex flex-col gap-3 border border-border p-4"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold">{h.name}</h3>
            {h.rule && (
              <span className="text-muted-foreground">
                {t(`geo.check.${h.rule.check}`, {
                  time: ago(h.rule.checkedAt ?? h.rule.at, Date.now(), t),
                })}
              </span>
            )}
          </div>
          {h.rule ? (
            <div className="flex flex-col gap-1">
              <span className="text-sm">
                <Earth className="mr-1.5 inline size-3.5 text-accent-brand" />
                {h.rule.mode === "block"
                  ? t("geo.blocking", {
                      countries: h.rule.countries.map(name).join(", "),
                    })
                  : t("geo.allowing", {
                      countries: h.rule.countries.map(name).join(", "),
                      port: h.rule.port,
                    })}
              </span>
              <span className="text-muted-foreground">
                {t("geo.ruleInfo", {
                  v4: formatNumber(h.rule.networks.v4, language),
                  v6: formatNumber(h.rule.networks.v6, language),
                  method: h.rule.method,
                  time: clockTime(h.rule.at, language, true),
                })}
              </span>
            </div>
          ) : (
            <span className="text-muted-foreground">{t("geo.none")}</span>
          )}
          {info.canBan && editing !== h.hostId && (
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => setEditing(h.hostId)}
              >
                <Earth className="size-3.5" />
                {h.rule ? t("geo.change") : t("geo.setUp")}
              </Button>
              {h.rule && <RemoveButton app={app} host={h} onDone={load} />}
            </div>
          )}
          {editing === h.hostId && (
            <GeoEditor
              app={app}
              host={h}
              countries={info.countries}
              topCountries={topCountries}
              onCancel={() => setEditing(null)}
              onDone={async () => {
                setEditing(null);
                await load();
              }}
            />
          )}
        </section>
      ))}
    </div>
  );
}

function RemoveButton({
  app,
  host,
  onDone,
}: {
  app: TermixApp;
  host: GeoHost;
  onDone: () => Promise<void>;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState(false);
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={busy}
      onClick={async () => {
        const ok = await confirm({
          title: t("geo.removeTitle", { host: host.name }),
          description: t("geo.removeText"),
          confirmLabel: t("geo.remove"),
        });
        if (!ok) return;
        setBusy(true);
        try {
          await app.api.post("/geo/remove", { hostId: host.hostId });
          toast.success(t("geo.removed", { host: host.name }));
          await onDone();
        } catch (error) {
          toast.error((error as Error)?.message || t("geo.failed"));
        } finally {
          setBusy(false);
        }
      }}
    >
      {t("geo.remove")}
    </Button>
  );
}

function GeoEditor({
  app,
  host,
  countries,
  topCountries,
  onCancel,
  onDone,
}: {
  app: TermixApp;
  host: GeoHost;
  countries: string[];
  topCountries: string[];
  onCancel: () => void;
  onDone: () => Promise<void>;
}) {
  const { t, language } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const [mode, setMode] = useState<GeoMode>(host.rule?.mode ?? "block");
  const [picked, setPicked] = useState<string[]>(host.rule?.countries ?? []);
  const [port, setPort] = useState(String(host.rule?.port ?? host.sshPort));
  const [filter, setFilter] = useState("");
  const [preview, setPreview] = useState<{ v4: number; v6: number } | null>(
    null,
  );
  const [busy, setBusy] = useState(false);
  const name = useCallback(
    (cc: string) => countryName(cc, language, cc),
    [language],
  );

  const sorted = useMemo(
    () =>
      [...countries].sort((a, b) => name(a).localeCompare(name(b), language)),
    [countries, name, language],
  );
  const shown = sorted.filter((cc) => {
    const q = filter.trim().toLowerCase();
    return !q || cc.toLowerCase() === q || name(cc).toLowerCase().includes(q);
  });

  useEffect(() => {
    if (!picked.length) {
      setPreview(null);
      return;
    }
    let live = true;
    const timer = setTimeout(() => {
      app.api
        .get<{ v4: number; v6: number }>(
          `/geo/preview?countries=${picked.join(",")}`,
        )
        .then(({ data }) => live && setPreview(data))
        .catch(() => undefined);
    }, 250);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [app, picked]);

  const toggle = (cc: string) =>
    setPicked(
      picked.includes(cc) ? picked.filter((c) => c !== cc) : [...picked, cc],
    );
  const portNumber = Number(port);
  const portOk =
    Number.isInteger(portNumber) && portNumber >= 1 && portNumber <= 65535;
  // Neither nftables nor ipset: install nftables when applying, if we can.
  const missing = !!host.tools && !host.tools.nft && !host.tools.ipset;
  const canInstall = missing && !!host.tools?.pm;
  const termixOut =
    !!host.termixCountry &&
    (mode === "block"
      ? picked.includes(host.termixCountry)
      : !picked.includes(host.termixCountry));

  const apply = async () => {
    const list = picked.map(name).join(", ");
    const ok = await confirm({
      title:
        mode === "block"
          ? t("geo.confirmBlock", { host: host.name })
          : t("geo.confirmAllow", { host: host.name, port: portNumber }),
      description: `${
        mode === "block"
          ? t("geo.confirmBlockText", { countries: list })
          : t("geo.confirmAllowText", { countries: list, port: portNumber })
      } ${t("geo.keepText")}${
        canInstall ? ` ${t("geo.installText", { pm: host.tools!.pm })}` : ""
      }`,
      confirmLabel: t("geo.apply"),
      destructive: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await app.api.post("/geo", {
        hostId: host.hostId,
        mode,
        countries: picked,
        ...(mode === "allow" ? { port: portNumber } : {}),
        ...(canInstall ? { install: true } : {}),
      });
      toast.success(t("geo.applied", { host: host.name }));
      await onDone();
    } catch (error) {
      toast.error((error as Error)?.message || t("geo.failed"));
    } finally {
      setBusy(false);
    }
  };

  if (!host.ready)
    return <p className="text-muted-foreground">{t("geo.notReady")}</p>;

  return (
    <div className="flex flex-col gap-3 border-t border-border pt-3">
      <Segmented
        value={mode}
        onChange={(v) => setMode(v)}
        options={[
          { value: "block", label: t("geo.modes.block") },
          { value: "allow", label: t("geo.modes.allow") },
        ]}
      />
      <p className="text-muted-foreground">{t(`geo.modeText.${mode}`)}</p>
      {mode === "allow" && (
        <label className="flex items-center gap-2">
          <span>{t("geo.port")}</span>
          <Input
            value={port}
            inputMode="numeric"
            onChange={(e) =>
              setPort(e.target.value.replace(/\D/g, "").slice(0, 5))
            }
            className="h-8 w-24 text-xs"
          />
        </label>
      )}
      <div className="flex flex-wrap gap-1">
        {picked.map((cc) => (
          <button
            key={cc}
            type="button"
            onClick={() => toggle(cc)}
            className="inline-flex items-center gap-1 border border-accent-brand/60 px-1.5 py-0.5 text-accent-brand"
          >
            {cc} · {name(cc)}
            <X className="size-3" />
          </button>
        ))}
        {!picked.length && (
          <span className="text-muted-foreground">{t("geo.pickSome")}</span>
        )}
      </div>
      {mode === "block" && topCountries.length > 0 && (
        <div className="flex flex-wrap items-center gap-1">
          <span className="text-muted-foreground">{t("geo.top")}</span>
          {topCountries
            .filter((cc) => !picked.includes(cc))
            .slice(0, 8)
            .map((cc) => (
              <button
                key={cc}
                type="button"
                onClick={() => toggle(cc)}
                className="border border-border px-1.5 py-0.5 hover:bg-muted"
              >
                + {cc}
              </button>
            ))}
        </div>
      )}
      <Input
        value={filter}
        placeholder={t("geo.search")}
        onChange={(e) => setFilter(e.target.value)}
        className="h-8 max-w-xs text-xs"
      />
      <div className="grid h-48 grid-cols-2 content-start gap-x-4 overflow-y-auto border border-border p-2 sm:grid-cols-3">
        {shown.map((cc) => (
          <label key={cc} className="flex items-center gap-2 py-0.5">
            <Checkbox
              checked={picked.includes(cc)}
              onCheckedChange={() => toggle(cc)}
            />
            <span className="truncate">
              {name(cc)} <span className="text-muted-foreground">{cc}</span>
            </span>
          </label>
        ))}
      </div>
      {preview && (
        <span className="text-muted-foreground">
          {t("geo.preview", {
            v4: formatNumber(preview.v4, language),
            v6: formatNumber(preview.v6, language),
          })}
        </span>
      )}
      {missing && (
        <p className="text-accent-brand">
          {canInstall
            ? t("geo.willInstall", { pm: host.tools!.pm })
            : t("geo.cantInstall")}
        </p>
      )}
      {termixOut && (
        <p className="text-accent-brand">
          {t("geo.termixOutside", {
            country: name(host.termixCountry!),
          })}
        </p>
      )}
      <div className="flex gap-2">
        <Button
          size="sm"
          disabled={
            busy ||
            !picked.length ||
            (mode === "allow" && !portOk) ||
            (missing && !canInstall)
          }
          onClick={() => void apply()}
        >
          <Earth className="size-3.5" />
          {busy ? t("geo.applying") : t("geo.apply")}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
          {t("geo.cancel")}
        </Button>
      </div>
    </div>
  );
}
