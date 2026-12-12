/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { Badge } from "@termix-ssh/plugin-sdk/ui";
import type { ExposedPort, HostSecurity } from "../shared/types";
import { ago, clockTime, formatNumber } from "./format";

type T = (key: string, options?: Record<string, unknown>) => string;

const HEAD =
  "text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";

const DOT: Record<NonNullable<ExposedPort["level"]>, string> = {
  high: "bg-destructive",
  medium: "bg-accent-brand",
  low: "bg-muted-foreground/60",
};

/** Package lists older than this are worth a word: updates may be missing. */
const STALE_LISTS_MS = 7 * 86_400_000;
/** At most this many open ports are listed, the riskiest first. */
const SHOWN_PORTS = 12;

/** What answers from outside: open ports, the firewall and Docker past it. */
export function ExposureBlock({
  host,
  t,
  language,
}: {
  host: HostSecurity;
  t: T;
  language: string;
}) {
  const e = host.exposure;
  const bypassed = e?.ports.filter((p) => p.bypass) ?? [];
  return (
    <div className="flex flex-col gap-1">
      <span className={HEAD}>{t("posture.ports.title")}</span>
      {!e ? (
        <span className="text-xs text-muted-foreground">
          {t("posture.notRead")}
        </span>
      ) : !e.read ? (
        <span className="text-xs text-muted-foreground">
          {t("posture.ports.cantRead")}
        </span>
      ) : (
        <>
          {e.ports.length === 0 ? (
            <span className="text-xs text-muted-foreground">
              {t("posture.ports.none")}
            </span>
          ) : (
            <ul className="flex flex-col gap-1">
              {e.ports.slice(0, SHOWN_PORTS).map((p) => (
                <li
                  key={`${p.proto}/${p.port}`}
                  className="flex gap-2.5 text-xs"
                >
                  <span
                    className={`mt-1 size-2 shrink-0 rounded-full ${
                      p.level ? DOT[p.level] : "bg-border"
                    }`}
                    title={
                      p.level
                        ? t(`tab.list.security.levels.${p.level}`)
                        : undefined
                    }
                  />
                  <span className="flex min-w-0 flex-col">
                    <span>
                      <span className="font-mono font-medium">
                        {p.proto} {p.port}
                      </span>
                      {p.service && (
                        <span className="font-medium"> · {p.service}</span>
                      )}
                      <span className="text-muted-foreground">
                        {p.container
                          ? ` · ${t("posture.ports.container", { name: p.container })}`
                          : p.process
                            ? ` · ${p.process}`
                            : ""}
                        {p.reach === "public"
                          ? ` · ${t("posture.ports.on", { address: p.address })}`
                          : ""}
                      </span>
                    </span>
                    {p.bypass ? (
                      <span className="font-medium text-destructive">
                        {t("posture.ports.bypass", {
                          firewall: e.firewall ?? "",
                        })}
                      </span>
                    ) : p.level === "high" ? (
                      <span className="text-muted-foreground">
                        {t("posture.ports.highTip")}
                      </span>
                    ) : null}
                  </span>
                </li>
              ))}
              {e.ports.length > SHOWN_PORTS && (
                <li className="text-xs text-muted-foreground">
                  {t("posture.ports.more", {
                    count: e.ports.length - SHOWN_PORTS,
                  })}
                </li>
              )}
            </ul>
          )}
          <span className="text-xs text-muted-foreground">
            {e.firewall
              ? t("posture.ports.firewallOn", { firewall: e.firewall })
              : t("posture.ports.firewallOff")}
            {e.internal > 0
              ? ` · ${t("posture.ports.internal", { count: e.internal })}`
              : ""}
            {e.dockerUser !== null && e.dockerUser > 0
              ? ` · ${t("posture.ports.dockerUser", { count: e.dockerUser })}`
              : ""}
          </span>
          {bypassed.length > 0 && (
            <span className="text-xs text-muted-foreground">
              {t("posture.ports.bypassTip")}
            </span>
          )}
        </>
      )}
    </div>
  );
}

/** Who is logged in right now, with odd ones marked. */
export function SessionsBlock({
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
  const list = host.sessions;
  return (
    <div className="flex flex-col gap-1">
      <span className={HEAD}>{t("posture.sessions.title")}</span>
      {!list ? (
        <span className="text-xs text-muted-foreground">
          {t("posture.notRead")}
        </span>
      ) : list.length === 0 ? (
        <span className="text-xs text-muted-foreground">
          {t("posture.sessions.none")}
        </span>
      ) : (
        <ul className="flex flex-col gap-0.5">
          {list.slice(0, 15).map((s, i) => (
            <li
              key={`${s.user}${s.tty}${i}`}
              className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs"
            >
              <span className="font-mono font-medium">{s.user}</span>
              <span className="text-muted-foreground">
                {s.tty}
                {s.from
                  ? ` · ${s.from}${s.country ? ` (${country(s.country)})` : ""}`
                  : ` · ${t("posture.sessions.local")}`}
                {s.since
                  ? ` · ${t("posture.sessions.since", {
                      time: clockTime(s.since, language, true),
                    })}`
                  : ""}
              </span>
              {s.termix && (
                <Badge variant="secondary">
                  {t("posture.sessions.termix")}
                </Badge>
              )}
              {s.unusual && (
                <Badge variant="destructive">
                  {t("posture.sessions.unusual")}
                </Badge>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Waiting package updates, security ones first. */
export function UpdatesBlock({
  host,
  t,
  language,
}: {
  host: HostSecurity;
  t: T;
  language: string;
}) {
  const u = host.updates;
  const now = Date.now();
  return (
    <div className="flex flex-col gap-1">
      <span className={HEAD}>{t("posture.updates.title")}</span>
      {!u ? (
        <span className="text-xs text-muted-foreground">
          {t("posture.updates.unknown")}
        </span>
      ) : (
        <>
          <span className="text-xs">
            {u.total === 0 ? (
              <span>{t("posture.updates.none")}</span>
            ) : (
              <>
                <span className="font-medium">
                  {t("posture.updates.waiting", {
                    count: u.total,
                    n: formatNumber(u.total, language),
                  })}
                </span>
                {u.security !== null && u.security > 0 && (
                  <span className="font-medium text-destructive">
                    {" · "}
                    {t("posture.updates.security", {
                      count: u.security,
                      n: formatNumber(u.security, language),
                    })}
                  </span>
                )}
              </>
            )}
            <span className="text-muted-foreground"> · {u.manager}</span>
          </span>
          <span className="text-xs text-muted-foreground">
            {u.auto === null
              ? ""
              : t(
                  u.auto ? "posture.updates.autoOn" : "posture.updates.autoOff",
                )}
            {u.reboot ? (
              <span className="font-medium text-destructive">
                {u.auto === null ? "" : " · "}
                {t("posture.updates.reboot")}
              </span>
            ) : null}
            {u.listsAt
              ? `${u.auto !== null || u.reboot ? " · " : ""}${t(
                  "posture.updates.lists",
                  { time: ago(u.listsAt, now, t) },
                )}`
              : ""}
          </span>
          {u.listsAt && now - u.listsAt > STALE_LISTS_MS && (
            <span className="text-xs text-muted-foreground">
              {t("posture.updates.stale")}
            </span>
          )}
          <span className="text-[11px] text-muted-foreground">
            {t("posture.updates.checked", { time: ago(u.at, now, t) })}
          </span>
        </>
      )}
    </div>
  );
}
