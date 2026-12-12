/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { AttackerRow } from "../shared/types.js";

/** At most this many addresses go into one export. */
export const EXPORT_MAX = 10_000;

/**
 * One CSV cell. Attackers choose the user names and paths they try, so a
 * cell that a spreadsheet would run as a formula gets a leading quote.
 */
export function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n;]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export const CSV_COLUMNS = [
  "ip",
  "country",
  "asn",
  "provider",
  "attempts",
  "first_seen",
  "last_seen",
  "hosts",
  "kinds",
  "tried",
  "blocked_on",
  "scanner",
] as const;

/** The attackers as CSV, comma separated, one address per line. */
export function attackersCsv(
  rows: AttackerRow[],
  hostName: (id: number) => string,
): string {
  const iso = (t: number) => new Date(t).toISOString();
  const lines = [CSV_COLUMNS.join(",")];
  for (const r of rows) {
    lines.push(
      [
        r.ip,
        r.country ?? "",
        r.provider?.asn ?? "",
        r.provider?.name ?? "",
        r.count,
        iso(r.firstAt),
        iso(r.lastAt),
        r.hosts.map((h) => `${hostName(h.hostId)}:${h.count}`).join(" "),
        r.kinds.map((k) => `${k.key}:${k.count}`).join(" "),
        r.details.map((d) => d.detail.replace(/\t/g, " / ")).join(" "),
        r.bannedOn.map(hostName).join(" "),
        r.scanner ?? "",
      ]
        .map(csvCell)
        .join(","),
    );
  }
  return `﻿${lines.join("\r\n")}\r\n`;
}

/** A plain list for firewalls and ipset: comments, then one entry a line. */
export function blocklistText(
  entries: string[],
  title: string,
  now: number,
): string {
  const unique = [...new Set(entries)].sort((a, b) =>
    a.localeCompare(b, "en", { numeric: true }),
  );
  return [
    `# ${title}`,
    `# Doorman, ${new Date(now).toISOString()}, ${unique.length} entries`,
    ...unique,
    "",
  ].join("\n");
}

/** A file name safe for Content-Disposition. */
export function exportName(kind: string, ext: string, now: number): string {
  return `doorman-${kind}-${new Date(now).toISOString().slice(0, 10)}.${ext}`;
}
