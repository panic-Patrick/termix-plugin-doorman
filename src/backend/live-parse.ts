/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  isJournalPermissionLine,
  matchSsh,
  parseSectionLine,
  parseSyslogLine,
  readSection,
  type CustomSource,
  type LogEvent,
  type Section,
} from "./parse.js";

/** How many sshd connections are remembered, to count each once. */
const MAX_CONNECTIONS = 4_000;

/**
 * Reads the live script's output one line at a time. Sources are announced
 * as `AG:SRC <n> <tag> <via> [label]`, their lines come as `<n>|<line>`.
 *
 * An sshd connection writes several lines for one attempt ("Invalid user",
 * then "Failed password", then "Connection closed"): it counts once, and
 * again for every further wrong password, as the regular reading counts it.
 * Successful logins are left out: Termix's own sessions would show up there.
 */
export class LiveParser {
  private sections = new Map<string, Section>();
  private tz = 0;
  private connections = new Map<string, { emitted: number; fails: number }>();
  /** The source names, like the Hosts list shows them. */
  readonly sources: string[] = [];
  readonly warnings: string[] = [];
  /** True once the script said every follower runs. */
  ready = false;

  constructor(private readonly custom: CustomSource[] = []) {}

  private warn(code: string): void {
    if (!this.warnings.includes(code)) this.warnings.push(code);
  }

  /** The events one line of output stands for, usually none or one. */
  line(raw: string, nowMs = Date.now()): LogEvent[] {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (line.startsWith("AG:")) {
      const [tag, ...rest] = line.slice(3).split(" ");
      const value = rest.join(" ").trim();
      if (tag === "TZ") {
        const m = /^([+-])(\d{2}):?(\d{2})$/.exec(value);
        this.tz = m
          ? (m[1] === "-" ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3]))
          : 0;
      } else if (tag === "SRC") {
        const [id, ...spec] = value.split(" ");
        const read = readSection(spec.join(" "), this.custom);
        if (id && read.section) {
          this.sections.set(id, read.section);
          if (read.source) this.sources.push(read.source);
        }
      } else if (tag === "WARN") {
        this.warn(value);
      } else if (tag === "LIVE") {
        this.ready = true;
      }
      return [];
    }
    const bar = line.indexOf("|");
    if (bar < 1) return [];
    const section = this.sections.get(line.slice(0, bar));
    const text = line.slice(bar + 1);
    if (!section || !text) return [];
    if (isJournalPermissionLine(text)) {
      this.warn("journal-permission");
      return [];
    }
    if (section.tag !== "ssh") {
      const event = parseSectionLine(
        section,
        text,
        nowMs,
        this.tz,
        this.custom,
      );
      return event ? [event] : [];
    }
    return this.ssh(text, nowMs);
  }

  private ssh(text: string, nowMs: number): LogEvent[] {
    const parsed = parseSyslogLine(text, nowMs, this.tz);
    if (!parsed) return [];
    const match = matchSsh(parsed.message);
    if (!match || match.kind === "login") return [];
    const key = `${parsed.pid}|${match.ip}`;
    let c = this.connections.get(key);
    if (!c) {
      c = { emitted: 0, fails: 0 };
      this.connections.set(key, c);
      if (this.connections.size > MAX_CONNECTIONS) {
        const oldest = this.connections.keys().next().value;
        if (oldest !== undefined) this.connections.delete(oldest);
      }
    }
    if (match.fail) c.fails += 1;
    const owed = Math.max(1, c.fails) - c.emitted;
    if (owed <= 0) return [];
    c.emitted += owed;
    return [
      {
        at: parsed.at,
        ip: match.ip,
        kind: match.kind,
        detail: match.kind === "probe" ? "" : match.user,
        source: "sshd",
        count: owed,
      },
    ];
  }
}
