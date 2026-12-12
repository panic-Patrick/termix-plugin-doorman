/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { parseIp } from "./ip.js";

/**
 * - `password`: an SSH login with a wrong password (or keyboard-interactive answer) for a real user
 * - `invalid`: an SSH login as a user that does not exist on the host
 * - `preauth`: an SSH connection that offered a user name, then gave up before auth
 * - `probe`: an SSH scanner that never got as far as a user name
 * - `http`: a request to a web server or proxy that got a 4xx answer
 * - `mail`: a failed SMTP, IMAP or POP3 login
 * - `app`: a failed login in a known web app (Vaultwarden, Gitea, Home Assistant...)
 * - `firewall`: a packet the host's firewall dropped and logged
 * - `custom`: a line matched by a source the user set up
 * - `login`: a successful SSH login, kept so odd ones stand out
 * - `tarpit`: a bot that connected to an SSH tarpit (endlessh)
 * - `honeypot`: a login attempt in a honeypot (Cowrie); the detail is
 *   the user and the password, split by a tab
 * - `command`: a command typed in a honeypot, kept like `login`: not an
 *   attempt of its own
 */
export type EventKind =
  | "password"
  | "invalid"
  | "preauth"
  | "probe"
  | "http"
  | "mail"
  | "app"
  | "firewall"
  | "custom"
  | "tarpit"
  | "honeypot"
  | "command"
  | "login";

export const ATTACK_KINDS: readonly EventKind[] = [
  "password",
  "invalid",
  "preauth",
  "probe",
  "http",
  "mail",
  "app",
  "firewall",
  "custom",
  "tarpit",
  "honeypot",
];

/** Traps: whoever lands there is a bot, and blocking it would only stop the trap. */
export const TRAP_KINDS: readonly EventKind[] = ["tarpit", "honeypot"];

/** Kinds where someone tried a user name and a password; these drive alerts. */
export const LOGIN_KINDS: readonly EventKind[] = [
  "password",
  "invalid",
  "preauth",
  "mail",
  "app",
  "custom",
];

export interface LogEvent {
  /** Milliseconds since the epoch. */
  at: number;
  /** Canonical address text. */
  ip: string;
  kind: EventKind;
  /** The user name for logins, the path for web scans, "TCP 22" for the firewall. */
  detail: string;
  /** Where it was read: "sshd", "web:nginx", "mail:postfix", "app:Vaultwarden", "firewall", "custom:Gitea". */
  source: string;
  /** How many attempts this stands for. */
  count: number;
}

/** A ban another tool (CrowdSec) holds on the host. */
export interface ExternalDecision {
  /** An address or a network. */
  ip: string;
  /** Why: the scenario, like crowdsecurity/ssh-bf. */
  reason: string;
  /** When it ends, if known. */
  until: number | null;
}

/** Reads a Go duration like 3h59m12.5s; null when it isn't one. */
export function goDuration(text: string): number | null {
  const t = text.trim();
  if (!/^-?(\d+(\.\d+)?(h|m|s|ms|us|µs|ns))+$/.test(t)) return null;
  let ms = 0;
  for (const m of t.matchAll(/(\d+(?:\.\d+)?)(h|ms|m|s|us|µs|ns)/g)) {
    const v = Number(m[1]);
    ms +=
      m[2] === "h"
        ? v * 3_600_000
        : m[2] === "m"
          ? v * 60_000
          : m[2] === "s"
            ? v * 1000
            : m[2] === "ms"
              ? v
              : 0;
  }
  return t.startsWith("-") ? -ms : ms;
}

/**
 * Reads `cscli decisions list -o raw`: CSV with a header naming the columns
 * (id, source, ip, reason, action, ..., expiration, ...), the ip column as
 * "Ip:1.2.3.4" or "Range:1.2.3.0/24". Only bans are kept.
 */
export function parseCrowdsecRaw(
  lines: string[],
  nowMs: number,
): ExternalDecision[] {
  const [head, ...rows] = lines;
  if (!head) return [];
  const cols = head.split(",").map((c) => c.trim().toLowerCase());
  const at = (name: string) => cols.indexOf(name);
  const ipCol = at("ip");
  if (ipCol < 0) return [];
  const out: ExternalDecision[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    // Fields with commas come quoted; the ones read here don't have any.
    const cells = row.split(",");
    const action = (cells[at("action")] ?? "ban").trim().toLowerCase();
    if (action !== "ban") continue;
    const [scope, ...value] = (cells[ipCol] ?? "").split(":");
    const raw = value.join(":").trim();
    if (!/^(ip|range)$/i.test(scope ?? "")) continue;
    const ip = parseIp(raw);
    const text = ip
      ? ip.text
      : /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(raw)
        ? raw
        : null;
    if (!text || seen.has(text)) continue;
    seen.add(text);
    const left = goDuration(cells[at("expiration")] ?? "");
    out.push({
      ip: text,
      reason: clean(cells[at("reason")] ?? "", 80),
      until: left !== null && left > 0 ? nowMs + left : null,
    });
  }
  return out;
}

/** An endlessh line: a bot coming in, or leaving after so many seconds. */
export function parseTrapLine(
  text: string,
):
  | { type: "accept"; ip: string }
  | { type: "close"; ip: string; seconds: number }
  | null {
  const m = /\b(ACCEPT|CLOSE) host=(\S+)/.exec(text);
  if (!m) return null;
  const ip = parseIp(m[2]!.replace(/^::ffff:/i, ""));
  if (!ip) return null;
  if (m[1] === "ACCEPT") return { type: "accept", ip: ip.text };
  const t = /\btime=(\d+(?:\.\d+)?)/.exec(text);
  const seconds = t ? Number(t[1]) : NaN;
  return Number.isFinite(seconds) && seconds >= 0
    ? { type: "close", ip: ip.text, seconds }
    : null;
}

/** Reads b'root' (how older Cowrie prints bytes) as root. */
function unbytes(text: string): string {
  const m = /^b(['"])(.*)\1$/s.exec(text);
  return m ? m[2]! : text;
}

const POT_TEXT =
  /\[[A-Za-z]+,\d+,([0-9a-fA-F:.]+)\]\s+(?:login attempt \[(.*)\] (failed|succeeded)|CMD: (.*))$/;
const ISO_START =
  /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s/;

/**
 * One line of a Cowrie honeypot: a login attempt (any outcome, the honeypot
 * decides who gets in) or a command typed after getting in. Reads both the
 * JSON log (cowrie.json) and the text log Cowrie prints in Docker.
 */
export function parsePotLine(
  text: string,
  fallbackAt: number | null,
  source = "pot:cowrie",
): LogEvent | null {
  const line = text.trim();
  if (line.startsWith("{")) {
    if (line.length > 8000) return null;
    let j: Record<string, unknown>;
    try {
      j = JSON.parse(line) as Record<string, unknown>;
    } catch {
      return null;
    }
    const id = String(j.eventid ?? "");
    const ip = parseIp(String(j.src_ip ?? ""));
    const t = Date.parse(String(j.timestamp ?? ""));
    const at = Number.isFinite(t) ? t : fallbackAt;
    if (!ip || !at) return null;
    if (id === "cowrie.login.failed" || id === "cowrie.login.success") {
      return {
        at,
        ip: ip.text,
        kind: "honeypot",
        detail: `${clean(String(j.username ?? ""), 64)}\t${clean(String(j.password ?? ""), 64)}`,
        source,
        count: 1,
      };
    }
    if (id === "cowrie.command.input") {
      const input = clean(String(j.input ?? ""), 200);
      return input
        ? { at, ip: ip.text, kind: "command", detail: input, source, count: 1 }
        : null;
    }
    return null;
  }
  const m = POT_TEXT.exec(line);
  if (!m) return null;
  const ip = parseIp(m[1]!);
  const stamp = ISO_START.exec(line);
  const t = stamp
    ? Date.parse(stamp[1]!.replace(/([+-]\d{2})(\d{2})$/, "$1:$2"))
    : NaN;
  const at = fallbackAt ?? (Number.isFinite(t) ? t : null);
  if (!ip || !at) return null;
  if (m[4] !== undefined) {
    const input = clean(m[4], 200);
    return input
      ? { at, ip: ip.text, kind: "command", detail: input, source, count: 1 }
      : null;
  }
  // [user/password]: the user ends at the first slash after it.
  const pair = m[2]!;
  const split = /^(b'.*?'|b".*?"|[^/]*)\/(.*)$/s.exec(pair);
  const user = unbytes(split ? split[1]! : pair);
  const password = unbytes(split ? split[2]! : "");
  return {
    at,
    ip: ip.text,
    kind: "honeypot",
    detail: `${clean(user, 64)}\t${clean(password, 64)}`,
    source,
    count: 1,
  };
}

/** Something listening for connections on a host. */
export interface ListenEntry {
  proto: "tcp" | "udp";
  /** "*" for every address, otherwise the address it is bound to. */
  address: string;
  port: number;
  process: string | null;
}

/** A port Docker publishes for a container. */
export interface DockerPublish {
  container: string;
  address: string;
  port: number;
  proto: "tcp" | "udp";
}

/** A login session as who prints it. */
export interface RawSession {
  user: string;
  tty: string;
  from: string | null;
  since: number | null;
}

/** What the package manager said about waiting updates. */
export interface RawUpdates {
  manager: string;
  total: number;
  security: number | null;
  auto: boolean | null;
  reboot: boolean | null;
  listsAt: number | null;
}

/** Reads "0.0.0.0:22", "[::]:443", "*:80" or "127.0.0.53%lo:53". */
export function splitSocket(
  text: string,
): { address: string; port: number } | null {
  const m = /^\[?([^\]]*?)\]?:(\d{1,5})$/.exec(text.trim());
  if (!m) return null;
  const port = Number(m[2]);
  if (!(port > 0 && port < 65536)) return null;
  let address = m[1]!.replace(/%.*$/, "");
  if (
    address === "" ||
    address === "*" ||
    address === "0.0.0.0" ||
    address === "::"
  )
    address = "*";
  else if (!parseIp(address)) return null;
  else address = parseIp(address)!.text;
  return { address, port };
}

/** Reads an address and port from /proc/net/tcp, like 0100007F:0016. */
export function procSocket(
  hex: string,
): { address: string; port: number } | null {
  const [a, p] = hex.split(":");
  if (!a || !p || !/^[0-9A-Fa-f]+$/.test(a + p)) return null;
  const port = parseInt(p, 16);
  if (!(port > 0 && port < 65536)) return null;
  let address: string;
  if (a.length === 8) {
    // Little endian on the hosts that matter (x86, ARM).
    const b = a
      .match(/../g)!
      .map((x) => parseInt(x, 16))
      .reverse();
    address = b.join(".");
  } else if (a.length === 32) {
    const words = a
      .match(/.{8}/g)!
      .map((w) => w.match(/../g)!.reverse().join(""));
    const groups = words.join("").match(/.{4}/g)!;
    address = groups.join(":");
  } else return null;
  const ip = parseIp(address);
  if (!ip) return null;
  const text = ip.text;
  return {
    address: text === "0.0.0.0" || text === "::" ? "*" : text,
    port,
  };
}

/** Reads `docker ps` ports like "0.0.0.0:8080->80/tcp, :::8080->80/tcp". */
export function parseDockerPorts(
  container: string,
  text: string,
): DockerPublish[] {
  const out: DockerPublish[] = [];
  for (const part of text.split(",")) {
    const m =
      /^\s*\[?([^\]\s]*?)\]?:(\d{1,5})(?:-(\d{1,5}))?->\d{1,5}(?:-\d{1,5})?\/(tcp|udp)\s*$/.exec(
        part,
      );
    if (!m) continue;
    const from = Number(m[2]);
    const to = Math.min(Number(m[3] ?? m[2]), from + 15);
    let address = m[1]!;
    if (address === "" || address === "0.0.0.0" || address === "::")
      address = "*";
    else address = parseIp(address)?.text ?? address;
    for (let port = from; port <= to; port++) {
      if (port < 1 || port > 65535) continue;
      if (
        !out.some(
          (x) => x.port === port && x.proto === m[4] && x.address === address,
        )
      )
        out.push({ container, address, port, proto: m[4] as "tcp" | "udp" });
    }
  }
  return out;
}

/**
 * Reads one line of who: "root pts/0 2026-12-12 13:00 (203.0.113.5)", or
 * with a C locale "root pts/0 Dec 12 13:00 (203.0.113.5)". The time is the
 * host's local time.
 */
export function parseWhoLine(
  line: string,
  nowMs: number,
  tzOffsetMinutes: number,
): RawSession | null {
  const m =
    /^(\S+)\s+(\S+)\s+(?:(\d{4})-(\d{2})-(\d{2})|([A-Z][a-z]{2})\s+(\d{1,2}))\s+(\d{2}):(\d{2})(?:\s+\((.*)\))?\s*$/.exec(
      line.trim(),
    );
  if (!m) return null;
  const user = m[1]!;
  if (!/^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(user)) return null;
  let since: number | null = null;
  const hour = Number(m[8]);
  const minute = Number(m[9]);
  const local = (y: number, mo: number, d: number) =>
    Date.UTC(y, mo, d, hour, minute) - tzOffsetMinutes * 60_000;
  if (m[3]) {
    since = local(Number(m[3]), Number(m[4]) - 1, Number(m[5]));
  } else if (m[6] && MONTHS[m[6]] !== undefined) {
    const year = new Date(nowMs).getUTCFullYear();
    since = local(year, MONTHS[m[6]]!, Number(m[7]));
    if (since > nowMs + DAY_MS)
      since = local(year - 1, MONTHS[m[6]]!, Number(m[7]));
  }
  const raw = (m[10] ?? "").trim();
  const from =
    raw && !raw.startsWith(":") && /^[A-Za-z0-9:._-]{1,255}$/.test(raw)
      ? (parseIp(raw)?.text ?? raw.toLowerCase())
      : null;
  return {
    user,
    tty: clean(m[2]!, 32),
    from,
    since: since !== null && Number.isFinite(since) ? since : null,
  };
}

const DAY_MS = 86_400_000;

/** A source the user added in the host settings. */
export interface CustomSource {
  name: string;
  type: "file" | "docker" | "journal";
  target: string;
  pattern: RegExp;
}

/** How an event's time relates to the round it was read in. */
export type EventWindow = "time" | "offset";

/** What the collect script printed, split into its parts. */
export interface CollectOutput {
  /** The host's clock, in seconds. */
  now: number | null;
  /** The host's UTC offset in minutes, for log lines without one. */
  tzOffsetMinutes: number;
  /** SSH_CONNECTION of the session: who Termix connects as, and to which address. */
  sshClient: string | null;
  sshServer: string | null;
  /** Addresses from hostname -I. */
  addresses: string[];
  /** Changes with every restart of the host. */
  bootId: string | null;
  /** Accounts people can log in with, root included. */
  users: string[] | null;
  /** The SSH server's settings, lower case keys, and where they came from. */
  sshd: Record<string, string>;
  sshdSource: "sshd" | "config" | null;
  fail2ban: "active" | "inactive" | "none" | null;
  /** Whether the script ran as root; null from older scripts. */
  root: boolean | null;
  /** What a country rule could use on the host; null when not read. */
  fwTools: { nft: boolean; ipset: boolean; pm: string | null } | null;
  /** Addresses fail2ban has banned, by jail; null when not read. */
  fail2banBans: Record<string, string[]> | null;
  /** CrowdSec: whether it runs, where, and its own decisions. */
  crowdsec: {
    state: "active" | "inactive" | "none";
    via: string | null;
    decisions: ExternalDecision[] | null;
  } | null;
  /** Members of the sudo, wheel and admin groups; null when not read. */
  sudo: Record<string, string[]> | null;
  /** Accounts with user id 0. */
  uid0: string[];
  /** Whose keys were read: "*" for everyone, or one user; null when not. */
  keyScan: string | null;
  /** Keys in authorized_keys by account, as "<hash> <comment>". */
  keys: Record<string, string[]>;
  /** Accounts whose authorized_keys could not be read. */
  keysUnreadable: string[];
  /** A checksum of the sudo rules; null when not read. */
  sudoers: string | null;
  /** How long each bot stayed in a tarpit. */
  trapClosed: Array<{
    at: number;
    ip: string;
    seconds: number;
    window: EventWindow;
  }>;
  /** How the listening ports were read: ss, /proc, or not at all; null from older scripts. */
  portsVia: "ss" | "proc" | "none" | null;
  listen: ListenEntry[];
  /** Ports Docker publishes; null when Docker isn't there. */
  dockerPorts: DockerPublish[] | null;
  /** Whether ufw and firewalld are on. */
  firewall: {
    ufw: "active" | "inactive" | "none" | null;
    firewalld: "running" | "stopped" | "none" | null;
  } | null;
  /** Rules in DOCKER-USER that are not Doorman's own; null when not read. */
  dockerUser: number | null;
  /** Who is logged in; null when not read. */
  sessions: RawSession[] | null;
  /** Waiting updates; null when not read this round. */
  updates: RawUpdates | null;
  /** What was read, like "ssh: journal" or "web: /var/log/nginx/access.log". */
  sources: string[];
  warnings: string[];
  /** Where each log file was read up to: the next round starts there. */
  files: Record<string, { ino: string; off: number }>;
  /**
   * Events from the journal and Docker, which were read by time, and from
   * log files, which were read from where the last round stopped.
   */
  events: Array<LogEvent & { window: EventWindow }>;
}

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

/** A user name or path as it is safe to store and show. */
export function clean(text: string, max: number): string {
  // eslint-disable-next-line no-control-regex
  const s = text.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  return s.length > max ? s.slice(0, max) : s;
}

function offsetMinutes(z: string): number {
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(z.trim());
  if (!m) return 0;
  const sign = m[1] === "-" ? -1 : 1;
  return sign * (Number(m[2]) * 60 + Number(m[3]));
}

/** Reads an address that may come with a port, brackets or a trailing dot. */
export function ipFromToken(token: string | undefined): string | null {
  if (!token) return null;
  let t = token.trim().replace(/^["'<(]+|["'>),;.]+$/g, "");
  const bracket = /^\[([^\]]+)\](?::\d+)?$/.exec(t);
  if (bracket) t = bracket[1]!;
  else if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(t))
    t = t.slice(0, t.lastIndexOf(":"));
  return parseIp(t)?.text ?? null;
}

const SYSLOG_RE =
  /^(?:(\d{9,11}(?:\.\d+)?)|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))|([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})) (\S+) ([^\s[:]+)(?:\[(\d+)\])?: (.*)$/;

export interface SyslogLine {
  at: number;
  ident: string;
  pid: string;
  message: string;
}

/** Splits a journal (short-unix), RFC 3339 or classic syslog line. */
export function parseSyslog(
  line: string,
  nowMs: number,
  tzOffsetMinutes: number,
): SyslogLine | null {
  const m = SYSLOG_RE.exec(line);
  if (!m) return null;
  let at: number;
  if (m[1]) {
    at = Math.round(Number(m[1]) * 1000);
  } else if (m[2]) {
    at = Date.parse(m[2]);
  } else {
    // "Dec 10 15:25:01" has no year and no zone: the host's zone and the
    // year that puts it closest to now.
    const month = MONTHS[m[3]!];
    if (month === undefined) return null;
    const year = new Date(nowMs).getUTCFullYear();
    const build = (y: number) =>
      Date.UTC(
        y,
        month,
        Number(m[4]),
        Number(m[5]),
        Number(m[6]),
        Number(m[7]),
      ) -
      tzOffsetMinutes * 60_000;
    at = build(year);
    if (at > nowMs + 2 * 86_400_000) at = build(year - 1);
  }
  if (!Number.isFinite(at)) return null;
  return { at, ident: m[9]!, pid: m[10] ?? "", message: m[11]! };
}

/** The sshd form of parseSyslog: null for lines from other programs. */
export function parseSyslogLine(
  line: string,
  nowMs: number,
  tzOffsetMinutes: number,
): { at: number; pid: string; message: string } | null {
  const s = parseSyslog(line, nowMs, tzOffsetMinutes);
  if (!s || !/^sshd(?:-session|-auth)?$/.test(s.ident)) return null;
  return { at: s.at, pid: `${s.ident}:${s.pid}`, message: s.message };
}

/** `docker logs --timestamps` puts an RFC 3339 time with nanoseconds first. */
export function splitDockerLine(
  line: string,
): { at: number; rest: string } | null {
  const m =
    /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2}) (.*)$/.exec(
      line,
    );
  if (!m) return null;
  const at = Date.parse(
    `${m[1]}.${(m[2] ?? "0").padEnd(3, "0").slice(0, 3)}${m[3]}`,
  );
  return Number.isFinite(at) ? { at, rest: m[4]! } : null;
}

// ---------------------------------------------------------------- SSH

type SshMatch = {
  ip: string;
  kind: EventKind;
  user?: string;
  /** A failed auth try, of which one connection can make several. */
  fail?: boolean;
};

const SSH_PATTERNS: Array<[RegExp, (m: RegExpExecArray) => SshMatch]> = [
  [
    /^Accepted (\S+) for (\S+) from (\S+) port \d+/,
    (m) => ({ ip: m[3]!, kind: "login", user: `${m[2]} (${m[1]})` }),
  ],
  [
    /^Failed (?:password|keyboard-interactive\/pam) for invalid user (.*?) from (\S+) port \d+/,
    (m) => ({ ip: m[2]!, kind: "invalid", user: m[1], fail: true }),
  ],
  [
    /^Failed (?:password|keyboard-interactive\/pam) for (\S+) from (\S+) port \d+/,
    (m) => ({ ip: m[2]!, kind: "password", user: m[1], fail: true }),
  ],
  [
    /^Invalid user (.*?) from (\S+)(?: port \d+)?\s*$/,
    (m) => ({ ip: m[2]!, kind: "invalid", user: m[1] }),
  ],
  [
    /^(?:Connection closed by|Disconnected from) invalid user (.*?) (\S+) port \d+/,
    (m) => ({ ip: m[2]!, kind: "invalid", user: m[1] }),
  ],
  [
    /^(?:Connection closed by|Disconnected from) authenticating user (\S+) (\S+) port \d+ \[preauth\]/,
    (m) => ({ ip: m[2]!, kind: "preauth", user: m[1] }),
  ],
  [
    /^(?:Did not receive identification string from|Unable to negotiate with) (\S+)/,
    (m) => ({ ip: m[1]!, kind: "probe" }),
  ],
  [
    /^(?:banner exchange|kex_exchange_identification): Connection from (\S+) port \d+/,
    (m) => ({ ip: m[1]!, kind: "probe" }),
  ],
  [
    /^error: kex_exchange_identification: .* from (\S+) port \d+/,
    (m) => ({ ip: m[1]!, kind: "probe" }),
  ],
];

/** What one sshd message says: who, from where and how it went, or null. */
export function matchSsh(
  message: string,
): (SshMatch & { user: string }) | null {
  for (const [re, toMatch] of SSH_PATTERNS) {
    const m = re.exec(message);
    if (!m) continue;
    const match = toMatch(m);
    const ip = parseIp(match.ip);
    if (!ip) return null;
    return { ...match, ip: ip.text, user: clean(match.user ?? "", 64) };
  }
  return null;
}

const KIND_RANK: Partial<Record<EventKind, number>> = {
  login: 6,
  password: 5,
  invalid: 4,
  preauth: 3,
  probe: 2,
};

/**
 * Turns sshd lines into events, one per connection (sshd process and
 * address). A connection counts once, or once per wrong password when it
 * tried several. Successful logins are kept apart as `login`.
 */
export function parseSshLines(
  lines: string[],
  nowMs: number,
  tzOffsetMinutes = 0,
): LogEvent[] {
  const byConnection = new Map<
    string,
    { at: number; ip: string; kind: EventKind; user: string; fails: number }
  >();
  const logins: LogEvent[] = [];
  for (const line of lines) {
    const parsed = parseSyslogLine(line, nowMs, tzOffsetMinutes);
    if (!parsed) continue;
    const match = matchSsh(parsed.message);
    if (!match) continue;
    const { ip, user } = match;
    if (match.kind === "login") {
      logins.push({
        at: parsed.at,
        ip,
        kind: "login",
        detail: user,
        source: "sshd",
        count: 1,
      });
      continue;
    }
    const key = `${parsed.pid}|${ip}`;
    const seen = byConnection.get(key);
    if (!seen) {
      byConnection.set(key, {
        at: parsed.at,
        ip,
        kind: match.kind,
        user,
        fails: match.fail ? 1 : 0,
      });
    } else {
      if (match.fail) seen.fails += 1;
      if ((KIND_RANK[match.kind] ?? 0) > (KIND_RANK[seen.kind] ?? 0))
        seen.kind = match.kind;
      if (!seen.user && user) seen.user = user;
      seen.at = Math.max(seen.at, parsed.at);
    }
  }
  const events: LogEvent[] = [...logins];
  for (const c of byConnection.values()) {
    events.push({
      at: c.at,
      ip: c.ip,
      kind: c.kind,
      detail: c.kind === "probe" ? "" : c.user,
      source: "sshd",
      count: Math.max(1, c.fails),
    });
  }
  return events;
}

// ---------------------------------------------------------------- Web

const CLF_RE =
  /^(?:\S+ )?(\[?[0-9a-fA-F:.]+\]?) \S+ \S+ \[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\] "(?:[A-Z]+ )?(\S*)[^"]*" (\d{3}) /;
const COUNTED_STATUS = new Set([400, 401, 403, 404, 405, 444]);
const IGNORED_PATHS =
  /^\/(?:favicon\.ico|robots\.txt|apple-touch-icon[^/]*\.png|\.well-known\/acme-challenge\/.*)$/i;

function httpEvent(
  at: number,
  rawIp: string,
  rawPath: string,
  status: number,
  source: string,
): LogEvent | null {
  if (!COUNTED_STATUS.has(status) || !Number.isFinite(at)) return null;
  const ip = ipFromToken(rawIp);
  if (!ip) return null;
  const path = clean(rawPath.split("?")[0] || "/", 120) || "/";
  if (IGNORED_PATHS.test(path)) return null;
  return { at, ip, kind: "http", detail: path, source, count: 1 };
}

/** One access log line from Traefik (common log format or JSON), nginx, Apache or Caddy (JSON). */
export function parseHttpLine(line: string, source = "web"): LogEvent | null {
  const brace = line.indexOf("{");
  if (brace >= 0 && brace < 40 && line.trimEnd().endsWith("}")) {
    try {
      const j = JSON.parse(line.slice(brace)) as Record<string, unknown>;
      const req = (j.request ?? {}) as Record<string, unknown>;
      const ip =
        j.ClientHost ??
        j.client_ip ??
        req.client_ip ??
        req.remote_ip ??
        j.remote_addr;
      const path = j.RequestPath ?? req.uri ?? j.uri ?? j.request_uri;
      const status = Number(j.DownstreamStatus ?? j.status);
      const time = j.StartUTC ?? j.time ?? j.ts ?? j.time_iso8601;
      const at =
        typeof time === "number"
          ? time < 1e12
            ? time * 1000
            : time
          : Date.parse(String(time ?? ""));
      if (typeof ip === "string" && typeof path === "string") {
        return httpEvent(at, ip, path, status, source);
      }
    } catch {
      // Not JSON after all.
    }
    return null;
  }
  const m = CLF_RE.exec(line);
  if (!m) return null;
  const month = MONTHS[m[3]!];
  if (month === undefined) return null;
  const at =
    Date.UTC(
      Number(m[4]),
      month,
      Number(m[2]),
      Number(m[5]),
      Number(m[6]),
      Number(m[7]),
    ) -
    offsetMinutes(m[8]!) * 60_000;
  return httpEvent(at, m[1]!, m[9]!, Number(m[10]), source);
}

/** Keeps the requests that got a 4xx answer: the paths scanners try, like /wp-login.php or /.env. */
export function parseHttpLines(lines: string[], source = "web"): LogEvent[] {
  return lines
    .map((l) => parseHttpLine(l, source))
    .filter((e): e is LogEvent => e !== null);
}

// ---------------------------------------------------------------- Mail

interface Rule {
  /** Shown as the source, after "mail:" or "app:". */
  name: string;
  re: RegExp;
  ip: (m: RegExpExecArray) => string | undefined;
  user?: (m: RegExpExecArray) => string | undefined;
  count?: (m: RegExpExecArray) => number;
}

/** Failed logins on mail servers, as their fail2ban filters know them. */
export const MAIL_RULES: Rule[] = [
  {
    // warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=info@example.com
    name: "Postfix",
    re: /warning: [-._\w]+\[([0-9a-fA-F:.]+)\]: SASL [-\w]+ authentication failed(?:.*?sasl_username=(\S+))?/,
    ip: (m) => m[1],
    user: (m) => m[2],
  },
  {
    // imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 15 secs): user=<info@example.com>, method=PLAIN, rip=203.0.113.7, lip=10.0.0.2
    name: "Dovecot",
    re: /(?:imap|pop3|submission|managesieve)-login: .*?\(auth failed(?:, (\d+) attempts)?[^)]*\)(?:.*?user=<([^>]*)>)?.*?rip=([0-9a-fA-F:.]+)/,
    ip: (m) => m[3],
    user: (m) => m[2],
    count: (m) => Number(m[1] ?? 1) || 1,
  },
  {
    // dovecot_login authenticator failed for (User) [203.0.113.7]:53204: 535 Incorrect authentication data (set_id=info@example.com)
    name: "Exim",
    re: /authenticator failed for .*?\[([0-9a-fA-F:.]+)\](?::\d+)?.*?(?:\(set_id=([^)]+)\))?$/,
    ip: (m) => m[1],
    user: (m) => m[2],
  },
];

/** Failed logins in web apps, as their own docs give them for fail2ban. */
export const APP_RULES: Rule[] = [
  {
    // [vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.7. Username: me@example.com.
    name: "Vaultwarden",
    re: /Username or password is incorrect\. Try again\. IP: ([0-9a-fA-F:.]+?)\.? Username: (.*?)\.?\s*$/,
    ip: (m) => m[1],
    user: (m) => m[2],
  },
  {
    name: "Vaultwarden",
    re: /Invalid TOTP code!.*?IP: ([0-9a-fA-F:.]+?)\.?\s*$/,
    ip: (m) => m[1],
  },
  {
    // Failed authentication attempt for admin from 203.0.113.7:51234: invalid credentials
    name: "Gitea",
    re: /Failed authentication attempt for (\S+) from (\S+?):?(?: |$)/,
    ip: (m) => m[2],
    user: (m) => m[1],
  },
  {
    // Login attempt or request with invalid authentication from host.example (203.0.113.7). Requested URL: '/auth/login_flow/...'
    name: "Home Assistant",
    re: /Login attempt or request with invalid authentication from (\S+)(?: \(([0-9a-fA-F:.]+)\))?/,
    ip: (m) => m[2] ?? m[1],
  },
  {
    // Authentication request for "admin" has been denied (IP: "203.0.113.7").
    name: "Jellyfin",
    re: /Authentication request for "?(.*?)"? has been denied \(IP: "?([0-9a-fA-F:.]+)"?\)/,
    ip: (m) => m[2],
    user: (m) => m[1],
  },
  {
    // pvedaemon[1234]: authentication failure; rhost=::ffff:203.0.113.7 user=root@pam msg=...
    name: "Proxmox VE",
    re: /authentication failure; rhost=(\S+) user=(\S+)/,
    ip: (m) => m[1],
    user: (m) => m[2],
  },
  {
    // {"remoteAddr":"203.0.113.7",..."message":"Login failed: admin (Remote IP: 203.0.113.7)"}
    name: "Nextcloud",
    re: /Login failed: '?([^'(]*?)'? \(Remote IP: '?([0-9a-fA-F:.]+)'?\)/,
    ip: (m) => m[2],
    user: (m) => m[1],
  },
];

function applyRules(
  text: string,
  at: number,
  rules: Rule[],
  kind: EventKind,
  prefix: string,
): LogEvent | null {
  for (const rule of rules) {
    const m = rule.re.exec(text);
    if (!m) continue;
    const ip = ipFromToken(rule.ip(m));
    if (!ip) return null;
    return {
      at,
      ip,
      kind,
      detail: clean(rule.user?.(m) ?? "", 64),
      source: `${prefix}:${rule.name}`,
      count: rule.count?.(m) ?? 1,
    };
  }
  return null;
}

export function parseMailLine(text: string, at: number): LogEvent | null {
  return applyRules(text, at, MAIL_RULES, "mail", "mail");
}

export function parseAppLine(text: string, at: number): LogEvent | null {
  return applyRules(text, at, APP_RULES, "app", "app");
}

// ---------------------------------------------------------------- Firewall

const FW_DROP =
  /\b(?:BLOCK|DROP|DROPPED|REJECT|REJECTED|DENY|DENIED)\b|_(?:DROP|REJECT)\b/i;

/**
 * A packet the firewall logged and dropped: ufw ([UFW BLOCK]), firewalld
 * (filter_IN_public_REJECT) or an iptables/nftables LOG rule with a prefix
 * that says it drops. Allowed or audited packets are skipped.
 */
export function parseFirewallLine(text: string, at: number): LogEvent | null {
  if (
    !text.includes("SRC=") ||
    !FW_DROP.test(text) ||
    /UFW (?:ALLOW|AUDIT)/.test(text)
  )
    return null;
  const src = /\bSRC=(\S+)/.exec(text);
  const ip = ipFromToken(src?.[1]);
  if (!ip) return null;
  const proto = /\bPROTO=(\S+)/.exec(text)?.[1]?.toUpperCase() ?? "";
  const port = /\bDPT=(\d+)/.exec(text)?.[1];
  return {
    at,
    ip,
    kind: "firewall",
    detail: clean(port ? `${proto} ${port}` : proto || "IP", 24),
    source: "firewall",
    count: 1,
  };
}

// ---------------------------------------------------------------- Custom

/**
 * Reads the custom sources in a host's settings, one per line:
 *
 *   Name | docker:container | pattern
 *   Name | file:/var/log/app.log | pattern
 *   Name | journal:unit | pattern
 *
 * The pattern is a JavaScript regular expression with a named group `ip` and
 * optionally `user`. Lines starting with # are comments. Answers the sources
 * and the line numbers it could not read.
 */
export function parseCustomSources(raw: unknown): {
  sources: CustomSource[];
  invalid: number[];
} {
  const sources: CustomSource[] = [];
  const invalid: number[] = [];
  if (typeof raw !== "string") return { sources, invalid };
  raw.split("\n").forEach((line, i) => {
    const text = line.trim();
    if (!text || text.startsWith("#")) return;
    const first = text.indexOf("|");
    const second = first < 0 ? -1 : text.indexOf("|", first + 1);
    if (second < 0 || sources.length >= 10) return invalid.push(i + 1);
    const name = clean(text.slice(0, first), 32);
    const [type, ...rest] = text
      .slice(first + 1, second)
      .trim()
      .split(":");
    const target = rest.join(":").trim();
    const patternText = text.slice(second + 1).trim();
    const okTarget =
      (type === "docker" &&
        /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(target)) ||
      (type === "journal" &&
        /^[A-Za-z0-9@][A-Za-z0-9@._:-]{0,127}$/.test(target)) ||
      // eslint-disable-next-line no-control-regex
      (type === "file" &&
        /^\/[^\u0000-\u001f\u007f]{1,500}$/.test(target) &&
        !target.split("/").includes(".."));
    if (!name || !okTarget || !patternText || patternText.length > 300)
      return invalid.push(i + 1);
    try {
      const pattern = new RegExp(patternText);
      if (!/\(\?<ip>/.test(patternText)) return invalid.push(i + 1);
      sources.push({
        name,
        type: type as CustomSource["type"],
        target,
        pattern,
      });
    } catch {
      invalid.push(i + 1);
    }
  });
  return { sources, invalid };
}

export function parseCustomLine(
  source: CustomSource,
  text: string,
  at: number,
): LogEvent | null {
  const m = source.pattern.exec(text);
  const ip = ipFromToken(m?.groups?.ip);
  if (!m || !ip) return null;
  return {
    at,
    ip,
    kind: "custom",
    detail: clean(m.groups?.user ?? "", 64),
    source: `custom:${source.name}`,
    count: 1,
  };
}

// ---------------------------------------------------------------- Script output

export type Section =
  | { tag: "ssh" | "mail" | "fw" | "app"; via: "journal" | "file" }
  | { tag: "web"; via: "file" | "docker"; label: string }
  | { tag: "app" | "mail"; via: "docker"; label: string }
  | { tag: "custom"; index: number; via: "journal" | "file" | "docker" }
  | { tag: "trap"; via: "journal" | "docker"; label: string }
  | { tag: "pot"; via: "file" | "docker"; label: string };

/**
 * Reads `<tag> <via> [label]` from an AG:SRC line: the section that follows,
 * and how the Hosts list names it. Null for a section this version can't read.
 */
export function readSection(
  value: string,
  custom: CustomSource[],
): { section: Section | null; source: string } {
  const [what, via, ...label] = value.split(" ");
  const name = label.join(" ");
  if (what === "custom") {
    const index = Number(name);
    const src = custom[index];
    return src
      ? {
          section: {
            tag: "custom",
            index,
            via: via as "journal" | "file" | "docker",
          },
          source: `custom: ${src.name}`,
        }
      : { section: null, source: "custom" };
  }
  if (what === "pot" && (via === "file" || via === "docker")) {
    return {
      section: { tag: "pot", via, label: name || "cowrie" },
      source: `honeypot: ${name || via}`,
    };
  }
  if (what === "trap" && (via === "journal" || via === "docker")) {
    return {
      section: { tag: "trap", via, label: name || "endlessh" },
      source: `trap: ${name || via}`,
    };
  }
  if (what === "web" && (via === "file" || via === "docker")) {
    return {
      section: { tag: "web", via, label: name },
      source: `web: ${name}`,
    };
  }
  if ((what === "app" || what === "mail") && via === "docker") {
    return {
      section: { tag: what, via, label: name },
      source: `${what}: ${name}`,
    };
  }
  if (
    (what === "ssh" || what === "mail" || what === "fw" || what === "app") &&
    (via === "journal" || via === "file")
  ) {
    return {
      section: { tag: what, via },
      source: `${what === "fw" ? "firewall" : what}: ${name || via}`,
    };
  }
  return { section: null, source: "" };
}

/** Whether a line is the journal saying the user may not read it. */
export function isJournalPermissionLine(line: string): boolean {
  return /insufficient permissions|No journal files were opened/i.test(line);
}

/** One line of a section other than ssh, which needs the whole connection. */
export function parseSectionLine(
  section: Section,
  line: string,
  nowMs: number,
  tz: number,
  custom: CustomSource[],
): LogEvent | null {
  if (section.tag === "ssh") return null;
  if (section.tag === "pot") {
    const docker = section.via === "docker" ? splitDockerLine(line) : null;
    if (section.via === "docker" && !docker) return null;
    const name = section.label.split("/").pop() || section.label;
    return parsePotLine(
      docker ? docker.rest : line,
      docker ? docker.at : null,
      `pot:${name}`.slice(0, 48),
    );
  }
  if (section.tag === "trap") {
    // Live mode: a bot coming in. Stays are counted by the readings.
    const docker = section.via === "docker" ? splitDockerLine(line) : null;
    const sys = docker ? null : parseSyslog(line, nowMs, tz);
    const at = docker?.at ?? sys?.at;
    const hit = at ? parseTrapLine(docker?.rest ?? sys?.message ?? "") : null;
    return hit?.type === "accept" && at
      ? {
          at,
          ip: hit.ip,
          kind: "tarpit",
          detail: "",
          source: `trap:${section.label}`.slice(0, 48),
          count: 1,
        }
      : null;
  }
  if (section.tag === "web") {
    const name = section.label.split("/").pop() || section.label;
    const docker = section.via === "docker" ? splitDockerLine(line) : null;
    return parseHttpLine(docker ? docker.rest : line, `web:${name}`);
  }
  if (section.tag === "custom") {
    const src = custom[section.index];
    if (!src) return null;
    const docker = section.via === "docker" ? splitDockerLine(line) : null;
    const sys = docker ? null : parseSyslog(line, nowMs, tz);
    const at = docker?.at ?? sys?.at ?? nowMs;
    return parseCustomLine(src, docker?.rest ?? sys?.message ?? line, at);
  }
  if (section.via === "docker") {
    const docker = splitDockerLine(line);
    if (!docker) return null;
    return section.tag === "app"
      ? parseAppLine(docker.rest, docker.at)
      : parseMailLine(docker.rest, docker.at);
  }
  const sys = parseSyslog(line, nowMs, tz);
  if (!sys) return null;
  if (section.tag === "fw") return parseFirewallLine(sys.message, sys.at);
  if (section.tag === "mail") return parseMailLine(sys.message, sys.at);
  return parseAppLine(sys.message, sys.at);
}

/** Splits the collect script's output into its sections and parses each. */
export function parseCollectOutput(
  stdout: string,
  fallbackNowMs: number,
  custom: CustomSource[] = [],
): CollectOutput {
  const out: CollectOutput = {
    now: null,
    tzOffsetMinutes: 0,
    sshClient: null,
    sshServer: null,
    addresses: [],
    bootId: null,
    users: null,
    sshd: {},
    sshdSource: null,
    fail2ban: null,
    root: null,
    fwTools: null,
    fail2banBans: null,
    crowdsec: null,
    sudo: null,
    uid0: [],
    keyScan: null,
    keys: {},
    keysUnreadable: [],
    sudoers: null,
    trapClosed: [],
    portsVia: null,
    listen: [],
    dockerPorts: null,
    firewall: null,
    dockerUser: null,
    sessions: null,
    updates: null,
    sources: [],
    warnings: [],
    files: {},
    events: [],
  };
  // Header lines come first, so the clock is known before any log line.
  const lines = stdout.split("\n");
  for (const line of lines) {
    if (!line.startsWith("AG:")) continue;
    const [tag, ...rest] = line.slice(3).split(" ");
    const value = rest.join(" ").trim();
    if (tag === "NOW") {
      const n = Number(value);
      out.now = Number.isFinite(n) && n > 0 ? n : null;
    } else if (tag === "TZ") {
      out.tzOffsetMinutes = offsetMinutes(value);
    }
  }
  const nowMs = out.now ? out.now * 1000 : fallbackNowMs;
  const tz = out.tzOffsetMinutes;

  let section: Section | null = null;
  const ssh: Record<"time" | "offset", string[]> = { time: [], offset: [] };
  const crowdsecLines: string[] = [];
  const push = (e: LogEvent | null, window: EventWindow) => {
    if (e) out.events.push({ ...e, window });
  };

  for (const line of lines) {
    if (line.startsWith("AG:")) {
      const [tag, ...rest] = line.slice(3).split(" ");
      const value = rest.join(" ").trim();
      if (tag === "SSH") {
        const [client, , server] = value.split(/\s+/);
        out.sshClient = ipFromToken(client);
        out.sshServer = ipFromToken(server);
      } else if (tag === "USERS") {
        out.users = value
          .split(/\s+/)
          .filter((u) => /^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(u))
          .slice(0, 200);
      } else if (tag === "SSHD") {
        const [key, ...rest] = value.split(" ");
        if (key && /^[a-z]+$/.test(key) && Object.keys(out.sshd).length < 40)
          out.sshd[key] ??= rest.join(" ").toLowerCase().slice(0, 64);
      } else if (tag === "SSHDSRC") {
        out.sshdSource =
          value === "sshd" ? "sshd" : value === "config" ? "config" : null;
      } else if (tag === "F2B") {
        out.fail2ban =
          value === "active" || value === "inactive" || value === "none"
            ? value
            : null;
      } else if (tag === "ROOT") {
        out.root = value === "1";
      } else if (tag === "FWTOOLS") {
        const words = value.split(/\s+/);
        const pm = words.find((w) => w.startsWith("pm="))?.slice(3) ?? "";
        out.fwTools = {
          nft: words.includes("nft"),
          ipset: words.includes("ipset"),
          pm: /^(apt-get|dnf|yum|zypper|apk|pacman)$/.test(pm) ? pm : null,
        };
      } else if (tag === "F2BJAIL") {
        if (/^[A-Za-z0-9_.-]{1,64}$/.test(value)) {
          out.fail2banBans ??= {};
          out.fail2banBans[value] ??= [];
        }
      } else if (tag === "F2BIP") {
        const [jail, addr] = value.split(" ");
        const ip = parseIp(addr ?? "");
        const list = jail ? out.fail2banBans?.[jail] : undefined;
        const text = ip
          ? ip.text
          : /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(addr ?? "")
            ? addr!
            : null;
        if (list && text && list.length < 2000 && !list.includes(text))
          list.push(text);
      } else if (tag === "CS") {
        const [state, via] = value.split(" ");
        if (state === "active" || state === "inactive" || state === "none")
          out.crowdsec = {
            state,
            via:
              via === "host" || /^docker:[A-Za-z0-9_.-]{1,128}$/.test(via ?? "")
                ? via!
                : null,
            decisions: null,
          };
      } else if (tag === "CSD") {
        if (crowdsecLines.length < 2001) crowdsecLines.push(rest.join(" "));
      } else if (tag === "SUDO") {
        out.sudo = {};
        for (const part of value.split(/\s+/)) {
          const [group, members] = part.split(":");
          if (group && /^(sudo|wheel|admin)$/.test(group))
            out.sudo[group] = (members ?? "")
              .split(",")
              .filter((u) => /^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(u))
              .slice(0, 100);
        }
      } else if (tag === "UID0") {
        if (/^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(value) && out.uid0.length < 20)
          out.uid0.push(value);
      } else if (tag === "KEYSCAN") {
        out.keyScan =
          value === "*" || /^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(value)
            ? value
            : null;
      } else if (tag === "KEY") {
        const [user, hash, comment] = value.split(" ");
        if (
          user &&
          /^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(user) &&
          /^\d{1,12}$/.test(hash ?? "") &&
          Object.keys(out.keys).length < 500
        ) {
          const list = (out.keys[user] ??= []);
          const entry = `${hash} ${clean(comment ?? "", 48)}`.trim();
          if (list.length < 50 && !list.includes(entry)) list.push(entry);
        }
      } else if (tag === "KEYSNOREAD") {
        if (
          /^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(value) &&
          !out.keysUnreadable.includes(value)
        )
          out.keysUnreadable.push(value);
      } else if (tag === "SUDOERS") {
        out.sudoers = /^\d{1,12}$/.test(value) ? value : null;
      } else if (tag === "BOOT") {
        out.bootId = /^[0-9a-f-]{8,64}$/i.test(value) ? value : null;
      } else if (tag === "ADDR") {
        out.addresses = value
          .split(/\s+/)
          .map((a) => ipFromToken(a))
          .filter((a): a is string => !!a);
      } else if (tag === "FILE") {
        const [ino, off, ...path] = value.split(" ");
        const n = Number(off);
        if (ino && Number.isFinite(n) && path.length)
          out.files[path.join(" ")] = { ino, off: n };
      } else if (tag === "SRC") {
        // AG:SRC <tag> <via> [label]
        const read = readSection(value, custom);
        section = read.section;
        if (read.source) out.sources.push(read.source);
      } else if (tag === "PORTS") {
        out.portsVia =
          value === "ss" || value === "proc" || value === "none" ? value : null;
      } else if (tag === "LISTEN") {
        const [proto, local, proc] = value.split(" ");
        const sock = splitSocket(local ?? "");
        if (
          sock &&
          (proto === "tcp" || proto === "udp") &&
          out.listen.length < 400 &&
          !out.listen.some(
            (l) =>
              l.proto === proto &&
              l.port === sock.port &&
              l.address === sock.address,
          )
        )
          out.listen.push({
            proto,
            ...sock,
            process:
              proc && proc !== "-"
                ? clean(proc.replace(/[^\w.@+-]/g, ""), 32) || null
                : null,
          });
      } else if (tag === "PTCP") {
        const sock = procSocket(value.split(" ")[0] ?? "");
        if (
          sock &&
          out.listen.length < 400 &&
          !out.listen.some(
            (l) =>
              l.proto === "tcp" &&
              l.port === sock.port &&
              l.address === sock.address,
          )
        )
          out.listen.push({ proto: "tcp", ...sock, process: null });
      } else if (tag === "DOCKERPS") {
        out.dockerPorts ??= [];
      } else if (tag === "DPORT") {
        const bar = value.indexOf("|");
        const name = value.slice(0, bar);
        if (bar > 0 && /^[A-Za-z0-9_.-]{1,128}$/.test(name)) {
          out.dockerPorts ??= [];
          for (const p of parseDockerPorts(name, value.slice(bar + 1)))
            if (out.dockerPorts.length < 400) out.dockerPorts.push(p);
        }
      } else if (tag === "FW") {
        const word = (k: string) =>
          new RegExp(`\\b${k}=(\\w+)`).exec(value)?.[1] ?? null;
        const ufw = word("ufw");
        const fwd = word("firewalld");
        out.firewall = {
          ufw:
            ufw === "active" || ufw === "inactive" || ufw === "none"
              ? ufw
              : null,
          firewalld:
            fwd === "running" || fwd === "stopped" || fwd === "none"
              ? fwd
              : null,
        };
      } else if (tag === "DOCKERUSER") {
        out.dockerUser = /^\d{1,6}$/.test(value) ? Number(value) : null;
      } else if (tag === "WHO") {
        out.sessions ??= [];
      } else if (tag === "SESS") {
        out.sessions ??= [];
        const s = parseWhoLine(value, nowMs, tz);
        if (s && out.sessions.length < 100) out.sessions.push(s);
      } else if (tag === "UPD") {
        const [manager, total, sec, auto, reboot, lists] = value.split(" ");
        const num = (v: string | undefined) =>
          v !== undefined && /^\d{1,7}$/.test(v) ? Number(v) : null;
        const flag = (v: string | undefined) =>
          v === "1" ? true : v === "0" ? false : null;
        if (
          manager &&
          /^(apt|dnf|yum|zypper|apk|pacman)$/.test(manager) &&
          num(total) !== null
        )
          out.updates = {
            manager,
            total: num(total)!,
            security: num(sec),
            auto: flag(auto),
            reboot: flag(reboot),
            listsAt: /^\d{9,11}$/.test(lists ?? "")
              ? Number(lists) * 1000
              : null,
          };
      } else if (tag === "WARN") {
        if (!out.warnings.includes(value)) out.warnings.push(value);
      }
      continue;
    }
    if (isJournalPermissionLine(line)) {
      if (!out.warnings.includes("journal-permission"))
        out.warnings.push("journal-permission");
      continue;
    }
    if (!section || !line) continue;
    const window: EventWindow = section.via === "file" ? "offset" : "time";
    if (section.tag === "trap") {
      const docker = section.via === "docker" ? splitDockerLine(line) : null;
      const sys = docker ? null : parseSyslog(line, nowMs, tz);
      const at = docker?.at ?? sys?.at;
      const hit = at ? parseTrapLine(docker?.rest ?? sys?.message ?? "") : null;
      if (!hit || !at) continue;
      if (hit.type === "accept")
        push(
          {
            at,
            ip: hit.ip,
            kind: "tarpit",
            detail: "",
            source: `trap:${section.label}`.slice(0, 48),
            count: 1,
          },
          window,
        );
      else if (out.trapClosed.length < 20_000)
        out.trapClosed.push({ at, ip: hit.ip, seconds: hit.seconds, window });
      continue;
    }
    if (section.tag === "ssh") ssh[window].push(line);
    else push(parseSectionLine(section, line, nowMs, tz, custom), window);
  }
  for (const window of ["time", "offset"] as const) {
    for (const e of parseSshLines(ssh[window], nowMs, tz))
      out.events.push({ ...e, window });
  }
  if (out.crowdsec && crowdsecLines.length)
    out.crowdsec.decisions = parseCrowdsecRaw(crowdsecLines, nowMs);
  return out;
}

/** Folds events with the same address, kind, detail and source into one row. */
export function aggregate<T extends LogEvent>(events: T[]): T[] {
  const rows = new Map<string, T>();
  for (const e of events) {
    const key = `${e.ip}|${e.kind}|${e.detail}|${e.source}`;
    const row = rows.get(key);
    if (row) {
      row.count += e.count;
      row.at = Math.max(row.at, e.at);
    } else {
      rows.set(key, { ...e });
    }
  }
  return [...rows.values()];
}
