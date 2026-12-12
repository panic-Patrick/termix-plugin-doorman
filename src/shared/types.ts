/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
/** Shapes the routes answer with, shared by the backend and the frontend. */

export const RANGES = ["1h", "24h", "7d", "30d"] as const;
export type Range = (typeof RANGES)[number];

export const RANGE_MS: Record<Range, number> = {
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
};

/** Timeline bars for each range: 12 x 5 min, 24 x 1 h, 28 x 6 h, 30 x 1 day. */
export const BUCKET_MS: Record<Range, number> = {
  "1h": 5 * 60_000,
  "24h": 3_600_000,
  "7d": 6 * 3_600_000,
  "30d": 86_400_000,
};

/** What the tab can be narrowed to, and the event kinds each stands for. */
export const CATEGORIES = [
  "all",
  "ssh",
  "web",
  "mail",
  "app",
  "firewall",
  "custom",
  "trap",
] as const;
export type Category = (typeof CATEGORIES)[number];

export const CATEGORY_KINDS: Record<Category, readonly string[]> = {
  all: [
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
  ],
  ssh: ["password", "invalid", "preauth", "probe"],
  web: ["http"],
  mail: ["mail"],
  app: ["app"],
  firewall: ["firewall"],
  custom: ["custom"],
  trap: ["tarpit", "honeypot"],
};

/** The services an address can try a login on, for spotting targeted attacks. */
export const SERVICE_GROUPS = {
  ssh: ["password", "invalid", "preauth"],
  web: ["http"],
  mail: ["mail"],
  app: ["app"],
  custom: ["custom"],
} as const;
export type ServiceGroup = keyof typeof SERVICE_GROUPS;

/** An address that tries this many different services counts as targeted. */
export const TARGETED_MIN_GROUPS = 2;

/** The services a set of event kinds stands for, in a fixed order. */
export function serviceGroups(kinds: Iterable<string>): ServiceGroup[] {
  const set = new Set(kinds);
  return (Object.keys(SERVICE_GROUPS) as ServiceGroup[]).filter((g) =>
    SERVICE_GROUPS[g].some((k) => set.has(k)),
  );
}

/** Whether an address that tried these kinds looks like it went for the host. */
export function isTargeted(
  kinds: Iterable<string>,
  scanner: string | null | undefined,
): boolean {
  return !scanner && serviceGroups(kinds).length >= TARGETED_MIN_GROUPS;
}

/** A honeypot login keeps the user and the password, split by a tab. */
export function splitCredentials(detail: string): {
  user: string;
  password: string;
} {
  const i = detail.indexOf("\t");
  return i < 0
    ? { user: detail, password: "" }
    : { user: detail.slice(0, i), password: detail.slice(i + 1) };
}

export interface CountRow {
  key: string;
  count: number;
}

export interface PairRow {
  country: string;
  hostId: number;
  count: number;
}

export interface IpRow {
  ip: string;
  country: string | null;
  count: number;
  lastAt: number;
  /** How many of the shown hosts it tried. */
  hosts: number;
}

export interface EventRow {
  at: number;
  hostId: number;
  ip: string;
  country: string | null;
  kind: string;
  detail: string;
  /** "sshd", "web:nginx", "mail:Postfix", "app:Vaultwarden", "firewall", "custom:Name". */
  source: string;
  count: number;
}

export interface TimelinePoint {
  t: number;
  count: number;
}

export interface BanRow {
  id: number;
  hostId: number;
  /** An address, or a network like 45.155.205.0/24. */
  ip: string;
  country: string | null;
  method: string;
  createdBy: string;
  createdAt: number;
  /** When the block lifts itself, null for never. */
  expiresAt: number | null;
  /** "manual", or "auto" when the automatic rules set it. */
  reason: "manual" | "auto";
}

/** How long a block lasts, from the tab's choice. */
export const BAN_DURATIONS = ["forever", "1h", "24h", "7d", "30d"] as const;
export type BanDuration = (typeof BAN_DURATIONS)[number];
export const BAN_DURATION_MS: Record<BanDuration, number | null> = {
  forever: null,
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
};

/** A block as the tab shows it: with the last check on its host. */
export interface BanView extends BanRow {
  check: BanCheck | null;
}

export interface HostState {
  id: number;
  name: string;
  /** Where the host is on the globe, from its address or its setting. */
  country: string | null;
  lon: number | null;
  lat: number | null;
  attempts: number;
  lastCollectAt: number | null;
  lastError: string | null;
  warnings: string[];
  sources: string[];
}

export interface Summary {
  range: Range;
  category: Category;
  since: number;
  now: number;
  bucketMs: number;
  attempts: number;
  ips: number;
  countries: number;
  kinds: CountRow[];
  hosts: HostState[];
  /** Every watched host the caller can see, whatever the host filter. */
  watched: Array<{ id: number; name: string }>;
  byCountry: Array<CountRow & { ips: number }>;
  pairs: PairRow[];
  users: CountRow[];
  paths: CountRow[];
  /** "TCP 22" and the like, from the firewall. */
  ports: CountRow[];
  /** Attempts by source, like "sshd" or "app:Vaultwarden". */
  sources: CountRow[];
  topIps: Array<
    IpRow & {
      bannedOn: number[];
      provider: Provider | null;
      scanner: string | null;
    }
  >;
  /** The networks most attempts came from, by operator. */
  providers: Array<Provider & { count: number; addresses: number }>;
  /** Attempts per hour (start of the hour, epoch ms), for the heat map. */
  hourly: Array<[number, number]>;
  recent: EventRow[];
  /** Successful logins, with the failed attempts the address made in the 24 hours before. */
  logins: Array<EventRow & { failedBefore: number }>;
  timeline: TimelinePoint[];
  bans: BanView[];
  canBan: boolean;
  /** What came from known scanners in the time range, and whether it is left out. */
  noise: NoiseShare;
}

/** The part of the attempts that came from known research and security scanners. */
export interface NoiseShare {
  attempts: number;
  addresses: number;
  /** The scanners are left out of everything else in the answer. */
  hidden: boolean;
}

/** What a watched host reads, as the setup sets it for every host at once. */
export interface SetupOptions {
  useSudo: boolean;
  /** Minutes between two reads, 1 to 60. */
  intervalMinutes: number;
  readWeb: boolean;
  readMail: boolean;
  readApps: boolean;
  readFirewall: boolean;
}

export const SETUP_DEFAULTS: SetupOptions = {
  useSudo: true,
  intervalMinutes: 5,
  readWeb: true,
  readMail: true,
  readApps: true,
  readFirewall: true,
};

/** The install-wide settings the setup offers to people who may change them. */
export interface SetupGlobal {
  allowlist: string;
  /** Failed logins in an hour that send an alert, 0 for none. */
  spikeThreshold: number;
  retentionDays: number;
  /** Blocks addresses that cross the automatic rule, with its defaults. */
  autoBlock: boolean;
}

export interface SetupHost {
  id: number;
  name: string;
  /** user@address:port, to tell hosts with the same name apart. */
  address: string;
  enabled: boolean;
}

export interface SetupState {
  /** The hosts the caller can edit, by name. */
  hosts: SetupHost[];
  /** What the watched hosts read now, or the defaults when none is watched. */
  options: SetupOptions;
  /** Null when the caller may not change the install-wide settings. */
  global: SetupGlobal | null;
  /** The caller's public address, to keep off the block list. */
  yourIp: string | null;
}

export interface SetupRequest {
  /** The hosts to watch. Every other editable host is turned off. */
  hostIds: number[];
  options: SetupOptions;
  global?: SetupGlobal;
}

export interface SetupResult {
  enabled: number[];
  disabled: number[];
}

/** One attempt as the live mode sends it, the moment the host logged it. */
export interface LiveEvent {
  hostId: number;
  at: number;
  ip: string;
  /** ISO code, null for addresses without one (private, unknown). */
  country: string | null;
  kind: string;
  detail: string;
  source: string;
  count: number;
  /** The network operator, when the address table knows it. */
  provider?: string;
  /** The scanner it belongs to, for known research and security scanners. */
  scanner?: string;
}

export type LiveHostState = "connecting" | "live" | "retrying" | "error";

/** What the live socket sends. */
export type LiveMessage =
  | {
      type: "hello";
      hosts: Array<{ id: number; name: string }>;
      /** Watched hosts left out because live follows at most `max`. */
      skipped: number;
      max: number;
    }
  | {
      type: "status";
      hostId: number;
      state: LiveHostState;
      error: string | null;
      warnings: string[];
    }
  | {
      type: "events";
      events: LiveEvent[];
      /** Events left out of this batch because there were too many. */
      dropped: number;
    };

export const ATTACKER_SORTS = [
  "attempts",
  "last",
  "first",
  "hosts",
  "address",
  "country",
] as const;
export type AttackerSort = (typeof ATTACKER_SORTS)[number];
export type SortDir = "asc" | "desc";

/** Which way a column sorts first: numbers and times high first, names A first. */
export const SORT_FIRST_DIR: Record<AttackerSort, SortDir> = {
  attempts: "desc",
  last: "desc",
  first: "asc",
  hosts: "desc",
  address: "asc",
  country: "asc",
};

/**
 * A key that sorts addresses by number, not as text: 9.x before 45.x
 * before 100.x, IPv4 before IPv6, a network after its first address.
 */
export function ipSortKey(text: string): string {
  const [addr = "", bits = ""] = text.split("/");
  const suffix = bits ? `/${bits.padStart(3, "0")}` : "";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(addr))
    return `4:${addr
      .split(".")
      .map((o) => o.padStart(3, "0"))
      .join(".")}${suffix}`;
  if (addr.includes(":")) {
    const [head = "", tail = ""] = addr.split("::");
    const h = head ? head.split(":") : [];
    const t = addr.includes("::") ? (tail ? tail.split(":") : []) : [];
    const groups = addr.includes("::")
      ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t]
      : h;
    return `6:${groups.map((g) => g.toLowerCase().padStart(4, "0")).join(":")}${suffix}`;
  }
  return `9:${text}`;
}

/** One address in the attacker list: everything it did in the time range. */
export interface AttackerRow {
  ip: string;
  country: string | null;
  count: number;
  firstAt: number;
  lastAt: number;
  /** The hosts it tried, most attempts first. */
  hosts: Array<{ hostId: number; count: number }>;
  /** Attempts by kind, most first. */
  kinds: CountRow[];
  /** What it tried most: user names, paths, ports. */
  details: Array<{ kind: string; detail: string; count: number }>;
  /** The watched hosts it is blocked on. */
  bannedOn: number[];
  provider: Provider | null;
  /** The scanner it belongs to, for known research and security scanners. */
  scanner: string | null;
}

export interface AttackerPage {
  now: number;
  /** Addresses that match, across all pages. */
  total: number;
  offset: number;
  limit: number;
  rows: AttackerRow[];
}

/** The last check of a block on its host. */
export interface BanCheck {
  /** ok: in place; restored: was missing and is set again; failed: missing or not checkable. */
  result: "ok" | "restored" | "skipped" | "failed";
  /** How it was set again, like "iptables+docker". */
  method: string | null;
  at: number;
  /** When it was last found missing and set again. */
  restoredAt: number | null;
  error?: string;
}

/** Who runs the network an address belongs to. */
export interface Provider {
  asn: number;
  name: string;
}

/** A network with several attacking addresses. */
export interface NetworkRow {
  /** Like 45.155.205.0/24, or a /48 for IPv6. */
  net: string;
  addresses: number;
  count: number;
  /** Its busiest addresses. */
  top: Array<{ ip: string; count: number }>;
  countries: CountRow[];
  provider: Provider | null;
  /** The hosts the whole network is blocked on. */
  bannedOn: number[];
}

/** One thing the hardening check found on a host. */
export interface Finding {
  id:
    | "root-password"
    | "password-auth"
    | "kbd-interactive"
    | "empty-passwords"
    | "port-22"
    | "max-auth-tries"
    | "x11"
    | "no-blocker"
    | "unknown";
  level: "high" | "medium" | "low";
  value?: string;
}

/** What the security part of the list shows for one host. */
export interface HostSecurity {
  hostId: number;
  name: string;
  /** Where the SSH settings came from, and when. */
  source: "sshd" | "config" | null;
  checkedAt: number | null;
  findings: Finding[];
  fail2ban: "active" | "inactive" | "none" | null;
  /** Accounts that exist on the host and got wrong passwords in the range. */
  targeted: Array<{
    user: string;
    count: number;
    addresses: number;
    lastAt: number;
  }>;
  /** Countries successful logins came from. */
  loginCountries: string[];
  crowdsec: "active" | "inactive" | "none" | null;
  /** Who may get in, as last read; null before the first reading. */
  access: {
    /** Keys in authorized_keys, by account. */
    keys: Array<{ user: string; count: number }>;
    /** "group:user" members of sudo, wheel and admin. */
    sudo: string[];
    uid0: string[];
    /** Whether everyone's keys could be read, or only Termix's own user's. */
    allKeys: boolean;
  } | null;
  /** The last changes to who may get in, newest first. */
  changes: HostChange[];
  /** What answers from outside; null before the first reading. */
  exposure: HostExposure | null;
  /** Who is logged in right now; null when not read. */
  sessions: HostSession[] | null;
  sessionsAt: number | null;
  /** Waiting package updates; null when not read yet. */
  updates: HostUpdates | null;
}

/**
 * How far a listening port can be reached: every address, a public one,
 * a private one (LAN, VPN, Docker) or this host only.
 */
export type PortReach = "all" | "public" | "private" | "local";

/** A port something listens on, with what it likely is and how risky it is open. */
export interface ExposedPort {
  proto: "tcp" | "udp";
  port: number;
  /** The address it listens on, "*" for every address. */
  address: string;
  reach: PortReach;
  /** The program, when the script could see it (needs root for others'). */
  process: string | null;
  /** What usually listens there, like "Redis". */
  service: string | null;
  /** How bad it is to have it open to the internet; null for fine. */
  level: "high" | "medium" | "low" | null;
  /** The container that publishes it, for ports Docker opens. */
  container: string | null;
  /** Docker opens it past the firewall (ufw or firewalld). */
  bypass: boolean;
}

/** What a host answers on from outside, as last read. */
export interface HostExposure {
  /** Ports open to every or a public address, the riskiest first. */
  ports: ExposedPort[];
  /** Ports only this host or the local network reaches. */
  internal: number;
  /** The firewall front end that is on, if any. */
  firewall: "ufw" | "firewalld" | null;
  /** Rules in Docker's DOCKER-USER chain that filter by port; null when not read. */
  dockerUser: number | null;
  /** Whether the ports could be read at all. */
  read: boolean;
  at: number;
}

/** Someone logged in to a host right now. */
export interface HostSession {
  user: string;
  /** The terminal, like pts/0. */
  tty: string;
  /** Where from: an address, a host name, or null for a local login. */
  from: string | null;
  country: string | null;
  /** Logged in since, when the host said. */
  since: number | null;
  /** From a country no login to this host came from before. */
  unusual: boolean;
  /** The address Termix itself connects from. */
  termix: boolean;
}

/** Package updates a host is waiting for. */
export interface HostUpdates {
  /** The package manager: apt, dnf, yum, zypper, apk or pacman. */
  manager: string;
  total: number;
  /** Security updates among them; null when the manager can't tell. */
  security: number | null;
  /** Updates install by themselves (unattended-upgrades, dnf-automatic). */
  auto: boolean | null;
  /** The host waits for a restart to use installed updates. */
  reboot: boolean | null;
  /** When the package lists were last refreshed on the host. */
  listsAt: number | null;
  at: number;
}

/** An address that tried more than one service: likely aimed at the host. */
export interface TargetedRow {
  ip: string;
  country: string | null;
  provider: Provider | null;
  groups: ServiceGroup[];
  count: number;
  hosts: Array<{ hostId: number; count: number }>;
  /** What it tried, most first. */
  details: Array<{ kind: string; detail: string; count: number }>;
  firstAt: number;
  lastAt: number;
  bannedOn: number[];
}

/** What attackers did in a honeypot (Cowrie). */
export interface HoneypotStats {
  /** Login attempts in the honeypot. */
  attempts: number;
  addresses: number;
  /** Commands attackers typed after getting in. */
  commandCount: number;
  users: CountRow[];
  passwords: CountRow[];
  /** "user / password" pairs. */
  pairs: CountRow[];
  commands: CountRow[];
  /** The last commands, newest first. */
  recent: Array<{
    at: number;
    hostId: number;
    ip: string;
    country: string | null;
    command: string;
  }>;
  /** The busiest addresses. */
  ips: Array<{ ip: string; country: string | null; count: number }>;
  /** The hosts a honeypot was found on, with its source names. */
  hosts: Array<{ hostId: number; name: string; sources: string[] }>;
}

/** Attempts per day for the year view, kept longer than the events. */
export interface YearCalendar {
  /** Start of the day (UTC, epoch ms) and attempts. */
  days: Array<[number, number]>;
  /** Since when days are counted. */
  since: number | null;
}

/** The time lapse: the time range cut into frames, by country and host. */
export interface Timelapse {
  start: number;
  frameMs: number;
  frames: Array<{
    t: number;
    total: number;
    countries: Array<[string, number]>;
    pairs: Array<[string, number, number]>;
  }>;
}

/** How long one frame of the time lapse covers, per time range. */
export const LAPSE_FRAME_MS: Record<Range, number> = {
  "1h": 60_000,
  "24h": 900_000,
  "7d": 7_200_000,
  "30d": 28_800_000,
};

/** Addresses that try the same things: one campaign, likely one botnet. */
export interface Campaign {
  /** Stable for the same set of tries. */
  id: string;
  /** What was tried: ssh logins, web paths, mail logins, apps or ports. */
  group: "ssh" | "web" | "mail" | "app" | "firewall" | "custom" | "honeypot";
  /** The user names, paths or ports every address tried. */
  details: string[];
  addresses: number;
  count: number;
  firstAt: number;
  lastAt: number;
  countries: CountRow[];
  /** Its addresses, busiest first, at most 100. */
  ips: Array<{ ip: string; country: string | null; count: number }>;
}

/** What the host list shows next to a watched host. */
export interface HostBadge {
  hostId: number;
  /** Attempts in the last 24 hours. */
  day: number;
  /** Attempts in the last hour. */
  hour: number;
  /** Addresses and networks blocked on the host. */
  bans: number;
  /** The last hour runs far above the day's usual pace. */
  spike: boolean;
}

/** The last hour counts as a spike from this many attempts... */
export const SPIKE_MIN = 30;
/** ...when it is this many times the day's average hour. */
export const SPIKE_FACTOR = 4;

export function isSpike(day: number, hour: number): boolean {
  if (hour < SPIKE_MIN) return false;
  const usual = Math.max(0, day - hour) / 23;
  return hour >= SPIKE_FACTOR * Math.max(usual, 1);
}

/** Something about who may get into a host changed. */
export interface HostChange {
  at: number;
  kind:
    | "user-added"
    | "user-removed"
    | "key-added"
    | "key-removed"
    | "sudo-added"
    | "sudo-removed"
    | "uid0-added"
    | "sudoers-changed";
  /** The account, empty for the sudo rules. */
  user: string;
  /** The key's comment, or the group for sudo. */
  detail: string;
}

/** A ban fail2ban or CrowdSec holds on a host. */
export interface ExternalBan {
  hostId: number;
  ip: string;
  country: string | null;
  /** "fail2ban" or "crowdsec". */
  via: "fail2ban" | "crowdsec";
  /** The fail2ban jail, or the CrowdSec scenario. */
  reason: string;
  /** When it ends, when the tool says. */
  until: number | null;
}

/** What fail2ban and CrowdSec hold on a host, as last read. */
export interface ExternalState {
  hostId: number;
  name: string;
  fail2ban: "active" | "inactive" | "none" | null;
  crowdsec: "active" | "inactive" | "none" | null;
  /** The tools run but their bans need root to read. */
  needsRoot: boolean;
  at: number | null;
}

/** Warnings are off for a while, on one host or all of them. */
export interface Mute {
  id: string;
  /** Null for every host. */
  hostId: number | null;
  until: number;
  reason: string;
  by: string;
  at: number;
}

export const MUTE_DURATIONS = ["1h", "4h", "24h", "7d"] as const;
export type MuteDuration = (typeof MUTE_DURATIONS)[number];
export const MUTE_DURATION_MS: Record<MuteDuration, number> = {
  "1h": 3_600_000,
  "4h": 4 * 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
};

/** Time bots spent in a tarpit. */
export interface TrapStats {
  connections: number;
  seconds: number;
  longest: {
    ip: string;
    country: string | null;
    seconds: number;
    at: number;
  } | null;
  since: number | null;
}

/** Counters and bests for the Records tile. */
export interface Records {
  /** Attempts counted since the plugin started, on the hosts in view. */
  total: number;
  since: number | null;
  /** The next round number the total will pass. */
  nextMilestone: number;
  /** The day with the most attempts in the time Doorman keeps. */
  bestDay: { t: number; count: number } | null;
  /** The busiest address of the last 24 hours. */
  attackerOfDay: {
    ip: string;
    country: string | null;
    provider: string | null;
    count: number;
  } | null;
  today: number;
  trap: TrapStats | null;
}

/** Round numbers worth a notification. */
export const MILESTONES = [
  1_000, 10_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000,
  5_000_000, 10_000_000, 25_000_000, 50_000_000, 100_000_000,
];

/** The last milestone reached by a total, or 0. */
export function milestoneOf(total: number): number {
  let reached = 0;
  for (const m of MILESTONES) if (total >= m) reached = m;
  return reached;
}

/** The next milestone after a total. */
export function nextMilestone(total: number): number {
  return (
    MILESTONES.find((m) => m > total) ??
    Math.ceil((total + 1) / 100_000_000) * 100_000_000
  );
}

export const NOTE_TAGS = ["pentest", "customer", "known", "dangerous"] as const;
export type NoteTag = (typeof NOTE_TAGS)[number];

/** What people noted about an address. */
export interface IpNote {
  text: string;
  tags: NoteTag[];
  by: string;
  at: number;
}

/** Everything about one address, for its detail page. */
export interface IpDetail {
  ip: string;
  public: boolean;
  country: string | null;
  provider: Provider | null;
  /** The scanner it belongs to, for known research and security scanners. */
  scanner: string | null;
  /** The services it tried a login on. */
  groups: ServiceGroup[];
  /** Commands it typed in a honeypot, most first. */
  commands: CountRow[];
  /** Attempts on the hosts the caller sees, logins left out. */
  total: number;
  firstAt: number | null;
  lastAt: number | null;
  hosts: Array<{
    hostId: number;
    name: string;
    count: number;
    /** Successful logins from it. */
    logins: number;
    firstAt: number;
    lastAt: number;
    /** Blocks (the address or a network) covering it on this host. */
    bannedBy: string[];
  }>;
  kinds: CountRow[];
  /** What it tried, most first. */
  details: Array<{ detail: string; kind: string; count: number }>;
  /** Attempts per day. */
  days: Array<{ t: number; count: number }>;
  /** Its last events, newest first. */
  recent: EventRow[];
  bans: Array<{
    hostId: number;
    ip: string;
    expiresAt: number | null;
    reason: "manual" | "auto";
  }>;
  /** fail2ban and CrowdSec bans covering it. */
  external: Array<{ hostId: number; via: string; reason: string }>;
  note: IpNote | null;
  allowlisted: boolean;
  canBan: boolean;
  canAllow: boolean;
}

/** block: drop the countries on every port. allow: only they reach SSH. */
export type GeoMode = "block" | "allow";

/** A country rule on a host. */
export interface GeoBlock {
  hostId: number;
  mode: GeoMode;
  countries: string[];
  /** The SSH port, for allow. */
  port: number | null;
  /** Addresses of the person who set it, always allowed. */
  keep: string[];
  /** How many networks the rule holds. */
  networks: { v4: number; v6: number };
  /** Which tool holds it; a rule without it counts as ipset. */
  backend?: "nftables" | "ipset";
  /** What was set: nftables, or ipset with +v6 and +docker. */
  method: string;
  by: string;
  at: number;
  /** The host's boot id when last set, to notice a restart. */
  bootId: string | null;
  checkedAt: number | null;
  check: "ok" | "restored" | "failed";
}
