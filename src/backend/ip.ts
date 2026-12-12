/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
/** An IP address as a number, with its family and canonical text. */
export interface ParsedIp {
  family: 4 | 6;
  value: bigint;
  text: string;
}

const V4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseV4(raw: string): bigint | null {
  const m = V4_RE.exec(raw);
  if (!m) return null;
  let value = 0n;
  for (let i = 1; i <= 4; i++) {
    const part = m[i]!;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function parseV6(raw: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(raw) || raw.length > 45) return null;
  let text = raw;
  let tail: bigint | null = null;
  // An IPv4 address in the last 32 bits, like ::ffff:1.2.3.4.
  const lastColon = text.lastIndexOf(":");
  if (text.includes(".", lastColon)) {
    tail = parseV4(text.slice(lastColon + 1));
    if (tail === null) return null;
    text = `${text.slice(0, lastColon + 1)}0:0`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (s: string) => (s === "" ? [] : s.split(":"));
  const head = groups(halves[0]!);
  const back = halves.length === 2 ? groups(halves[1]!) : [];
  const missing = 8 - head.length - back.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const all = [
    ...head,
    ...Array<string>(halves.length === 2 ? missing : 0).fill("0"),
    ...back,
  ];
  let value = 0n;
  for (const g of all) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  if (tail !== null) value = (value & ~0xffffffffn) | tail;
  return value;
}

function v4Text(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((s) => String((value >> s) & 255n)).join(".");
}

/** RFC 5952 text: lowercase, the longest run of zero groups folded to "::". */
function v6Text(value: bigint): string {
  const g: number[] = [];
  for (let s = 112n; s >= 0n; s -= 16n) g.push(Number((value >> s) & 0xffffn));
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i > 1) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = g.map((n) => n.toString(16));
  if (bestStart < 0) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

/**
 * Reads an IPv4 or IPv6 address. IPv4 mapped IPv6 (::ffff:1.2.3.4) comes
 * back as IPv4. Zone ids, ports and anything else are refused.
 */
export function parseIp(raw: unknown): ParsedIp | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s || s.length > 45) return null;
  const v4 = parseV4(s);
  if (v4 !== null) return { family: 4, value: v4, text: v4Text(v4) };
  if (!s.includes(":")) return null;
  const v6 = parseV6(s);
  if (v6 === null) return null;
  if (v6 >> 32n === 0xffffn) {
    const mapped = v6 & 0xffffffffn;
    return { family: 4, value: mapped, text: v4Text(mapped) };
  }
  return { family: 6, value: v6, text: v6Text(v6) };
}

/** A network like 10.0.0.0/8 or 2001:db8::/32. A bare address is a /32 or /128. */
export interface Cidr {
  family: 4 | 6;
  base: bigint;
  bits: number;
}

export function parseCidr(raw: string): Cidr | null {
  const [addr, len, extra] = raw.trim().split("/");
  if (extra !== undefined || !addr) return null;
  const ip = parseIp(addr);
  if (!ip) return null;
  const max = ip.family === 4 ? 32 : 128;
  const bits = len === undefined ? max : Number(len);
  if (
    !Number.isInteger(bits) ||
    bits < 0 ||
    bits > max ||
    (len !== undefined && !/^\d+$/.test(len))
  ) {
    return null;
  }
  const shift = BigInt(max - bits);
  return { family: ip.family, base: (ip.value >> shift) << shift, bits };
}

export function inCidr(ip: ParsedIp, cidr: Cidr): boolean {
  if (ip.family !== cidr.family) return false;
  const shift = BigInt((ip.family === 4 ? 32 : 128) - cidr.bits);
  return (ip.value >> shift) << shift === cidr.base;
}

/** The entries of an address list: one per line or comma separated, # starts a comment. */
function cidrEntries(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .flatMap((line) => line.replace(/#.*/, "").split(/[\s,;]+/))
    .map((part) => part.trim())
    .filter(Boolean);
}

/** Reads a list of addresses and networks, one per line or comma separated. */
export function parseCidrList(raw: unknown): Cidr[] {
  if (typeof raw !== "string") return [];
  return cidrEntries(raw)
    .map(parseCidr)
    .filter((c): c is Cidr => c !== null);
}

/** The entries of an address list that are neither an address nor a network. */
export function invalidCidrs(raw: string): string[] {
  return cidrEntries(raw).filter((part) => parseCidr(part) === null);
}

const NOT_PUBLIC_V4 = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/3",
].map((c) => parseCidr(c)!);
const GLOBAL_V6 = parseCidr("2000::/3")!;
const DOC_V6 = parseCidr("2001:db8::/32")!;

/** Whether an address is routable on the internet (not private, loopback, CGNAT, documentation...). */
export function isPublicIp(ip: ParsedIp): boolean {
  if (ip.family === 4) return !NOT_PUBLIC_V4.some((c) => inCidr(ip, c));
  return inCidr(ip, GLOBAL_V6) && !inCidr(ip, DOC_V6);
}

/** The text of a network: an address for a /32 or /128, else address/bits. */
export function cidrText(c: Cidr): string {
  const text = c.family === 4 ? v4Text(c.base) : v6Text(c.base);
  return c.bits === (c.family === 4 ? 32 : 128) ? text : `${text}/${c.bits}`;
}

/** Whether two networks share any address. */
export function cidrOverlaps(a: Cidr, b: Cidr): boolean {
  if (a.family !== b.family) return false;
  const bits = Math.min(a.bits, b.bits);
  const shift = BigInt((a.family === 4 ? 32 : 128) - bits);
  return a.base >> shift === b.base >> shift;
}

/** The network of `bits` an address belongs to, like its /24. */
export function networkOf(ip: ParsedIp, bits: number): Cidr {
  const shift = BigInt((ip.family === 4 ? 32 : 128) - bits);
  return { family: ip.family, base: (ip.value >> shift) << shift, bits };
}

/** Whether every address of a network is public. */
export function isPublicCidr(c: Cidr): boolean {
  const max = c.family === 4 ? 32 : 128;
  const last = c.base | ((1n << BigInt(max - c.bits)) - 1n);
  const first: ParsedIp = { family: c.family, value: c.base, text: "" };
  const end: ParsedIp = { family: c.family, value: last, text: "" };
  if (!isPublicIp(first) || !isPublicIp(end)) return false;
  return c.family === 4
    ? !NOT_PUBLIC_V4.some((p) => cidrOverlaps(p, c))
    : !cidrOverlaps(DOC_V6, c);
}

/** A network can be blocked down to a /16 (IPv4) or /32 (IPv6), no wider. */
export const MIN_BLOCK_BITS = { 4: 16, 6: 32 } as const;
