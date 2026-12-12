/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import type { ParsedIp } from "./ip.js";

/**
 * The IP to country table from data/geoip.bin (see scripts/build-geoip.mjs
 * for the format and the source). Lookups are a binary search over range
 * starts, so a table of a few hundred thousand ranges answers in microseconds.
 */
export class GeoIp {
  private readonly countries: string[];
  private readonly v4Starts: Uint32Array;
  private readonly v4Codes: Uint8Array;
  private readonly v6Starts: BigUint64Array;
  private readonly v6Codes: Uint8Array;

  constructor(gzipped: Uint8Array) {
    const raw = gunzipSync(gzipped);
    // Copy into a fresh, aligned buffer so the typed arrays can view it.
    const buf = new Uint8Array(raw.length);
    buf.set(raw);
    const view = new DataView(buf.buffer);
    const magic = String.fromCharCode(buf[0]!, buf[1]!, buf[2]!, buf[3]!);
    if (magic !== "AGEO" || buf[4] !== 1) {
      throw new Error("geoip.bin has an unknown format");
    }
    let o = 8;
    const nCountries = view.getUint16(o, true);
    o += 2;
    this.countries = [];
    for (let i = 0; i < nCountries; i++) {
      this.countries.push(String.fromCharCode(buf[o]!, buf[o + 1]!));
      o += 2;
    }
    const n4 = view.getUint32(o, true);
    o += 4;
    this.v4Starts = new Uint32Array(n4);
    for (let i = 0; i < n4; i++, o += 4) {
      this.v4Starts[i] = view.getUint32(o, true);
    }
    this.v4Codes = buf.slice(o, o + n4);
    o += n4;
    const n6 = view.getUint32(o, true);
    o += 4;
    this.v6Starts = new BigUint64Array(n6);
    for (let i = 0; i < n6; i++, o += 8) {
      this.v6Starts[i] = view.getBigUint64(o, true);
    }
    this.v6Codes = buf.slice(o, o + n6);
  }

  /** The countries the table knows. */
  knownCountries(): string[] {
    return this.countries.filter((c) => c !== "--");
  }

  /**
   * The address ranges of a country as CIDR networks, neighbours merged:
   * IPv4 in full, IPv6 down to /64 (the table's resolution).
   */
  networks(cc: string): { v4: string[]; v6: string[] } {
    const code = this.countries.indexOf(cc.toUpperCase());
    if (code < 0 || cc === "--") return { v4: [], v6: [] };
    const v4: string[] = [];
    for (let i = 0; i < this.v4Starts.length; i++) {
      if (this.v4Codes[i] !== code) continue;
      const start = this.v4Starts[i]!;
      while (i + 1 < this.v4Starts.length && this.v4Codes[i + 1] === code) i++;
      const end =
        i + 1 < this.v4Starts.length ? this.v4Starts[i + 1]! - 1 : 0xffffffff;
      for (const [base, bits] of rangeToCidrs(BigInt(start), BigInt(end), 32))
        v4.push(`${v4Text(Number(base))}/${bits}`);
    }
    const v6: string[] = [];
    const max64 = (1n << 64n) - 1n;
    for (let i = 0; i < this.v6Starts.length; i++) {
      if (this.v6Codes[i] !== code) continue;
      const start = this.v6Starts[i]!;
      while (i + 1 < this.v6Starts.length && this.v6Codes[i + 1] === code) i++;
      const end =
        i + 1 < this.v6Starts.length ? this.v6Starts[i + 1]! - 1n : max64;
      for (const [base, bits] of rangeToCidrs(start, end, 64))
        v6.push(`${v6Text(base)}/${bits}`);
    }
    return { v4, v6 };
  }

  /** The ISO 3166 alpha-2 country of an address, or null when it is unknown. */
  lookup(ip: ParsedIp): string | null {
    let code: number | undefined;
    if (ip.family === 4) {
      code = this.v4Codes[lastAtMost(this.v4Starts, Number(ip.value))];
    } else {
      code = this.v6Codes[lastAtMost(this.v6Starts, ip.value >> 64n)];
    }
    const cc = code === undefined ? undefined : this.countries[code];
    return cc && cc !== "--" ? cc : null;
  }
}

/**
 * Splits the range start..end (inclusive) of a space of `width` bits into
 * the fewest CIDR blocks: [base, prefix length].
 */
export function rangeToCidrs(
  start: bigint,
  end: bigint,
  width: number,
): Array<[bigint, number]> {
  const out: Array<[bigint, number]> = [];
  let cur = start;
  while (cur <= end) {
    // The largest block that starts at cur and stays inside the range.
    let size = 0;
    while (
      size < width &&
      (cur & ((1n << BigInt(size + 1)) - 1n)) === 0n &&
      cur + (1n << BigInt(size + 1)) - 1n <= end
    )
      size++;
    out.push([cur, width - size]);
    cur += 1n << BigInt(size);
  }
  return out;
}

function v4Text(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

/** The upper 64 bits of an IPv6 address as text, the rest zero. */
function v6Text(high: bigint): string {
  const groups: string[] = [];
  for (let i = 3; i >= 0; i--)
    groups.push(((high >> BigInt(i * 16)) & 0xffffn).toString(16));
  return `${groups.join(":")}::`;
}

/** Index of the last element that is <= value, or -1. */
function lastAtMost<T extends number | bigint>(
  sorted: ArrayLike<T>,
  value: T,
): number {
  let lo = 0;
  let hi = sorted.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (sorted[mid]! <= value) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return found;
}

/**
 * Reads the table from the first of these files that exists: dist/geoip.bin
 * next to the built backend, then data/geoip.bin in a source checkout.
 */
export function loadGeoIp(base: string = import.meta.url): GeoIp | null {
  for (const rel of [
    "./geoip.bin",
    "../../data/geoip.bin",
    "../data/geoip.bin",
  ]) {
    try {
      return new GeoIp(readFileSync(new URL(rel, base)));
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") continue;
      throw error;
    }
  }
  return null;
}
