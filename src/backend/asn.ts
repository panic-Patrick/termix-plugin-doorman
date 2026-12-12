/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import type { Provider } from "../shared/types.js";
import type { ParsedIp } from "./ip.js";

const NONE = 0xffffffff;

/**
 * Who runs the network an address belongs to (its AS), from data/asn.bin,
 * built by scripts/build-asn.mjs from IPtoASN (public domain, PDDL 1.0).
 * Offline: nothing is looked up on the internet.
 */
export class AsnTable {
  private readonly asns: Uint32Array;
  private readonly names: string[];
  private readonly v4Starts: Uint32Array;
  private readonly v4Index: Uint32Array;
  private readonly v6Starts: BigUint64Array;
  private readonly v6Index: Uint32Array;

  constructor(gzipped: Uint8Array) {
    const raw = gunzipSync(gzipped);
    const buf = new Uint8Array(raw.length);
    buf.set(raw);
    const view = new DataView(buf.buffer);
    const magic = String.fromCharCode(buf[0]!, buf[1]!, buf[2]!, buf[3]!);
    if (magic !== "AASN" || buf[4] !== 1) {
      throw new Error("asn.bin has an unknown format");
    }
    const decoder = new TextDecoder();
    let o = 8;
    const n = view.getUint32(o, true);
    o += 4;
    this.asns = new Uint32Array(n);
    this.names = new Array<string>(n);
    for (let i = 0; i < n; i++) {
      this.asns[i] = view.getUint32(o, true);
      const len = view.getUint16(o + 4, true);
      this.names[i] = decoder.decode(buf.subarray(o + 6, o + 6 + len));
      o += 6 + len;
    }
    const n4 = view.getUint32(o, true);
    o += 4;
    this.v4Starts = new Uint32Array(n4);
    for (let i = 0; i < n4; i++, o += 4)
      this.v4Starts[i] = view.getUint32(o, true);
    this.v4Index = new Uint32Array(n4);
    for (let i = 0; i < n4; i++, o += 4)
      this.v4Index[i] = view.getUint32(o, true);
    const n6 = view.getUint32(o, true);
    o += 4;
    this.v6Starts = new BigUint64Array(n6);
    for (let i = 0; i < n6; i++, o += 8)
      this.v6Starts[i] = view.getBigUint64(o, true);
    this.v6Index = new Uint32Array(n6);
    for (let i = 0; i < n6; i++, o += 4)
      this.v6Index[i] = view.getUint32(o, true);
  }

  /** The operator of an address, or null when no AS announces it. */
  lookup(ip: ParsedIp): Provider | null {
    let index: number;
    if (ip.family === 4) {
      index = last(this.v4Starts, Number(ip.value), this.v4Index);
    } else {
      index = last(this.v6Starts, ip.value >> 64n, this.v6Index);
    }
    if (index === NONE || index >= this.names.length) return null;
    return { asn: this.asns[index]!, name: this.names[index]! };
  }
}

/** The index stored with the last start at or below `key`. */
function last<T extends number | bigint>(
  starts: { length: number; [i: number]: T },
  key: T,
  index: Uint32Array,
): number {
  let lo = 0;
  let hi = starts.length - 1;
  if (hi < 0 || key < starts[0]!) return NONE;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= key) lo = mid;
    else hi = mid - 1;
  }
  return index[lo]!;
}

export function loadAsn(base: string = import.meta.url): AsnTable | null {
  for (const rel of ["./asn.bin", "../../data/asn.bin", "../data/asn.bin"]) {
    try {
      return new AsnTable(readFileSync(new URL(rel, base)));
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") continue;
      throw error;
    }
  }
  return null;
}
