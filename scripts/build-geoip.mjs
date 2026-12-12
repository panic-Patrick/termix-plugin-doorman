#!/usr/bin/env node
/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
/**
 * Builds data/geoip.bin, the IP to country table the backend looks up.
 *
 * Source: the "-num" CSV files of ip-location-db geo-whois-asn-country
 * (https://github.com/sapics/ip-location-db), data CC BY 4.0 by the NRO
 * (https://www.nro.net/). Get them with
 *
 *   npm pack @ip-location-db/geo-whois-asn-country && tar -xzf ip-location-db-*.tgz
 *   node scripts/build-geoip.mjs package/
 *
 * The file is gzip of:
 *   "AGEO" u8 version=1, 3 bytes padding
 *   u16 country count, then 2 ASCII bytes per country (index 0 is "--", unknown)
 *   u32 n4, n4 x u32 range starts, n4 x u8 country index    (IPv4)
 *   u32 n6, n6 x u64 range starts (upper 64 bits), n6 x u8   (IPv6)
 * Each range runs until the next start. Neighbours with the same country are
 * merged, gaps become "--". IPv6 is kept at /64 precision, which is finer than
 * any allocation in the source.
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const src = process.argv[2];
if (!src) {
  console.error(
    "usage: node scripts/build-geoip.mjs <folder with the -num csv files>",
  );
  process.exit(1);
}
const out = path.resolve(process.argv[3] ?? "data/geoip.bin");

const countries = ["--"];
const index = new Map([["--", 0]]);
const codeOf = (cc) => {
  const c = /^[A-Z]{2}$/.test(cc) ? cc : "--";
  if (!index.has(c)) {
    index.set(c, countries.length);
    countries.push(c);
  }
  return index.get(c);
};

// Private and special ranges have whois entries too (192.168.0.0/16 is
// listed under AU); they are left unknown.
const ipv4 = (a, b, c, d) =>
  (BigInt(a) << 24n) | (BigInt(b) << 16n) | (BigInt(c) << 8n) | BigInt(d);
const RESERVED_V4 = [
  [ipv4(0, 0, 0, 0), 8],
  [ipv4(10, 0, 0, 0), 8],
  [ipv4(100, 64, 0, 0), 10],
  [ipv4(127, 0, 0, 0), 8],
  [ipv4(169, 254, 0, 0), 16],
  [ipv4(172, 16, 0, 0), 12],
  [ipv4(192, 168, 0, 0), 16],
  [ipv4(224, 0, 0, 0), 3],
].map(([base, bits]) => [base, base + (1n << BigInt(32 - bits)) - 1n]);
const reserved = (s, e, isV4) =>
  isV4 && RESERVED_V4.some(([lo, hi]) => s >= lo && e <= hi);

function readRows(file) {
  const isV4 = file.includes("ipv4");
  const rows = [];
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    if (!line) continue;
    const [s, e, cc] = line.split(",");
    if (reserved(BigInt(s), BigInt(e), isV4)) continue;
    rows.push([BigInt(s), BigInt(e), codeOf(cc.trim())]);
  }
  rows.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return rows;
}

/** Turns sorted [start, end, code] rows into merged [start, code] steps. */
function steps(rows, shift, max) {
  const result = [];
  const push = (start, code) => {
    const last = result[result.length - 1];
    if (last && last[1] === code) return;
    if (last && last[0] === start) {
      last[1] = code;
      return;
    }
    result.push([start, code]);
  };
  let cursor = 0n;
  for (const [s0, e0, code] of rows) {
    let s = s0 >> shift;
    const e = e0 >> shift;
    if (e < cursor) continue;
    if (s < cursor) s = cursor;
    if (s > cursor) push(cursor, 0);
    push(s, code);
    cursor = e + 1n;
  }
  if (cursor <= max) push(cursor, 0);
  return result;
}

const v4 = steps(
  readRows(path.join(src, "geo-whois-asn-country-ipv4-num.csv")),
  0n,
  0xffffffffn,
);
const v6 = steps(
  readRows(path.join(src, "geo-whois-asn-country-ipv6-num.csv")),
  64n,
  0xffffffffffffffffn,
);
if (countries.length > 255) throw new Error("too many countries");

const size =
  8 + 2 + countries.length * 2 + 4 + v4.length * 5 + 4 + v6.length * 9;
const buf = Buffer.alloc(size);
let o = 0;
buf.write("AGEO", o, "ascii");
o += 4;
buf.writeUInt8(1, o);
o += 4;
buf.writeUInt16LE(countries.length, o);
o += 2;
for (const c of countries) {
  buf.write(c, o, "ascii");
  o += 2;
}
buf.writeUInt32LE(v4.length, o);
o += 4;
for (const [s] of v4) {
  buf.writeUInt32LE(Number(s), o);
  o += 4;
}
for (const [, c] of v4) buf.writeUInt8(c, o++);
buf.writeUInt32LE(v6.length, o);
o += 4;
for (const [s] of v6) {
  buf.writeBigUInt64LE(s, o);
  o += 8;
}
for (const [, c] of v6) buf.writeUInt8(c, o++);

const gz = zlib.gzipSync(buf, { level: 9 });
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, gz);
console.log(
  `${path.relative(process.cwd(), out)}: ${countries.length - 1} countries, ${v4.length} IPv4 and ${v6.length} IPv6 ranges, ${buf.length} bytes, ${gz.length} gzipped`,
);
