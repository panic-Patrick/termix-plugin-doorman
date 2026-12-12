#!/usr/bin/env node
/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
// Builds data/asn.bin, the address to network operator (AS) table, from
// the IPtoASN data in ip-location-db (@ip-location-db/iptoasn-asn, PDDL 1.0).
//
//   node scripts/build-asn.mjs <folder with iptoasn-asn-ipv4-num.csv and -ipv6-num.csv>
//
// Format "AASN" 1, gzipped, little endian:
//   magic "AASN", version u8, 3 bytes padding
//   u32 operators, then per operator: u32 AS number, u16 name length, UTF-8 name
//   u32 n4, u32[n4] range starts, u32[n4] operator index (0xffffffff: none)
//   u32 n6, u64[n6] range starts (upper 64 bits), u32[n6] operator index
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const src = process.argv[2];
if (!src) {
  console.error(
    "usage: node scripts/build-asn.mjs <folder with the -num csv files>",
  );
  process.exit(1);
}
const out = path.resolve(process.argv[3] ?? "data/asn.bin");
const NONE = 0xffffffff;

/** Splits one CSV line, quotes included. */
function fields(line) {
  const out = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      out.push(cur);
      cur = "";
    } else cur += c;
  }
  out.push(cur);
  return out;
}

const operators = [];
const byAsn = new Map();
function operator(asn, name) {
  let i = byAsn.get(asn);
  if (i === undefined) {
    i = operators.length;
    operators.push({
      asn,
      name: name.trim().replace(/\s+/g, " ").slice(0, 80),
    });
    byAsn.set(asn, i);
  }
  return i;
}

/** Ranges with gaps filled by NONE and neighbours of the same operator merged. */
function ranges(file, toKey) {
  const starts = [];
  const idx = [];
  let nextFree = 0n;
  for (const line of fs
    .readFileSync(path.join(src, file), "utf8")
    .split("\n")) {
    if (!line) continue;
    const [a, b, asnText, name = ""] = fields(line);
    const asn = Number(asnText);
    const start = toKey(BigInt(a));
    const end = toKey(BigInt(b));
    if (end < start) continue;
    const op = asn > 0 ? operator(asn, name) : NONE;
    if (start > nextFree) {
      if (idx[idx.length - 1] !== NONE) {
        starts.push(nextFree);
        idx.push(NONE);
      }
    } else if (start < nextFree) {
      // Overlap after collapsing IPv6 to /64: keep the first.
      if (end < nextFree) continue;
    }
    const from = start > nextFree ? start : nextFree;
    if (idx[idx.length - 1] !== op) {
      starts.push(from);
      idx.push(op);
    }
    nextFree = end + 1n;
  }
  starts.push(nextFree);
  idx.push(NONE);
  return { starts, idx };
}

const v4 = ranges("iptoasn-asn-ipv4-num.csv", (v) => v);
const v6 = ranges("iptoasn-asn-ipv6-num.csv", (v) => v >> 64n);
const v4Keep = v4.starts.map((s, i) => s <= 0xffffffffn || i === 0);
const n4 = v4Keep.filter(Boolean).length;

const names = operators.map((o) => Buffer.from(o.name, "utf8"));
const size =
  8 +
  4 +
  operators.reduce((s, o, i) => s + 4 + 2 + names[i].length, 0) +
  4 +
  n4 * 8 +
  4 +
  v6.starts.length * 12;
const buf = Buffer.alloc(size);
let o = 0;
buf.write("AASN", o);
buf[4] = 1;
o = 8;
buf.writeUInt32LE(operators.length, o);
o += 4;
operators.forEach((op, i) => {
  buf.writeUInt32LE(op.asn, o);
  buf.writeUInt16LE(names[i].length, o + 4);
  names[i].copy(buf, o + 6);
  o += 6 + names[i].length;
});
buf.writeUInt32LE(n4, o);
o += 4;
v4.starts.forEach((s, i) => {
  if (!v4Keep[i]) return;
  buf.writeUInt32LE(Number(s), o);
  o += 4;
});
v4.idx.forEach((x, i) => {
  if (!v4Keep[i]) return;
  buf.writeUInt32LE(x, o);
  o += 4;
});
buf.writeUInt32LE(v6.starts.length, o);
o += 4;
for (const s of v6.starts) {
  buf.writeBigUInt64LE(s & 0xffffffffffffffffn, o);
  o += 8;
}
for (const x of v6.idx) {
  buf.writeUInt32LE(x, o);
  o += 4;
}
const gz = zlib.gzipSync(buf.subarray(0, o), { level: 9 });
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, gz);
console.log(
  `wrote ${out}: ${operators.length} operators, ${n4} IPv4 and ${v6.starts.length} IPv6 ranges, ${(gz.length / 1024 / 1024).toFixed(2)} MB`,
);
