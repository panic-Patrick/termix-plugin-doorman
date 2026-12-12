/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { describe, expect, it } from "vitest";
import {
  inCidr,
  isPublicIp,
  parseCidr,
  parseCidrList,
  parseIp,
} from "../../src/backend/ip.js";
import { loadGeoIp } from "../../src/backend/geoip.js";

describe("parseIp", () => {
  it("reads IPv4 and refuses bad ones", () => {
    expect(parseIp("203.0.113.7")).toMatchObject({
      family: 4,
      text: "203.0.113.7",
    });
    expect(parseIp("256.1.1.1")).toBeNull();
    expect(parseIp("01.2.3.4")).toBeNull();
    expect(parseIp("1.2.3")).toBeNull();
    expect(parseIp("1.2.3.4; rm -rf /")).toBeNull();
    expect(parseIp(42)).toBeNull();
  });

  it("reads IPv6 and writes it in RFC 5952 form", () => {
    expect(parseIp("2001:0DB8:0000:0000:0000:0000:0000:0001")?.text).toBe(
      "2001:db8::1",
    );
    expect(parseIp("2a01:4f8::1")?.text).toBe("2a01:4f8::1");
    expect(parseIp("::1")?.text).toBe("::1");
    expect(parseIp("1:0:0:2:0:0:0:3")?.text).toBe("1:0:0:2::3");
    expect(parseIp("1::2::3")).toBeNull();
    expect(parseIp("fe80::1%eth0")).toBeNull();
    expect(parseIp(":::")).toBeNull();
  });

  it("turns IPv4 mapped IPv6 into IPv4", () => {
    expect(parseIp("::ffff:198.51.100.4")).toMatchObject({
      family: 4,
      text: "198.51.100.4",
    });
  });
});

describe("networks", () => {
  it("matches addresses against CIDR ranges", () => {
    const net = parseCidr("10.0.0.0/8")!;
    expect(inCidr(parseIp("10.200.1.1")!, net)).toBe(true);
    expect(inCidr(parseIp("11.0.0.1")!, net)).toBe(false);
    expect(inCidr(parseIp("2001:db8::5")!, parseCidr("2001:db8::/32")!)).toBe(
      true,
    );
    expect(parseCidr("10.0.0.0/33")).toBeNull();
    expect(parseCidr("10.0.0.0/x")).toBeNull();
  });

  it("reads an allow list with comments", () => {
    const list = parseCidrList(
      "203.0.113.7 # office\n198.51.100.0/24, nonsense\n",
    );
    expect(list).toHaveLength(2);
  });

  it("knows which addresses are public", () => {
    for (const ip of [
      "192.168.1.10",
      "10.1.1.1",
      "127.0.0.1",
      "100.64.3.4",
      "169.254.1.1",
      "::1",
      "fe80::1",
      "2001:db8::1",
    ]) {
      expect(isPublicIp(parseIp(ip)!), ip).toBe(false);
    }
    for (const ip of ["8.8.8.8", "5.9.10.11", "2a01:4f8::1"]) {
      expect(isPublicIp(parseIp(ip)!), ip).toBe(true);
    }
  });
});

describe("geoip", () => {
  const geo = loadGeoIp(
    new URL("../../src/backend/geoip.ts", import.meta.url).href,
  )!;

  it("loads the table from data/", () => {
    expect(geo).not.toBeNull();
  });

  it.each([
    ["8.8.8.8", "US"],
    ["1.0.1.1", "CN"],
    ["5.9.10.11", "DE"],
    ["95.216.1.1", "FI"],
    ["45.155.205.1", "RU"],
    ["183.81.169.1", "NL"],
    ["2a01:4f8::1", "DE"],
    ["2a01:4f9:0:a300::1", "FI"],
  ])("places %s in %s", (ip, cc) => {
    expect(geo.lookup(parseIp(ip)!)).toBe(cc);
  });

  it("knows nothing about private addresses", () => {
    expect(geo.lookup(parseIp("192.168.1.1")!)).toBeNull();
  });
});
