/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import http from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import express, { type Router } from "express";
import {
  createMockCtx,
  createTestDb,
  type MockPluginContext,
  type TestDb,
} from "@termix-ssh/plugin-sdk/testing";
import type { PluginManifest } from "@termix-ssh/plugin-sdk/manifest";
import type { PluginSshExecOptions } from "@termix-ssh/plugin-sdk/backend";
import manifestJson from "../../manifest.json";
import { activateWith } from "../../src/backend/index.js";
import { gunzipSync } from "node:zlib";
import { loadGeoIp } from "../../src/backend/geoip.js";
import type {
  AttackerPage,
  NetworkRow,
  LiveMessage,
  SetupState,
  Summary,
} from "../../src/shared/types.js";
import type { Follow } from "../../src/backend/live.js";

const pluginDir = fileURLToPath(new URL("../..", import.meta.url));
const manifest = manifestJson as unknown as PluginManifest;
const geo = loadGeoIp(
  new URL("../../src/backend/geoip.ts", import.meta.url).href,
);

let db: TestDb;
let mock: MockPluginContext;
let server: http.Server;
let port: number;
let calls: Array<{ hostId: number; command: string; stdin: string }>;
let deps: Awaited<ReturnType<typeof activateWith>>;
let follows: Array<{ hostId: number; owner: string }>;
/** What the fake host says its boot id is; a new one is a restart. */
let bootId = "6f1c2a4e-0000-4000-8000-000000000001";
/** What the fake host answers the block check with. */
let checkAnswer = "";
let geoCheckAnswer = "AG:GEOCHECK ok\n";
let geoAnswer = "AG:GEO nftables\n";
/** More lines for the fake reading, and how far its clock is ahead. */
let extra: string[] = [];
let nowOffset = 0;
const nowS = () => Math.floor(Date.now() / 1000);

/** What the fake host answers the collect script with. */
function collectOutput(): string {
  const t = (ago: number) => `${(nowS() - ago).toFixed(6)}`;
  return [
    `AG:NOW ${nowS() + nowOffset}`,
    "AG:TZ +0000",
    "AG:SSH 203.0.113.50 51234 5.9.10.11 22",
    "AG:ADDR 5.9.10.11 10.0.0.2",
    `AG:BOOT ${bootId}`,
    "AG:SRC ssh journal",
    `${t(300)} ark sshd[10]: Invalid user admin from 1.0.1.1 port 1`,
    `${t(299)} ark sshd[10]: Failed password for invalid user admin from 1.0.1.1 port 1 ssh2`,
    `${t(200)} ark sshd[11]: Failed password for root from 1.0.1.1 port 2 ssh2`,
    `${t(100)} ark sshd[12]: Failed password for root from 45.155.205.1 port 3 ssh2`,
    `${t(90)} ark sshd[13]: Did not receive identification string from 8.8.8.8 port 4`,
    `${t(80)} ark sshd[14]: Accepted publickey for patrick from 203.0.113.50 port 5 ssh2`,
    "AG:SRC web docker coolify-proxy",
    `${new Date(Date.now() - 60_000).toISOString()} 1.0.1.1 - - [${new Date(Date.now() - 60_000).toUTCString().replace(/^\w+, (\d+) (\w+) (\d+) ([\d:]+) GMT$/, "$1/$2/$3:$4 +0000")}] "GET /wp-login.php HTTP/1.1" 404 0 "-" "-"`,
    "AG:SRC fw journal",
    `${t(50)} ark kernel: [UFW BLOCK] IN=eth0 SRC=45.155.205.1 DST=5.9.10.11 PROTO=TCP DPT=23`,
    ...extra,
  ].join("\n");
}

async function setup(permissions: string[]) {
  db = await createTestDb(pluginDir);
  db.sqlite
    .prepare("INSERT INTO users (id, username) VALUES (?, ?)")
    .run("user-1", "user-1");
  db.sqlite.prepare("INSERT INTO ssh_data (id) VALUES (1), (2)").run();
  calls = [];
  let router: Router | null = null;
  mock = createMockCtx({
    pluginId: manifest.id,
    manifest,
    sandbox: true,
    capabilities: manifest.capabilities,
    db: db.database,
    router: () => (router = express.Router()),
    permissions,
    hosts: [
      {
        id: 1,
        userId: "user-1",
        name: "The Ark",
        ip: "5.9.10.11",
        port: 22,
        username: "root",
        tags: null,
        folder: null,
        authType: "key",
      },
      {
        id: 2,
        userId: "user-1",
        name: "Spare",
        ip: "5.9.10.12",
        port: 22,
        username: "root",
        tags: null,
        folder: null,
        authType: "key",
      },
    ],
  });
  mock.setActor("user-1");
  follows = [];
  bootId = "6f1c2a4e-0000-4000-8000-000000000001";
  checkAnswer = "";
  geoAnswer = "AG:GEO nftables\n";
  geoCheckAnswer = "AG:GEOCHECK ok\n";
  extra = [];
  nowOffset = 0;
  const follow: Follow = async (hostId, owner) => {
    follows.push({ hostId, owner });
    return { stop: () => undefined };
  };
  deps = await activateWith(mock.ctx, {
    geo,
    follow,
    exec: async (
      hostId: number,
      command: string,
      options: PluginSshExecOptions,
    ) => {
      const stdin = options.stdin ?? "";
      calls.push({ hostId, command, stdin });
      const ok = (stdout: string) => ({
        stdout,
        stderr: "",
        code: 0,
        truncated: false,
        timedOut: false,
      });
      if (stdin.includes("AGGEODATA")) return ok(geoAnswer);
      if (stdin.includes("AG:GEOCHECK")) return ok(geoCheckAnswer);
      if (stdin.includes("AG:GEO removed")) return ok("AG:GEO removed\n");
      if (stdin.includes("AG:CHECKED")) return ok(checkAnswer);
      if (stdin.includes("AG:BANNED")) return ok("AG:BANNED ufw+docker\n");
      if (stdin.includes("AG:UNBANNED")) return ok("AG:UNBANNED\n");
      return ok(collectOutput());
    },
  });
  await mock.ctx.settings.setHost(1, "enableDoorman", true);

  const app = express();
  app.use(express.json());
  app.use((_req, _res, next) => {
    mock.setActor("user-1");
    next();
  });
  app.use((req, res, next) => router!(req, res, next));
  server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  port = (server.address() as AddressInfo).port;
}

afterEach(async () => {
  deps.live.stopAll();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  db.close();
});

async function request(
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
) {
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: body
      ? { "content-type": "application/json", ...headers }
      : headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: response.status, body: await response.json() };
}

/** A file route: the text and the headers that name it. */
async function raw(path: string) {
  const response = await fetch(`http://127.0.0.1:${port}${path}`);
  return {
    status: response.status,
    type: response.headers.get("content-type") ?? "",
    disposition: response.headers.get("content-disposition") ?? "",
    text: await response.text(),
  };
}

/** Opens the live socket the way core hands it to the plugin. */
async function openLive(userId = "user-1") {
  const route = mock.wsRoutes.find((r) => r.path === "/live");
  if (!route?.handler) throw new Error("no /live socket");
  const listeners: Record<string, Array<(data?: unknown) => void>> = {};
  const socket = {
    readyState: 1,
    bufferedAmount: 0,
    sent: [] as LiveMessage[],
    closed: null as number | null,
    send(data: string) {
      this.sent.push(JSON.parse(data) as LiveMessage);
    },
    close(code?: number) {
      this.closed = code ?? 1000;
      this.readyState = 3;
      for (const fn of listeners.close ?? []) fn();
    },
    on(event: string, fn: (data?: unknown) => void) {
      (listeners[event] ??= []).push(fn);
    },
  };
  await route.handler({
    userId,
    socket,
    request: {},
    clientIp: "203.0.113.50",
    requestOrigin: "http://localhost",
    isDataUnlocked: () => true,
  });
  return socket;
}

const OPTIONS = {
  useSudo: false,
  intervalMinutes: 10,
  readWeb: true,
  readMail: false,
  readApps: true,
  readFirewall: false,
};

describe("with view and ban", () => {
  beforeEach(() => setup(["doorman.view", "doorman.ban"]));

  it("shows nothing before the first round, then what the host logged", async () => {
    const before = await request("GET", "/summary");
    expect(before.status).toBe(200);
    expect(before.body.hosts.map((h: { id: number }) => h.id)).toEqual([1]);
    expect(before.body.attempts).toBe(0);

    const collected = await request("POST", "/collect", {});
    expect(collected.body.results).toEqual([
      expect.objectContaining({ hostId: 1, error: null, attempts: 6 }),
    ]);
    // Read as root when it can, with every kind of source turned on.
    expect(calls[0]!.command).toContain("sudo");
    expect(calls[0]!.stdin).toContain("want_web=1");

    const { body } = (await request("GET", "/summary?range=24h")) as {
      body: Summary;
    };
    expect(body.attempts).toBe(6);
    expect(body.ips).toBe(3);
    expect(body.byCountry[0]).toEqual({ key: "CN", count: 3, ips: 1 });
    expect(body.users).toEqual(
      [
        { key: "admin", count: 1 },
        { key: "root", count: 2 },
      ].sort((a, b) => b.count - a.count),
    );
    expect(body.paths).toEqual([{ key: "/wp-login.php", count: 1 }]);
    expect(body.ports).toEqual([{ key: "TCP 23", count: 1 }]);
    expect(body.sources).toEqual(
      expect.arrayContaining([
        { key: "sshd", count: 4 },
        { key: "web:coolify-proxy", count: 1 },
        { key: "firewall", count: 1 },
      ]),
    );
    expect(body.logins).toEqual([
      expect.objectContaining({
        ip: "203.0.113.50",
        detail: "patrick (publickey)",
      }),
    ]);
    expect(body.hosts[0]).toMatchObject({
      id: 1,
      name: "The Ark",
      country: "DE",
      attempts: 6,
    });
    expect(body.hosts[0]!.lon).toBeTypeOf("number");
    expect(body.pairs).toContainEqual({ country: "CN", hostId: 1, count: 3 });
    expect(body.timeline.reduce((s, p) => s + p.count, 0)).toBe(6);
    expect(body.canBan).toBe(true);
  });

  it("does not count the same lines twice", async () => {
    await request("POST", "/collect", {});
    await request("POST", "/collect", {});
    const { body } = await request("GET", "/summary");
    expect(body.attempts).toBe(6);
  });

  it("narrows everything to one source", async () => {
    await request("POST", "/collect", {});
    const fw = (await request("GET", "/summary?category=firewall"))
      .body as Summary;
    expect(fw.category).toBe("firewall");
    expect(fw.attempts).toBe(1);
    expect(fw.users).toEqual([]);
    expect(fw.ports).toEqual([{ key: "TCP 23", count: 1 }]);
    const ssh = (await request("GET", "/summary?category=ssh")).body as Summary;
    expect(ssh.attempts).toBe(4);
    expect(ssh.paths).toEqual([]);
    expect(ssh.ports).toEqual([]);
    expect(
      (await request("GET", "/summary?category=nonsense")).body.category,
    ).toBe("all");
  });

  it("refuses hosts that are not watched", async () => {
    expect((await request("GET", "/summary?hostId=2")).status).toBe(404);
    expect((await request("POST", "/collect", { hostId: 2 })).status).toBe(404);
    expect(
      (await request("POST", "/ban", { hostId: 2, ip: "1.0.1.1" })).status,
    ).toBe(404);
  });

  it("lists every address with what it did, searchable, by page and by block", async () => {
    await request("POST", "/collect", {});
    const list = async (query = "") =>
      (await request("GET", `/attackers${query}`)).body as AttackerPage;
    const all = await list("?range=24h");
    expect(all.total).toBe(3);
    expect(all.rows.map((r) => [r.ip, r.count])).toEqual([
      ["1.0.1.1", 3],
      ["45.155.205.1", 2],
      ["8.8.8.8", 1],
    ]);
    const top = all.rows[0]!;
    expect(top).toMatchObject({
      country: "CN",
      hosts: [{ hostId: 1, count: 3 }],
      bannedOn: [],
    });
    expect(top.kinds.map((k) => k.key).sort()).toEqual([
      "http",
      "invalid",
      "password",
    ]);
    expect(top.details.map((d) => d.detail)).toEqual(
      expect.arrayContaining(["admin", "root", "/wp-login.php"]),
    );
    expect(top.firstAt).toBeLessThanOrEqual(top.lastAt);

    expect((await list("?q=45.155")).rows.map((r) => r.ip)).toEqual([
      "45.155.205.1",
    ]);
    expect((await list("?q=cn")).rows.map((r) => r.ip)).toEqual(["1.0.1.1"]);
    expect((await list("?q=%25")).total).toBe(0);
    const second = await list("?limit=1&offset=1");
    expect(second.total).toBe(3);
    expect(second.rows.map((r) => r.ip)).toEqual(["45.155.205.1"]);
    expect((await list("?category=firewall")).rows.map((r) => r.ip)).toEqual([
      "45.155.205.1",
    ]);
    expect((await list("?banned=1")).total).toBe(0);

    await request("POST", "/ban", { hostId: 1, ip: "45.155.205.1" });
    const banned = await list("?banned=1");
    expect(banned.rows.map((r) => [r.ip, r.bannedOn])).toEqual([
      ["45.155.205.1", [1]],
    ]);
    expect((await request("GET", "/attackers?hostId=2")).status).toBe(404);
  });

  it("blocks and unblocks an address", async () => {
    await request("POST", "/collect", {});
    const banned = await request("POST", "/ban", { hostId: 1, ip: "1.0.1.1" });
    expect(banned.status).toBe(200);
    expect(banned.body.data).toEqual({ ip: "1.0.1.1", method: "ufw+docker" });
    const ban = calls.at(-1)!;
    expect(ban.command).toContain("sudo");
    expect(ban.stdin).toContain("ip='1.0.1.1'");

    let { body } = await request("GET", "/summary");
    expect(body.bans).toEqual([
      expect.objectContaining({
        hostId: 1,
        ip: "1.0.1.1",
        country: "CN",
        method: "ufw+docker",
      }),
    ]);
    expect(
      body.topIps.find((r: { ip: string }) => r.ip === "1.0.1.1").bannedOn,
    ).toEqual([1]);

    expect(
      (await request("POST", "/unban", { hostId: 1, ip: "1.0.1.1" })).status,
    ).toBe(200);
    ({ body } = await request("GET", "/summary"));
    expect(body.bans).toEqual([]);
  });

  it.each([
    ["192.168.1.5", "Only public addresses"],
    ["203.0.113.50", "Only public addresses"],
    ["5.9.10.11", "host's own"],
    ["not-an-ip", "ip must be"],
  ])("refuses to block %s", async (ip, message) => {
    await request("POST", "/collect", {});
    const res = await request("POST", "/ban", { hostId: 1, ip });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain(message);
    expect(calls.some((c) => c.stdin.includes("AG:BANNED"))).toBe(false);
  });

  it("sets blocks again after the host restarted, and says so", async () => {
    await request("POST", "/collect", {});
    await request("POST", "/ban", { hostId: 1, ip: "1.0.1.1" });
    await request("POST", "/collect", {});
    // Same boot, checked less than an hour ago: nothing to check.
    expect(calls.some((c) => c.stdin.includes("AG:CHECKED"))).toBe(false);

    bootId = "6f1c2a4e-0000-4000-8000-000000000002";
    checkAnswer = "AG:CHECK 1.0.1.1 iptables+docker\nAG:CHECKED\n";
    await request("POST", "/collect", {});
    const check = calls.find((c) => c.stdin.includes("AG:CHECKED"))!;
    expect(check.command).toContain("sudo");
    expect(check.stdin).toContain("for ip in '1.0.1.1'");

    const { body } = (await request("GET", "/summary")) as { body: Summary };
    expect(body.bans[0]!.check).toMatchObject({
      result: "restored",
      method: "iptables+docker",
    });
    expect(body.bans[0]!.check!.restoredAt).toBeTypeOf("number");
    expect(mock.notifications.map((n) => n.notification.category)).toContain(
      "doorman.bans",
    );

    // The next restart finds it in place; when it was last set again stays.
    bootId = "6f1c2a4e-0000-4000-8000-000000000003";
    checkAnswer = "AG:CHECK 1.0.1.1 ok\nAG:CHECKED\n";
    await request("POST", "/collect", {});
    const after = (await request("GET", "/summary")).body as Summary;
    expect(after.bans[0]!.check).toMatchObject({ result: "ok" });
    expect(after.bans[0]!.check!.restoredAt).toBe(
      body.bans[0]!.check!.restoredAt,
    );
  });

  it("reports blocks it could not check, once", async () => {
    await request("POST", "/collect", {});
    await request("POST", "/ban", { hostId: 1, ip: "1.0.1.1" });
    for (const n of [2, 3]) {
      bootId = `6f1c2a4e-0000-4000-8000-00000000000${n}`;
      checkAnswer = "SCRIPT_ERR: sudo: a password is required\n";
      await request("POST", "/collect", {});
    }
    const { body } = (await request("GET", "/summary")) as { body: Summary };
    expect(body.bans[0]!.check).toMatchObject({ result: "failed" });
    expect(
      mock.notifications.filter(
        (n) => n.notification.category === "doorman.bans",
      ),
    ).toHaveLength(1);
  });

  it("blocks whole networks, lists the busy ones and refuses networks that are too wide", async () => {
    await request("POST", "/collect", {});
    const at = Date.now() - 60_000;
    await deps.store.addEvents(
      1,
      ["45.155.205.2", "45.155.205.3"].map((ip) => ({
        at,
        ip,
        kind: "password" as const,
        detail: "root",
        source: "sshd",
        count: 4,
        country: "NL",
      })),
    );
    const nets = (await request("GET", "/networks")).body as {
      rows: NetworkRow[];
    };
    expect(nets.rows[0]).toMatchObject({
      net: "45.155.205.0/24",
      addresses: 3,
      count: 10,
      bannedOn: [],
    });
    expect(nets.rows[0]!.provider).toMatchObject({ asn: expect.any(Number) });

    expect(
      (await request("POST", "/ban", { hostId: 1, ip: "45.0.0.0/8" })).body
        .error,
    ).toContain("/16");
    const ok = await request("POST", "/ban", {
      hostId: 1,
      ip: "45.155.205.77/24",
    });
    expect(ok.status).toBe(200);
    expect(calls.some((c) => c.stdin.includes("ip='45.155.205.0/24'"))).toBe(
      true,
    );
    const after = (await request("GET", "/networks")).body as {
      rows: NetworkRow[];
    };
    expect(after.rows[0]!.bannedOn).toEqual([1]);
    const list = (await request("GET", "/attackers")).body as AttackerPage;
    expect(list.rows.find((r) => r.ip === "45.155.205.1")!.bannedOn).toEqual([
      1,
    ]);
  });

  it("sorts attackers by any column, both ways", async () => {
    await request("POST", "/collect", {});
    const at = Date.now() - 120_000;
    await deps.store.addEvents(
      1,
      [
        ["9.9.9.9", "US", 1],
        ["100.20.3.4", "US", 2],
        ["2001:db8::1", "DE", 5],
        ["10.0.0.200", null, 1],
      ].map(([ip, country, count]) => ({
        at,
        ip: ip as string,
        kind: "password" as const,
        detail: "root",
        source: "sshd",
        count: count as number,
        country: country as string | null,
      })),
    );
    const order = async (q: string) =>
      ((await request("GET", `/attackers?${q}`)).body as AttackerPage).rows.map(
        (r) => r.ip,
      );
    // By number, not as text: 1 < 8 < 9 < 10 < 45 < 100, IPv4 before IPv6.
    expect(await order("sort=address")).toEqual([
      "1.0.1.1",
      "8.8.8.8",
      "9.9.9.9",
      "10.0.0.200",
      "45.155.205.1",
      "100.20.3.4",
      "2001:db8::1",
    ]);
    expect((await order("sort=address&dir=desc"))[0]).toBe("2001:db8::1");
    expect(await order("sort=address&offset=2&limit=2")).toEqual([
      "9.9.9.9",
      "10.0.0.200",
    ]);
    expect((await order("sort=attempts"))[0]).toBe("2001:db8::1");
    expect((await order("sort=attempts&dir=asc")).at(-1)).toBe("2001:db8::1");
    const byCountry = await order("sort=country");
    expect(byCountry[0]).toBe("1.0.1.1");
    expect(byCountry.at(-1)).toBe("10.0.0.200");
    expect((await order("sort=country&dir=desc"))[0]).toBe("10.0.0.200");
  });

  it("lifts a block by itself when its time is up", async () => {
    await request("POST", "/collect", {});
    await request("POST", "/ban", {
      hostId: 1,
      ip: "1.0.1.1",
      duration: "1h",
    });
    const [blocked] = (await request("GET", "/summary")).body.bans;
    expect(blocked.expiresAt - Date.now()).toBeGreaterThan(3_500_000);
    expect(await deps.rules.expire(Date.now())).toBe(0);
    expect(await deps.rules.expire(Date.now() + 2 * 3_600_000)).toBe(1);
    expect(calls.some((c) => c.stdin.includes("AG:UNBANNED"))).toBe(true);
    expect((await request("GET", "/summary")).body.bans).toEqual([]);
  });

  it("blocks automatically after a reading, for a while, and says so", async () => {
    await mock.ctx.settings.set("autoBlock", true);
    await mock.ctx.settings.set("autoBlockThreshold", 3);
    await mock.ctx.settings.set("autoBlockHours", 2);
    await request("POST", "/collect", {});
    const bans = (await request("GET", "/summary")).body.bans as Array<{
      ip: string;
      reason: string;
      expiresAt: number;
    }>;
    expect(bans.map((b) => [b.ip, b.reason])).toEqual([["1.0.1.1", "auto"]]);
    expect(bans[0]!.expiresAt - Date.now()).toBeGreaterThan(7_000_000);
    expect(mock.notifications.map((n) => n.notification.category)).toContain(
      "doorman.autoblock",
    );

    // The root rule blocks the address that tried root, at its first try.
    await mock.ctx.settings.set("autoBlockRoot", true);
    await request("POST", "/collect", {});
    const now = (await request("GET", "/summary")).body.bans as Array<{
      ip: string;
    }>;
    expect(now.map((b) => b.ip).sort()).toEqual(["1.0.1.1", "45.155.205.1"]);
  });

  it("checks the SSH settings and warns about attacked real accounts and logins from new countries", async () => {
    const at = (s: number) => (nowS() + s).toFixed(6);
    extra = [
      "AG:USERS root deploy patrick",
      "AG:SSHDSRC sshd",
      "AG:SSHD permitrootlogin yes",
      "AG:SSHD passwordauthentication yes",
      "AG:SSHD port 22",
      "AG:SSHD maxauthtries 6",
      "AG:F2B none",
      "AG:SRC ssh journal",
      ...[1, 2, 3, 4, 5].map(
        (i) =>
          `${at(-30 + i)} ark sshd[2${i}]: Failed password for deploy from 1.0.1.9 port ${i} ssh2`,
      ),
    ];
    await request("POST", "/collect", {});
    const { body } = await request("GET", "/security");
    const host = body.hosts[0];
    expect(host).toMatchObject({ hostId: 1, source: "sshd", fail2ban: "none" });
    expect(
      host.findings.map(
        (f: { id: string; level: string }) => `${f.id}:${f.level}`,
      ),
    ).toEqual([
      "root-password:high",
      "password-auth:high",
      "no-blocker:medium",
      "port-22:low",
      "max-auth-tries:low",
    ]);
    expect(host.targeted).toEqual([
      expect.objectContaining({ user: "deploy", count: 5, addresses: 1 }),
    ]);
    const kinds = () => mock.notifications.map((n) => n.notification.category);
    expect(kinds()).toContain("doorman.real-user");

    // The next reading: a login from a country never seen on this host.
    nowOffset = 60;
    extra = [
      "AG:SRC ssh journal",
      `${at(30)} ark sshd[40]: Accepted publickey for deploy from 8.8.4.4 port 7 ssh2`,
      ...[1, 2, 3, 4, 5].map(
        (i) =>
          `${at(30 + i)} ark sshd[5${i}]: Failed password for deploy from 1.0.1.9 port ${i} ssh2`,
      ),
    ];
    await request("POST", "/collect", {});
    expect(kinds().filter((k) => k === "doorman.login-country")).toHaveLength(
      1,
    );
    // Warned about deploy already today.
    expect(kinds().filter((k) => k === "doorman.real-user")).toHaveLength(1);
    const after = (await request("GET", "/security")).body.hosts[0];
    expect(after.loginCountries).toContain("US");
  });

  it("warns about a login after failed attempts and changes to who may get in, except in a quiet time", async () => {
    const at = (s: number) => (nowS() + s).toFixed(6);
    const access = (lines: string[]) => [
      "AG:ROOT 1",
      "AG:KEYSCAN *",
      "AG:UID0 root",
      ...lines,
    ];
    extra = [
      "AG:USERS root deploy",
      ...access([
        "AG:SUDO sudo:deploy ",
        "AG:KEY deploy 111 laptop",
        "AG:SUDOERS 5",
      ]),
      "AG:SRC ssh journal",
      ...[1, 2, 3, 4, 5, 6].map(
        (i) =>
          `${at(-40 + i)} ark sshd[6${i}]: Failed password for deploy from 1.0.1.9 port ${i} ssh2`,
      ),
      `${at(-20)} ark sshd[70]: Accepted password for deploy from 1.0.1.9 port 9 ssh2`,
    ];
    await request("POST", "/collect", {});
    const sent = () => mock.notifications.map((n) => n.notification);
    const guessed = sent().filter(
      (n) => n.category === "doorman.login-after-failures",
    );
    expect(guessed).toHaveLength(1);
    expect(guessed[0]).toMatchObject({
      title: "Login to The Ark after 6 failed attempts",
      severity: "critical",
    });
    // The first reading only learns who may get in.
    expect(sent().filter((n) => n.category === "doorman.change")).toEqual([]);

    nowOffset = 60;
    extra = [
      "AG:USERS root deploy backdoor",
      ...access([
        "AG:UID0 toor",
        "AG:SUDO sudo:deploy,backdoor ",
        "AG:KEY deploy 111 laptop",
        "AG:KEY deploy 222 evil@kali",
        "AG:SUDOERS 6",
      ]),
    ];
    await request("POST", "/collect", {});
    const changes = sent()
      .filter((n) => n.category === "doorman.change")
      .map((n) => n.title);
    expect(changes).toEqual([
      "New account on The Ark: backdoor",
      "backdoor can now use sudo on The Ark",
      "Another root account on The Ark: toor",
      "New SSH key for deploy on The Ark",
      "The sudo rules on The Ark changed",
    ]);
    const host = (await request("GET", "/security")).body.hosts[0];
    expect(host.changes.map((c: { kind: string }) => c.kind)).toEqual([
      "user-added",
      "sudo-added",
      "uid0-added",
      "key-added",
      "sudoers-changed",
    ]);
    expect(host.access).toEqual({
      keys: [{ user: "deploy", count: 2 }],
      sudo: ["sudo:backdoor", "sudo:deploy"],
      uid0: ["root", "toor"],
      allKeys: true,
    });

    // A quiet time on the host: nothing is sent, but changes are still listed.
    const { body } = await request("POST", "/mutes", {
      hostId: 1,
      duration: "1h",
      reason: "Maintenance",
    });
    expect(body.mute).toMatchObject({ hostId: 1, reason: "Maintenance" });
    expect((await request("GET", "/mutes")).body.mutes).toHaveLength(1);
    const before = sent().length;
    nowOffset = 120;
    extra = [
      "AG:USERS root deploy backdoor",
      ...access([
        "AG:UID0 toor",
        "AG:SUDO sudo:deploy,backdoor ",
        "AG:KEY deploy 111 laptop",
        "AG:KEY deploy 222 evil@kali",
        "AG:KEY deploy 333 more",
        "AG:SUDOERS 6",
      ]),
    ];
    await request("POST", "/collect", {});
    expect(sent().length).toBe(before);
    expect(
      (await request("GET", "/security")).body.hosts[0].changes[0],
    ).toMatchObject({ kind: "key-added", user: "deploy", detail: "more" });
    expect(
      (await request("POST", "/mutes/end", { id: body.mute.id })).status,
    ).toBe(200);
    expect((await request("GET", "/mutes")).body.mutes).toEqual([]);
    expect(
      (await request("POST", "/mutes", { hostId: 1, duration: "1y" })).status,
    ).toBe(400);
  });

  it("lists fail2ban and CrowdSec bans and lifts one", async () => {
    extra = [
      "AG:ROOT 1",
      "AG:F2B active",
      "AG:F2BJAIL sshd",
      "AG:F2BIP sshd 1.0.1.1",
      "AG:F2BIP sshd 45.155.205.1",
      "AG:CS active host",
      "AG:CSD id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id",
      "AG:CSD 1,crowdsec,Ip:8.8.8.8,crowdsecurity/ssh-bf,ban,US,,3,2h,false,1",
    ];
    await request("POST", "/collect", {});
    const ext = (await request("GET", "/external")).body;
    expect(ext.hosts).toEqual([
      expect.objectContaining({
        hostId: 1,
        fail2ban: "active",
        crowdsec: "active",
        needsRoot: false,
      }),
    ]);
    expect(
      ext.bans.map((b: { ip: string; via: string; reason: string }) => [
        b.ip,
        b.via,
        b.reason,
      ]),
    ).toEqual([
      ["1.0.1.1", "fail2ban", "sshd"],
      ["45.155.205.1", "fail2ban", "sshd"],
      ["8.8.8.8", "crowdsec", "crowdsecurity/ssh-bf"],
    ]);
    // A host with CrowdSec running blocks attackers.
    const findings = (await request("GET", "/security")).body.hosts[0].findings;
    expect(findings.map((f: { id: string }) => f.id)).not.toContain(
      "no-blocker",
    );

    calls = [];
    const lifted = await request("POST", "/unban-external", {
      hostId: 1,
      ip: "1.0.1.1",
      via: "fail2ban",
      jail: "sshd",
    });
    expect(lifted.status).toBe(200);
    expect(calls.at(-1)?.stdin).toContain(
      "fail2ban-client set 'sshd' unbanip '1.0.1.1'",
    );
    expect(
      (await request("GET", "/external")).body.bans.map(
        (b: { ip: string }) => b.ip,
      ),
    ).toEqual(["45.155.205.1", "8.8.8.8"]);
    expect(
      (
        await request("POST", "/unban-external", {
          hostId: 1,
          ip: "9.9.9.9",
          via: "fail2ban",
          jail: "sshd",
        })
      ).status,
    ).toBe(404);
  });

  it("shows one address with its hosts, tries, blocks and note", async () => {
    extra = [
      "AG:ROOT 1",
      "AG:F2B active",
      "AG:F2BJAIL sshd",
      "AG:F2BIP sshd 1.0.1.1",
    ];
    await request("POST", "/collect", {});
    await request("POST", "/ban", { hostId: 1, ip: "1.0.1.0/24" });
    expect(
      (
        await request("POST", "/note", {
          ip: "1.0.1.1",
          text: "Pentest by Acme",
          tags: ["pentest"],
        })
      ).status,
    ).toBe(200);
    const d = (await request("GET", "/ip?ip=1.0.1.1")).body;
    expect(d).toMatchObject({
      ip: "1.0.1.1",
      public: true,
      country: "CN",
      total: 3,
      allowlisted: false,
      canBan: true,
      note: { text: "Pentest by Acme", tags: ["pentest"] },
      bans: [{ hostId: 1, ip: "1.0.1.0/24" }],
      external: [{ hostId: 1, via: "fail2ban", reason: "sshd" }],
    });
    expect(d.hosts).toEqual([
      expect.objectContaining({
        hostId: 1,
        name: "The Ark",
        count: 3,
        logins: 0,
        bannedBy: ["1.0.1.0/24"],
      }),
    ]);
    expect(d.details.map((x: { detail: string }) => x.detail)).toEqual(
      expect.arrayContaining(["admin", "root", "/wp-login.php"]),
    );
    expect(
      d.days.reduce((n: number, x: { count: number }) => n + x.count, 0),
    ).toBe(3);
    expect(d.recent.length).toBeGreaterThan(0);
    expect((await request("GET", "/ip?ip=nope")).status).toBe(400);
    expect(
      (await request("POST", "/note", { ip: "1.0.1.1", tags: ["vip"] })).status,
    ).toBe(400);
    await request("POST", "/note", { ip: "1.0.1.1", text: "", tags: [] });
    expect((await request("GET", "/ip?ip=1.0.1.1")).body.note).toBeNull();
  });

  it("counts attempts since the start and keeps the best day", async () => {
    await request("POST", "/collect", {});
    nowOffset = 60;
    extra = [
      "AG:SRC ssh journal",
      `${(nowS() + 30).toFixed(6)} ark sshd[90]: Failed password for root from 9.9.9.9 port 1 ssh2`,
    ];
    await request("POST", "/collect", {});
    const r = (await request("GET", "/records")).body;
    expect(r.total).toBe(7);
    expect(r.since).toEqual(expect.any(Number));
    expect(r.nextMilestone).toBe(1000);
    expect(r.bestDay).toEqual({ t: expect.any(Number), count: 7 });
    expect(r.attackerOfDay).toMatchObject({ ip: "1.0.1.1", count: 3 });
    expect(r.trap).toBeNull();

    // Milestones: the first run only notes where the count is.
    expect(await deps.milestones.run()).toBe(0);
    const state = await deps.collector.runtime(1);
    await deps.collector.saveRuntime(1, { ...state, total: 12_345 });
    expect(await deps.milestones.run()).toBe(1);
    expect(
      mock.notifications
        .map((n) => n.notification)
        .filter((n) => n.category === "doorman.milestone"),
    ).toEqual([
      expect.objectContaining({
        title: "Doorman counted 10,000 attempts",
        audience: { userId: "user-1" },
      }),
    ]);
    expect(await deps.milestones.run()).toBe(0);
  });

  it("sets a country rule, keeps Termix allowed and sets it again after a restart", async () => {
    // Without a reading Doorman can't know where Termix comes from.
    expect(
      (
        await request("POST", "/geo", {
          hostId: 1,
          mode: "allow",
          countries: ["DE"],
          port: 22,
        })
      ).status,
    ).toBe(400);
    await request("POST", "/collect", {});
    const geoInfo = (await request("GET", "/geo")).body;
    expect(geoInfo.hosts).toEqual([
      expect.objectContaining({
        hostId: 1,
        rule: null,
        sshPort: 22,
        ready: true,
      }),
    ]);
    expect(geoInfo.countries).toContain("DE");
    expect((await request("GET", "/geo/preview?countries=DE,CN")).body).toEqual(
      {
        v4: expect.any(Number),
        v6: expect.any(Number),
      },
    );
    const bad = await request("POST", "/geo", {
      hostId: 1,
      mode: "allow",
      countries: ["DE"],
      port: 0,
    });
    expect(bad.status).toBe(400);
    expect(
      (
        await request("POST", "/geo", {
          hostId: 1,
          mode: "block",
          countries: ["XX"],
        })
      ).status,
    ).toBe(400);

    // A host with neither nftables nor ipset: the answer says what it takes.
    geoAnswer = "AG:GEONEED apt-get\n";
    const missing = await request("POST", "/geo", {
      hostId: 1,
      mode: "allow",
      countries: ["de"],
      port: 22,
    });
    expect(missing.status).toBe(409);
    expect(missing.body.error).toContain("install it (apt-get)");
    expect(calls.at(-1)!.stdin).toContain('[ -z "$ag_fw" ] && [ 0 = 1 ]');

    // Asked to install it, the same script installs nftables first.
    geoAnswer = "AG:GEO nftables\n";
    calls = [];
    const set = await request("POST", "/geo", {
      hostId: 1,
      mode: "allow",
      countries: ["de"],
      port: 22,
      install: true,
    });
    expect(set.status).toBe(200);
    expect(set.body.data).toMatchObject({
      mode: "allow",
      countries: ["DE"],
      port: 22,
      networks: { v4: expect.any(Number), v6: expect.any(Number) },
      backend: "nftables",
      method: "nftables",
      check: "ok",
    });
    const stdin = calls.at(-1)!.stdin;
    expect(stdin).toContain('[ -z "$ag_fw" ] && [ 1 = 1 ]');
    expect(stdin).toContain("apt-get install -y -q nftables");
    expect(stdin).toContain("tcp dport != 22 return");
    expect(stdin).toContain("--dport 22 -m set ! --match-set doorman-geo4 src");
    const data = /<<'AGGEODATA'[^\n]*\n([\s\S]*?)\nAGGEODATA/.exec(stdin)![1]!;
    const lines = gunzipSync(Buffer.from(data.replace(/\n/g, ""), "base64"))
      .toString()
      .split("\n");
    // Termix's address, the host's own and local networks are always allowed.
    expect(lines).toContain("a4 203.0.113.50");
    expect(lines).toContain("a4 5.9.10.11");
    expect(lines).toContain("a4 10.0.0.0/8");
    expect(lines.some((l) => l.startsWith("g4 "))).toBe(true);

    // The host restarts: the rule is gone and is set again.
    bootId = "6f1c2a4e-0000-4000-8000-000000000002";
    geoCheckAnswer = "AG:GEOCHECK missing\n";
    nowOffset = 60;
    await request("POST", "/collect", {});
    expect(
      calls.some((c) => c.stdin.includes("nft list chain inet doorman input")),
    ).toBe(true);
    const rule = (await request("GET", "/geo")).body.hosts[0].rule;
    expect(rule.check).toBe("restored");
    expect(rule.bootId).toBe(bootId);
    expect(
      mock.notifications
        .map((n) => n.notification.title)
        .filter((t) => t.startsWith("Country rule")),
    ).toEqual(["Country rule set again on The Ark"]);

    expect((await request("POST", "/geo/remove", { hostId: 1 })).status).toBe(
      200,
    );
    expect((await request("GET", "/geo")).body.hosts[0].rule).toBeNull();
    geoCheckAnswer = "AG:GEOCHECK ok\n";
  });

  it("plays the time range in frames, finds campaigns and names the networks", async () => {
    await request("POST", "/collect", {});
    const lapse = (await request("GET", "/timelapse?range=1h")).body;
    expect(lapse.frameMs).toBe(60_000);
    expect(lapse.frames.length).toBeGreaterThanOrEqual(60);
    const total = lapse.frames.reduce(
      (n: number, f: { total: number }) => n + f.total,
      0,
    );
    expect(total).toBe(6);
    expect(
      lapse.frames.flatMap((f: { countries: [string, number][] }) =>
        f.countries.map(([cc]) => cc),
      ),
    ).toContain("CN");

    const at = Date.now() - 60_000;
    await deps.store.addEvents(
      1,
      ["9.1.1.1", "9.1.1.2", "9.1.2.3", "9.3.1.4"].flatMap((ip) =>
        ["ubnt", "support"].map((detail) => ({
          at,
          ip,
          kind: "invalid" as const,
          detail,
          source: "sshd",
          count: 1,
          country: "US",
        })),
      ),
    );
    const { campaigns } = (await request("GET", "/campaigns")).body;
    expect(campaigns).toHaveLength(1);
    expect(campaigns[0]).toMatchObject({
      group: "ssh",
      details: ["support", "ubnt"],
      addresses: 4,
    });

    const summary = (await request("GET", "/summary")).body as Summary;
    expect(summary.providers.length).toBeGreaterThan(0);
    expect(summary.providers[0]).toMatchObject({
      asn: expect.any(Number),
      name: expect.any(String),
    });
    expect(summary.hourly.reduce((n, [, c]) => n + c, 0)).toBe(14);
    expect(summary.topIps[0]!.provider).not.toBeUndefined();
  });

  it("gives the host list a badge per watched host, with spikes", async () => {
    await request("POST", "/collect", {});
    const badges = async () =>
      (await request("GET", "/badges")).body.badges as Array<{
        hostId: number;
        day: number;
        hour: number;
        bans: number;
        spike: boolean;
      }>;
    expect(await badges()).toEqual([
      { hostId: 1, day: 6, hour: 6, bans: 0, spike: false },
    ]);
    await request("POST", "/ban", { hostId: 1, ip: "1.0.1.1" });
    const at = Date.now() - 60_000;
    await deps.store.addEvents(
      1,
      Array.from({ length: 40 }, (_, i) => ({
        at,
        ip: `9.9.9.${i + 1}`,
        kind: "password" as const,
        detail: "root",
        source: "sshd",
        count: 1,
        country: "US",
      })),
    );
    expect(await badges()).toEqual([
      { hostId: 1, day: 46, hour: 46, bans: 1, spike: true },
    ]);
  });

  it("exports the attackers as CSV and the blocks as a plain list", async () => {
    await request("POST", "/collect", {});
    await request("POST", "/ban", { hostId: 1, ip: "1.0.1.1" });
    const csv = await raw("/export/attackers.csv");
    expect(csv.status).toBe(200);
    expect(csv.type).toContain("text/csv");
    expect(csv.disposition).toMatch(
      /^attachment; filename="doorman-attackers-\d{4}-\d{2}-\d{2}\.csv"$/,
    );
    const lines = csv.text
      .replace(/^\uFEFF/, "")
      .trim()
      .split("\r\n");
    expect(lines[0]).toBe(
      "ip,country,asn,provider,attempts,first_seen,last_seen,hosts,kinds,tried,blocked_on,scanner",
    );
    expect(lines).toHaveLength(4);
    const first = lines[1]!.split(",");
    expect(first[0]).toBe("1.0.1.1");
    expect(first[4]).toBe("3");
    expect(first[7]).toBe("The Ark:3");
    expect(first[10]).toBe("The Ark");

    const blocks = await raw("/export/blocklist.txt");
    expect(blocks.type).toContain("text/plain");
    expect(
      blocks.text.split("\n").filter((l) => l && !l.startsWith("#")),
    ).toEqual(["1.0.1.1"]);
    const busy = await raw("/export/blocklist.txt?what=attackers&min=2");
    expect(
      busy.text.split("\n").filter((l) => l && !l.startsWith("#")),
    ).toEqual(["1.0.1.1", "45.155.205.1"]);
    expect((await raw("/export/attackers.csv?hostId=2")).status).toBe(404);
  });

  it("sends a weekly report once a week, from the second Monday on", async () => {
    await request("POST", "/collect", {});
    const now = Date.now();
    expect(await deps.report.run(now)).toBe(false);
    expect(await deps.report.run(now)).toBe(false);
    await mock.ctx.kv.set("lastWeeklyAt", now - 8 * 86_400_000);
    expect(await deps.report.run(now)).toBe(true);
    const weekly = mock.notifications.filter(
      (n) => n.notification.category === "doorman.weekly",
    );
    expect(weekly).toHaveLength(1);
    expect(weekly[0]!.notification).toMatchObject({
      title: "Doorman weekly: 6 attempts",
      audience: { userId: "user-1" },
      link: { tab: "doorman" },
    });
    expect(weekly[0]!.notification.body).toContain(
      "6 attempts from 3 addresses in 3 countries. Most came from CN (3)",
    );
    expect(await deps.report.run(now)).toBe(false);
  });

  it("refuses the address Termix connects from and the allow list", async () => {
    // The fake host says Termix connects from 2.56.1.1.
    deps.collector.runtime = async () => ({
      bootId: null,
      banCheckAt: null,
      banChecks: {},
      users: [],
      hardening: null,
      loginCountries: null,
      userAlerts: {},
      loginAlerts: {},
      watch: null,
      changes: [],
      external: null,
      trap: null,
      fwTools: null,
      total: 0,
      totalSince: null,
      exposure: null,
      portsSeen: null,
      sessions: null,
      sessionsAt: null,
      updates: null,
      updatesAt: null,
      targetAlerts: {},
      cursor: null,
      lastCollectAt: null,
      lastError: null,
      warnings: [],
      sources: [],
      country: "DE",
      sshClient: "2.56.1.1",
      addresses: [],
      files: {},
      lastSpikeAt: null,
    });
    let res = await request("POST", "/ban", { hostId: 1, ip: "2.56.1.1" });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain("lock Termix out");

    await mock.ctx.settings.set("allowlist", "45.155.205.0/24");
    res = await request("POST", "/ban", { hostId: 1, ip: "45.155.205.1" });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain("allow list");
  });

  it("sends one alert when a host passes the threshold", async () => {
    await mock.ctx.settings.set("spikeThreshold", 3);
    const spikes = () =>
      mock.notifications.filter(
        (n) => n.notification.category === "doorman.spike",
      );
    await request("POST", "/collect", {});
    expect(spikes()).toHaveLength(1);
    expect(spikes()[0]!.notification).toMatchObject({
      dedupeKey: "doorman.spike.1",
    });
    await request("POST", "/collect", {});
    expect(spikes()).toHaveLength(1);
  });

  it("collects due hosts on the timer, as the host's owner", async () => {
    await deps.collector.tick();
    expect(calls).toHaveLength(1);
    // Not due again until the interval is up.
    await deps.collector.tick();
    expect(calls).toHaveLength(1);
  });

  it("streams the watched hosts live over the socket, as their owner", async () => {
    const socket = await openLive();
    expect(socket.closed).toBeNull();
    expect(socket.sent[0]).toEqual({
      type: "hello",
      hosts: [{ id: 1, name: "The Ark" }],
      skipped: 0,
      max: 10,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(follows).toEqual([{ hostId: 1, owner: "user-1" }]);
    socket.close();
    expect(deps.live.hosts()).toEqual([
      { hostId: 1, state: "connecting", viewers: 0 },
    ]);
  });

  it("answers the attempts signal", async () => {
    await request("POST", "/collect", {});
    const outcome = await mock.ctx.operations.run("doorman.attempts", {
      hostId: 1,
    });
    expect(outcome.data).toEqual({ value: 6, status: "ok", label: "6 / 24 h" });
  });
});

describe("setup", () => {
  beforeEach(() => setup(["doorman.view", "doorman.ban", "doorman.setup"]));

  it("lists the editable hosts, what the watched ones read and the global settings", async () => {
    await mock.ctx.settings.setHost(1, "intervalMinutes", 15);
    const { status, body } = await request("GET", "/setup", undefined, {
      "x-forwarded-for": "8.8.4.4, 10.0.0.1",
    });
    expect(status).toBe(200);
    const state = body as SetupState;
    expect(state.hosts).toEqual([
      { id: 2, name: "Spare", address: "root@5.9.10.12", enabled: false },
      { id: 1, name: "The Ark", address: "root@5.9.10.11", enabled: true },
    ]);
    expect(state.options).toMatchObject({ intervalMinutes: 15, useSudo: true });
    expect(state.global).toEqual({
      allowlist: "",
      spikeThreshold: 1000,
      retentionDays: 30,
      autoBlock: false,
    });
    expect(state.yourIp).toBe("8.8.4.4");
  });

  it("turns the chosen hosts on with the same options and the others off", async () => {
    const out = await request("POST", "/setup", {
      hostIds: [2],
      options: OPTIONS,
      global: {
        allowlist: "8.8.4.4 # me\n203.0.113.0/24",
        spikeThreshold: 50,
        retentionDays: 7,
      },
    });
    expect(out.status).toBe(200);
    expect(out.body).toEqual({ enabled: [2], disabled: [1] });
    const host2 = await mock.ctx.settings.getAll("host", 2);
    expect(host2).toMatchObject({ enableDoorman: true, ...OPTIONS });
    expect(await mock.ctx.settings.getHost(1, "enableDoorman")).toBe(false);
    expect(await mock.ctx.settings.get("allowlist")).toBe(
      "8.8.4.4 # me\n203.0.113.0/24",
    );
    expect(await mock.ctx.settings.get("spikeThreshold")).toBe(50);
    expect(await mock.ctx.settings.get("retentionDays")).toBe(7);

    const summary = await request("GET", "/summary");
    expect(summary.body.hosts.map((h: { id: number }) => h.id)).toEqual([2]);
  });

  it("refuses values out of range, bad addresses and hosts the caller can't edit", async () => {
    const post = (body: unknown) => request("POST", "/setup", body);
    expect(
      (
        await post({
          hostIds: [1],
          options: { ...OPTIONS, intervalMinutes: 0 },
        })
      ).status,
    ).toBe(400);
    expect((await post({ hostIds: ["1"], options: OPTIONS })).status).toBe(400);
    expect((await post({ hostIds: [99], options: OPTIONS })).status).toBe(400);
    const bad = await post({
      hostIds: [1],
      options: OPTIONS,
      global: {
        allowlist: "1.2.3.4 nonsense",
        spikeThreshold: 1,
        retentionDays: 1,
      },
    });
    expect(bad.status).toBe(400);
    expect(bad.body.error).toContain("nonsense");
    expect(await mock.ctx.settings.getHost(1, "useSudo")).not.toBe(false);
  });
});

describe("setup without the setup permission", () => {
  beforeEach(() => setup(["doorman.view"]));

  it("sets up hosts but not the global settings", async () => {
    const { body } = await request("GET", "/setup");
    expect(body.global).toBeNull();
    expect(body.yourIp).toBeNull();
    expect(
      (await request("POST", "/setup", { hostIds: [1, 2], options: OPTIONS }))
        .status,
    ).toBe(200);
    expect(await mock.ctx.settings.getHost(2, "enableDoorman")).toBe(true);
    expect(
      (
        await request("POST", "/setup", {
          hostIds: [1],
          options: OPTIONS,
          global: { allowlist: "", spikeThreshold: 1, retentionDays: 1 },
        })
      ).status,
    ).toBe(403);
  });
});

describe("with view only", () => {
  beforeEach(() => setup(["doorman.view"]));

  it("can look but not block", async () => {
    const summary = await request("GET", "/summary");
    expect(summary.body.canBan).toBe(false);
    expect(
      (await request("POST", "/ban", { hostId: 1, ip: "1.0.1.1" })).status,
    ).toBe(403);
    expect(
      (await request("POST", "/unban", { hostId: 1, ip: "1.0.1.1" })).status,
    ).toBe(403);
  });
});

describe("without view", () => {
  beforeEach(() => setup([]));

  it("is refused", async () => {
    expect((await request("GET", "/summary")).status).toBe(403);
    const socket = await openLive();
    expect(socket.closed).toBe(1008);
    expect(socket.sent).toEqual([]);
    expect(follows).toEqual([]);
  });
});

describe("what answers from outside, traps and targets", () => {
  beforeEach(() => setup(["doorman.view", "doorman.ban"]));

  const at = (ago: number) =>
    new Date(Date.now() - ago * 1000).toISOString().replace(/Z$/, "000000Z");

  it("shows open ports, who is logged in and waiting updates per host", async () => {
    extra = [
      "AG:PORTS ss",
      "AG:LISTEN tcp 0.0.0.0:22 sshd",
      "AG:LISTEN tcp 0.0.0.0:6379 redis-server",
      "AG:LISTEN tcp 127.0.0.1:5432 postgres",
      "AG:FW ufw=active firewalld=none",
      "AG:DOCKERPS",
      "AG:DPORT db|0.0.0.0:27017->27017/tcp",
      "AG:WHO",
      "AG:SESS patrick  pts/0        2026-12-12 13:00 (203.0.113.50)",
      "AG:SESS mallory  pts/1        2026-12-12 13:05 (1.0.1.1)",
      "AG:UPD apt 12 3 1 1 1765500000",
    ];
    await request("POST", "/collect", {});
    const res = await request("GET", "/security");
    const host = res.body.hosts[0];
    expect(host.exposure.firewall).toBe("ufw");
    expect(host.exposure.internal).toBe(1);
    expect(
      host.exposure.ports.map(
        (p: { port: number; level: string | null; bypass: boolean }) => [
          p.port,
          p.level,
          p.bypass,
        ],
      ),
    ).toEqual([
      [27017, "high", true],
      [6379, "high", false],
      [22, null, false],
    ]);
    expect(host.sessions).toEqual([
      expect.objectContaining({ user: "patrick", termix: true }),
      expect.objectContaining({
        user: "mallory",
        from: "1.0.1.1",
        country: "CN",
        unusual: true,
        termix: false,
      }),
    ]);
    expect(host.updates).toMatchObject({
      manager: "apt",
      total: 12,
      security: 3,
      auto: true,
      reboot: true,
    });
    // The first reading asks the package manager, later ones don't for a while.
    expect(calls.at(-1)!.stdin).toContain("want_upd=1");
    await request("POST", "/collect", {});
    expect(calls.at(-1)!.stdin).toContain('want_upd=""');
    await request("POST", "/collect", { full: true });
    expect(calls.at(-1)!.stdin).toContain("want_upd=1");
  });

  it("warns once when a risky port starts to answer the internet", async () => {
    extra = ["AG:PORTS ss", "AG:LISTEN tcp 0.0.0.0:22 sshd"];
    await request("POST", "/collect", {});
    const ports = () =>
      mock.notifications.filter(
        (n) => n.notification.category === "doorman.port",
      );
    expect(ports()).toHaveLength(0);
    extra = [
      "AG:PORTS ss",
      "AG:LISTEN tcp 0.0.0.0:22 sshd",
      "AG:LISTEN tcp 0.0.0.0:6379 redis-server",
    ];
    await request("POST", "/collect", {});
    expect(ports()).toHaveLength(1);
    expect(ports()[0]!.notification).toMatchObject({
      title: "Redis (tcp 6379) on The Ark answers the internet",
      severity: "critical",
    });
    await request("POST", "/collect", {});
    expect(ports()).toHaveLength(1);
  });

  it("finds addresses that try several services, and warns once", async () => {
    await request("POST", "/collect", {});
    const targeted = mock.notifications.filter(
      (n) => n.notification.category === "doorman.targeted",
    );
    expect(targeted).toHaveLength(1);
    expect(targeted[0]!.notification.title).toBe(
      "1.0.1.1 goes after The Ark on several services",
    );
    const res = await request("GET", "/targeted?range=24h");
    expect(res.status).toBe(200);
    expect(
      res.body.rows.map((r: { ip: string; groups: string[] }) => [
        r.ip,
        r.groups,
      ]),
    ).toEqual([["1.0.1.1", ["ssh", "web"]]]);
    await request("POST", "/collect", {});
    expect(
      mock.notifications.filter(
        (n) => n.notification.category === "doorman.targeted",
      ),
    ).toHaveLength(1);
  });

  it("tells known scanners apart and leaves them out on request", async () => {
    // 162.142.125.10 belongs to Censys.
    extra = [
      "AG:SRC ssh journal",
      `${(Date.now() / 1000 - 30).toFixed(6)} ark sshd[40]: Invalid user test from 162.142.125.10 port 9`,
    ];
    await request("POST", "/collect", {});
    let res = await request("GET", "/summary?range=24h");
    expect(res.body.noise).toEqual({
      attempts: 1,
      addresses: 1,
      hidden: false,
    });
    expect(
      res.body.topIps.find((r: { ip: string }) => r.ip === "162.142.125.10")
        .scanner,
    ).toBe("Censys");
    const total = res.body.attempts;
    res = await request("GET", "/summary?range=24h&noise=hide");
    expect(res.body.noise.hidden).toBe(true);
    expect(res.body.attempts).toBe(total - 1);
    expect(
      res.body.topIps.some((r: { ip: string }) => r.ip === "162.142.125.10"),
    ).toBe(false);
    const page = await request("GET", "/attackers?range=24h&noise=hide");
    expect(
      page.body.rows.some((r: { ip: string }) => r.ip === "162.142.125.10"),
    ).toBe(false);
    const all = await request("GET", "/attackers?range=24h");
    expect(
      all.body.rows.find((r: { ip: string }) => r.ip === "162.142.125.10")
        .scanner,
    ).toBe("Censys");
    const ip = await request("GET", "/ip?ip=162.142.125.10");
    expect(ip.body.scanner).toBe("Censys");
  });

  it("shows what attackers tried and typed in a honeypot", async () => {
    extra = [
      "AG:SRC pot docker cowrie",
      `${at(40)} 2026-12-12T10:00:00+0000 [HoneyPotSSHTransport,1,45.155.205.1] login attempt [b'root'/b'123456'] failed`,
      `${at(39)} 2026-12-12T10:00:00+0000 [HoneyPotSSHTransport,2,45.155.205.1] login attempt [b'root'/b'admin'] succeeded`,
      `${at(38)} 2026-12-12T10:00:00+0000 [HoneyPotSSHTransport,3,1.0.1.1] login attempt [b'admin'/b'123456'] failed`,
      `${at(37)} 2026-12-12T10:00:00+0000 [CowrieSSHChannel,2,45.155.205.1] CMD: uname -a`,
    ];
    await request("POST", "/collect", {});
    const res = await request("GET", "/honeypot?range=24h");
    expect(res.status).toBe(200);
    const s = res.body.stats;
    expect(s.attempts).toBe(3);
    expect(s.addresses).toBe(2);
    expect(s.commandCount).toBe(1);
    expect(s.users).toEqual([
      { key: "root", count: 2 },
      { key: "admin", count: 1 },
    ]);
    expect(s.passwords[0]).toEqual({ key: "123456", count: 2 });
    expect(s.pairs).toContainEqual({ key: "root / admin", count: 1 });
    expect(s.commands).toEqual([{ key: "uname -a", count: 1 }]);
    expect(s.recent[0]).toMatchObject({
      ip: "45.155.205.1",
      command: "uname -a",
    });
    expect(s.hosts).toEqual([
      { hostId: 1, name: "The Ark", sources: ["honeypot: cowrie"] },
    ]);
    const ip = await request("GET", "/ip?ip=45.155.205.1");
    expect(ip.body.commands).toEqual([{ key: "uname -a", count: 1 }]);
    // A command is no attempt of its own.
    expect(ip.body.total).toBe(4);
  });

  it("keeps a year of days apart from the events", async () => {
    await request("POST", "/collect", {});
    const res = await request("GET", "/calendar");
    expect(res.status).toBe(200);
    const sum = res.body.days.reduce(
      (n: number, [, c]: [number, number]) => n + c,
      0,
    );
    const summary = await request("GET", "/summary?range=24h");
    expect(sum).toBe(summary.body.attempts);
    expect(res.body.since).toEqual(expect.any(Number));
  });
});
