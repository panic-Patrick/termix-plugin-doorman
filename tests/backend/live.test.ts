/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveParser } from "../../src/backend/live-parse.js";
import {
  createLiveHub,
  FLUSH_MS,
  MAX_FAILURES,
  STOP_GRACE_MS,
  type Follow,
  type FollowHandlers,
} from "../../src/backend/live.js";
import { parseCustomSources } from "../../src/backend/parse.js";
import { liveScript, type LiveOptions } from "../../src/backend/scripts.js";
import type { HostSettings } from "../../src/backend/collector.js";
import type { LiveMessage } from "../../src/shared/types.js";

const options = (over: Partial<LiveOptions> = {}): LiveOptions => ({
  web: true,
  mail: true,
  apps: true,
  firewall: true,
  custom: [],
  ...over,
});

describe("live script", () => {
  let dir: string;
  let bin: string;

  /** A fake command that runs the body. */
  const fake = (name: string, body: string) => {
    const file = path.join(bin, name);
    fs.writeFileSync(file, `#!/bin/sh\n${body}\n`);
    fs.chmodSync(file, 0o755);
  };

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-live-"));
    bin = path.join(dir, "bin");
    fs.mkdirSync(bin);
    fs.mkdirSync(path.join(dir, "log", "nginx"), { recursive: true });
  });
  afterEach(() => {
    try {
      execFileSync("pkill", ["-f", dir]);
    } catch {
      // Nothing left, as it should be.
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it.each([
    ["everything", options()],
    [
      "nothing optional",
      options({ web: false, mail: false, apps: false, firewall: false }),
    ],
    [
      "custom sources",
      options({
        custom: [
          { type: "docker", target: "my app" },
          { type: "file", target: "/var/log/it's.log" },
          { type: "journal", target: "gitea.service" },
        ],
      }),
    ],
  ])("parses under bash: %s", (_name, o) => {
    expect(() =>
      execFileSync("bash", ["-n"], { input: liveScript(o) }),
    ).not.toThrow();
  });

  it("follows every source, filters the lines and stops everything when stdin ends", async () => {
    fake(
      "journalctl",
      `case "$*" in
  *_COMM=sshd*) i=0; while true; do i=$((i+1)); echo "1765450000.$i ark sshd-session[4$i]: Invalid user admin$i from 1.0.1.$i port 22"; sleep 0.1; done ;;
  *_TRANSPORT=kernel*) while true; do echo "1765450000.5 ark kernel: [UFW BLOCK] IN=eth0 SRC=45.155.205.1 DST=5.9.10.11 PROTO=TCP DPT=23"; echo "1765450000.6 ark kernel: martian source"; sleep 0.1; done ;;
  *) sleep 1000 ;;
esac`,
    );
    fake("systemctl", "exit 1");
    fake(
      "docker",
      `case "$1" in
  ps) echo "proxy traefik:v3"; echo "db postgres:16" ;;
  logs) while true; do echo '2026-12-11T12:00:00.1Z 1.0.1.1 - - [11/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "-"'; echo '2026-12-11T12:00:00.2Z 1.0.1.1 - - [11/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 0 "-" "-"'; sleep 0.1; done ;;
esac`,
    );
    const access = path.join(dir, "log", "nginx", "access.log");
    fs.writeFileSync(access, "an old line that is not followed\n");
    const script = liveScript(options({ maxSeconds: 60 }))
      .replace("[ -d /run/systemd/system ]", "true")
      .replaceAll("/var/log/", `${dir}/log/`);
    const child = spawn("bash", ["-s"], {
      env: { PATH: `${bin}:/usr/bin:/bin` },
    });
    let out = "";
    child.stdout.on("data", (chunk) => (out += chunk));
    child.stdin.write(script);
    await new Promise((resolve) => setTimeout(resolve, 500));
    fs.appendFileSync(
      access,
      '9.9.9.9 - - [11/Dec/2026:12:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 0 "-" "-"\n',
    );
    await new Promise((resolve) => setTimeout(resolve, 700));
    const exited = new Promise<number | null>((resolve) =>
      child.on("exit", (code) => resolve(code)),
    );
    child.stdin.end();
    expect(await exited).toBe(0);

    const parser = new LiveParser();
    const events = out.split("\n").flatMap((line) => parser.line(line));
    expect(parser.ready).toBe(true);
    expect(parser.sources).toEqual([
      "ssh: journal",
      `web: ${access}`,
      "web: proxy",
      "firewall: journal",
    ]);
    const kinds = new Set(events.map((e) => `${e.kind} ${e.source}`));
    expect(kinds).toEqual(
      new Set([
        "invalid sshd",
        "http web:access.log",
        "http web:proxy",
        "firewall firewall",
      ]),
    );
    expect(out).not.toContain("an old line");
    expect(out).not.toContain("GET / HTTP");
    expect(out).not.toContain("martian");

    // Nothing of it keeps running on the host.
    await new Promise((resolve) => setTimeout(resolve, 300));
    const left = execFileSync("ps", ["-eo", "args"], { encoding: "utf8" })
      .split("\n")
      .filter((line) => line.includes(dir));
    expect(left).toEqual([]);
  });
});

describe("live parser", () => {
  const ssh = (pid: number, message: string) =>
    `0|1765450000.${pid} ark sshd-session[${pid}]: ${message}`;

  it("counts an SSH connection once, and again for every further wrong password", () => {
    const p = new LiveParser();
    p.line("AG:SRC 0 ssh journal");
    const events = [
      ssh(10, "Invalid user admin from 1.0.1.1 port 4"),
      ssh(
        10,
        "Failed password for invalid user admin from 1.0.1.1 port 4 ssh2",
      ),
      ssh(
        10,
        "Connection closed by invalid user admin 1.0.1.1 port 4 [preauth]",
      ),
      ssh(11, "Failed password for root from 1.0.1.2 port 5 ssh2"),
      ssh(11, "Failed password for root from 1.0.1.2 port 5 ssh2"),
      ssh(12, "Accepted publickey for root from 203.0.113.50 port 6 ssh2"),
    ].flatMap((line) => p.line(line));
    expect(events.map((e) => [e.ip, e.kind, e.detail, e.count])).toEqual([
      ["1.0.1.1", "invalid", "admin", 1],
      ["1.0.1.2", "password", "root", 1],
      ["1.0.1.2", "password", "root", 1],
    ]);
  });

  it("reads web, mail, app, firewall and custom lines, and ignores unknown sources", () => {
    const { sources } = parseCustomSources(
      "Legacy | file:/var/log/legacy.log | bad login from (?<ip>\\S+)",
    );
    const p = new LiveParser(sources);
    for (const line of [
      "AG:TZ +0100",
      "AG:SRC 0 web docker proxy",
      "AG:SRC 1 fw journal",
      "AG:SRC 2 app docker vaultwarden",
      "AG:SRC 3 custom file 0",
      "AG:SRC 4 weird thing",
      "AG:LIVE 5",
    ])
      p.line(line);
    expect(p.ready).toBe(true);
    const got = [
      '0|2026-12-11T12:00:00.1Z 1.0.1.1 - - [11/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "-"',
      "1|1765450000.5 ark kernel: [UFW BLOCK] IN=eth0 SRC=45.155.205.1 DST=5.9.10.11 PROTO=TCP DPT=23",
      "2|2026-12-11T12:00:00.1Z [2026-12-11 12:00:00.100][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 1.0.1.9. Username: me@example.com.",
      "3|bad login from 7.7.7.7",
      "4|1.2.3.4 anything",
      "9|1.2.3.4 anything",
    ].flatMap((line) => p.line(line));
    expect(got.map((e) => [e.kind, e.ip, e.source])).toEqual([
      ["http", "1.0.1.1", "web:proxy"],
      ["firewall", "45.155.205.1", "firewall"],
      ["app", "1.0.1.9", "app:Vaultwarden"],
      ["custom", "7.7.7.7", "custom:Legacy"],
    ]);
  });

  it("notes a journal it may not read", () => {
    const p = new LiveParser();
    p.line("AG:SRC 0 ssh journal");
    p.line("0|No journal files were opened due to insufficient permissions.");
    expect(p.warnings).toEqual(["journal-permission"]);
  });
});

describe("live hub", () => {
  const settings: HostSettings = {
    enabled: true,
    sudo: true,
    intervalMs: 300_000,
    web: true,
    mail: true,
    apps: true,
    firewall: true,
    custom: [],
    customInvalid: [],
    country: null,
  };
  let runs: Array<{
    hostId: number;
    owner: string;
    handlers: FollowHandlers;
    stop: ReturnType<typeof vi.fn>;
  }>;
  let enabled: boolean;

  const follow: Follow = async (hostId, owner, command, script, handlers) => {
    expect(command).toContain("bash -s");
    expect(script).toContain("AG:LIVE");
    const stop = vi.fn();
    runs.push({ hostId, owner, handlers, stop });
    return { stop };
  };
  const hub = () =>
    createLiveHub({
      collector: { settings: async () => ({ ...settings, enabled }) },
      geo: { lookup: () => "CN" } as never,
      follow,
      asn: () => ({ lookup: () => ({ asn: 4134, name: "CHINANET" }) }) as never,
    });
  const tick = async (ms = 0) => {
    await vi.advanceTimersByTimeAsync(ms);
  };
  const viewer = () => {
    const got: LiveMessage[] = [];
    return { got, send: (m: LiveMessage) => got.push(m) };
  };
  const hosts = [
    { id: 1, name: "web-01", ownerId: "owner-1" },
    { id: 2, name: "mail", ownerId: "owner-2" },
  ];

  beforeEach(() => {
    vi.useFakeTimers();
    runs = [];
    enabled = true;
  });
  afterEach(() => vi.useRealTimers());

  it("starts one script per host as its owner, shares it and sends the events", async () => {
    const h = hub();
    const a = viewer();
    const b = viewer();
    h.attach(hosts, 3, a.send);
    await tick();
    h.attach([hosts[0]!], 0, b.send);
    await tick();
    expect(runs.map((r) => [r.hostId, r.owner])).toEqual([
      [1, "owner-1"],
      [2, "owner-2"],
    ]);
    expect(a.got[0]).toEqual({
      type: "hello",
      hosts: [
        { id: 1, name: "web-01" },
        { id: 2, name: "mail" },
      ],
      skipped: 3,
      max: 10,
    });

    const run = runs[0]!.handlers;
    run.line("AG:SRC 0 ssh journal");
    run.line("AG:LIVE 1");
    run.line(
      "0|1765450000.1 ark sshd-session[41]: Invalid user admin from 1.0.1.1 port 22",
    );
    run.line(
      "0|1765450000.2 ark sshd-session[42]: Invalid user admin from 1.0.1.1 port 22",
    );
    await tick(FLUSH_MS);
    for (const v of [a, b]) {
      expect(v.got).toContainEqual(
        expect.objectContaining({ type: "status", hostId: 1, state: "live" }),
      );
      const batch = v.got.find((m) => m.type === "events");
      expect(batch).toEqual({
        type: "events",
        dropped: 0,
        events: [
          expect.objectContaining({
            hostId: 1,
            ip: "1.0.1.1",
            country: "CN",
            kind: "invalid",
            count: 2,
            provider: "CHINANET",
          }),
        ],
      });
    }
  });

  it("stops a host a little after its last viewer left, not before", async () => {
    const h = hub();
    const a = h.attach(hosts, 0, viewer().send);
    await tick();
    h.detach(a);
    await tick(STOP_GRACE_MS / 2);
    const back = h.attach(hosts, 0, viewer().send);
    await tick(STOP_GRACE_MS);
    expect(runs).toHaveLength(2);
    expect(runs.every((r) => r.stop.mock.calls.length === 0)).toBe(true);
    h.detach(back);
    await tick(STOP_GRACE_MS);
    expect(runs.every((r) => r.stop.mock.calls.length === 1)).toBe(true);
    expect(h.hosts()).toEqual([]);
  });

  it("tries again after the connection ended, then gives up with the reason", async () => {
    const h = hub();
    const a = viewer();
    h.attach([hosts[0]!], 0, a.send);
    await tick();
    for (let i = 0; i < MAX_FAILURES; i++) {
      runs[runs.length - 1]!.handlers.end("Connection reset");
      await tick(150_000);
    }
    expect(runs).toHaveLength(MAX_FAILURES);
    expect(a.got).toContainEqual(
      expect.objectContaining({ hostId: 1, state: "retrying" }),
    );
    expect(a.got[a.got.length - 1]).toEqual(
      expect.objectContaining({
        hostId: 1,
        state: "error",
        error: "Connection reset",
      }),
    );
    // A new viewer tries again.
    h.attach([hosts[0]!], 0, viewer().send);
    await tick();
    expect(runs).toHaveLength(MAX_FAILURES + 1);
  });

  it("does not follow a host Doorman is off for", async () => {
    enabled = false;
    const h = hub();
    const a = viewer();
    h.attach([hosts[0]!], 0, a.send);
    await tick();
    expect(runs).toHaveLength(0);
    expect(a.got).toContainEqual(
      expect.objectContaining({
        state: "retrying",
        error: "Doorman is off for this host",
      }),
    );
  });
});
