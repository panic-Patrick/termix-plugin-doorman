/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { describe, expect, it } from "vitest";
import {
  aggregate,
  ipFromToken,
  parseAppLine,
  parseCollectOutput,
  parseCustomLine,
  parseCustomSources,
  parseFirewallLine,
  parseHttpLines,
  parseMailLine,
  parseSshLines,
  parseSyslogLine,
  splitDockerLine,
} from "../../src/backend/parse.js";

const NOW = Date.UTC(2026, 11, 10, 14, 30, 0);
const T = (s: number) => (NOW / 1000 - s).toFixed(6);

describe("parseSyslogLine", () => {
  it("reads journal short-unix, RFC 3339 and classic syslog stamps", () => {
    expect(parseSyslogLine(`${T(60)} ark sshd[812]: hello`, NOW, 0)).toEqual({
      at: NOW - 60_000,
      pid: "sshd:812",
      message: "hello",
    });
    expect(
      parseSyslogLine(
        "2026-12-10T15:29:00.123456+01:00 ark sshd-session[9]: hi",
        NOW,
        0,
      )?.at,
    ).toBe(Date.UTC(2026, 11, 10, 14, 29, 0, 123));
    // A classic line has no zone: the host's offset (+01:00) is applied.
    expect(
      parseSyslogLine("Dec 10 15:29:00 ark sshd[9]: hi", NOW, 60)?.at,
    ).toBe(Date.UTC(2026, 11, 10, 14, 29, 0));
    // A December line read in January belongs to last year.
    expect(
      parseSyslogLine(
        "Dec 31 23:00:00 ark sshd[9]: hi",
        Date.UTC(2027, 0, 1, 1),
        0,
      )?.at,
    ).toBe(Date.UTC(2026, 11, 31, 23));
    expect(parseSyslogLine(`${T(1)} ark CRON[1]: no`, NOW, 0)).toBeNull();
  });

  it("reads Docker's own timestamps", () => {
    expect(
      splitDockerLine("2026-12-10T14:00:00.123456789Z hello world"),
    ).toEqual({
      at: Date.UTC(2026, 11, 10, 14, 0, 0, 123),
      rest: "hello world",
    });
    expect(splitDockerLine("no stamp")).toBeNull();
  });

  it("reads addresses with ports, brackets and trailing dots", () => {
    expect(ipFromToken("203.0.113.7:51234")).toBe("203.0.113.7");
    expect(ipFromToken("[2001:db8::1]:443")).toBe("2001:db8::1");
    expect(ipFromToken("203.0.113.7.")).toBe("203.0.113.7");
    expect(ipFromToken("::ffff:203.0.113.7")).toBe("203.0.113.7");
    expect(ipFromToken("host.example")).toBeNull();
  });
});

describe("SSH", () => {
  it("counts one attempt per connection, or one per wrong password", () => {
    const lines = [
      `${T(50)} ark sshd[100]: Invalid user admin from 45.155.205.1 port 40000`,
      `${T(49)} ark sshd[100]: Failed password for invalid user admin from 45.155.205.1 port 40000 ssh2`,
      `${T(48)} ark sshd[100]: Failed password for invalid user admin from 45.155.205.1 port 40000 ssh2`,
      `${T(47)} ark sshd[100]: Connection closed by invalid user admin 45.155.205.1 port 40000 [preauth]`,
      `${T(40)} ark sshd[200]: Failed password for root from 218.92.0.1 port 5000 ssh2`,
      `${T(30)} ark sshd[300]: Connection closed by authenticating user root 183.81.169.1 port 6000 [preauth]`,
      `${T(20)} ark sshd[400]: Did not receive identification string from 8.8.4.4 port 7000`,
      `${T(19)} ark sshd[401]: banner exchange: Connection from 2a01:4f8::9 port 7001: invalid format`,
      `${T(10)} ark sshd[500]: Accepted publickey for patrick from 5.9.10.11 port 50000 ssh2: ED25519 SHA256:abc`,
      `${T(9)} ark sshd[500]: pam_unix(sshd:session): session opened for user patrick`,
    ];
    const events = parseSshLines(lines, NOW);
    const by = (ip: string) => events.find((e) => e.ip === ip);
    expect(by("45.155.205.1")).toMatchObject({
      kind: "invalid",
      detail: "admin",
      count: 2,
      source: "sshd",
    });
    expect(by("218.92.0.1")).toMatchObject({
      kind: "password",
      detail: "root",
      count: 1,
    });
    expect(by("183.81.169.1")).toMatchObject({
      kind: "preauth",
      detail: "root",
      count: 1,
    });
    expect(by("8.8.4.4")).toMatchObject({
      kind: "probe",
      detail: "",
      count: 1,
    });
    expect(by("2a01:4f8::9")).toMatchObject({ kind: "probe" });
    expect(by("5.9.10.11")).toMatchObject({
      kind: "login",
      detail: "patrick (publickey)",
    });
    expect(events).toHaveLength(6);
  });

  it("keeps odd user names short and printable", () => {
    const [e] = parseSshLines(
      [
        `${T(5)} ark sshd[1]: Invalid user ${"x".repeat(100)}\u0007 from 8.8.8.8 port 1`,
      ],
      NOW,
    );
    expect(e!.detail).toHaveLength(64);
  });
});

describe("web", () => {
  it("reads common and combined log lines and keeps 4xx scans", () => {
    const events = parseHttpLines([
      '45.155.205.1 - - [10/Dec/2026:14:20:01 +0000] "GET /wp-login.php?x=1 HTTP/1.1" 404 19 "-" "curl" 12 "router@docker" "-" 1ms',
      '45.155.205.1 - - [10/Dec/2026:15:20:02 +0100] "GET /.env HTTP/1.1" 403 0 "-" "-"',
      'example.com:443 2001:db8::7 - - [10/Dec/2026:14:20:05 +0000] "POST /xmlrpc.php HTTP/1.1" 405 0 "-" "-"',
      '8.8.8.8 - - [10/Dec/2026:14:20:03 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla"',
      '8.8.8.8 - - [10/Dec/2026:14:20:04 +0000] "GET /favicon.ico HTTP/1.1" 404 0 "-" "Mozilla"',
    ]);
    expect(events.map((e) => [e.ip, e.detail, e.at])).toEqual([
      ["45.155.205.1", "/wp-login.php", Date.UTC(2026, 11, 10, 14, 20, 1)],
      ["45.155.205.1", "/.env", Date.UTC(2026, 11, 10, 14, 20, 2)],
      ["2001:db8::7", "/xmlrpc.php", Date.UTC(2026, 11, 10, 14, 20, 5)],
    ]);
  });

  it("reads Traefik and Caddy JSON logs", () => {
    const [traefik, caddy] = parseHttpLines([
      JSON.stringify({
        ClientHost: "1.0.1.1",
        RequestPath: "/phpmyadmin/",
        DownstreamStatus: 404,
        StartUTC: "2026-12-10T14:00:00Z",
      }),
      JSON.stringify({
        ts: 1_765_375_200.5,
        status: 401,
        request: { remote_ip: "1.0.1.2", uri: "/admin?x" },
      }),
    ]);
    expect(traefik).toMatchObject({
      ip: "1.0.1.1",
      detail: "/phpmyadmin/",
      at: Date.UTC(2026, 11, 10, 14),
    });
    expect(caddy).toMatchObject({
      ip: "1.0.1.2",
      detail: "/admin",
      at: 1_765_375_200_500,
    });
  });
});

describe("mail", () => {
  it.each([
    [
      "Postfix",
      "warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=info@example.com",
      { ip: "203.0.113.7", detail: "info@example.com", count: 1 },
    ],
    [
      "Postfix",
      "warning: mail.example[2001:db8::5]: SASL PLAIN authentication failed: ",
      { ip: "2001:db8::5", detail: "" },
    ],
    [
      "Dovecot",
      "imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 15 secs): user=<info@example.com>, method=PLAIN, rip=203.0.113.8, lip=10.0.0.2, TLS",
      { ip: "203.0.113.8", detail: "info@example.com", count: 3 },
    ],
    [
      "Exim",
      "dovecot_login authenticator failed for (User) [203.0.113.9]:53204: 535 Incorrect authentication data (set_id=info@example.com)",
      { ip: "203.0.113.9", detail: "info@example.com" },
    ],
  ])("%s", (name, line, expected) => {
    expect(parseMailLine(line, NOW)).toMatchObject({
      ...expected,
      kind: "mail",
      source: `mail:${name}`,
      at: NOW,
    });
  });

  it("ignores logins that worked", () => {
    expect(
      parseMailLine(
        "imap-login: Login: user=<a@b.c>, method=PLAIN, rip=203.0.113.8",
        NOW,
      ),
    ).toBeNull();
  });
});

describe("web apps", () => {
  it.each([
    [
      "Vaultwarden",
      "[2026-12-10 14:00:00.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.7. Username: me@example.com.",
      { ip: "203.0.113.7", detail: "me@example.com" },
    ],
    [
      "Vaultwarden",
      "[vaultwarden::api::core::two_factor][ERROR] Invalid TOTP code! Server time: 2026-12-10 14:00:00 UTC IP: 2001:db8::8",
      { ip: "2001:db8::8", detail: "" },
    ],
    [
      "Gitea",
      "2026/12/10 14:00:00 ...rs/web/auth/auth.go:178:SignInPost() [W] Failed authentication attempt for admin from 203.0.113.7:51234: invalid credentials",
      { ip: "203.0.113.7", detail: "admin" },
    ],
    [
      "Home Assistant",
      "2026-12-10 14:00:00.123 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from scanner.example (203.0.113.7). Requested URL: '/auth/login_flow/abc'.",
      { ip: "203.0.113.7" },
    ],
    [
      "Home Assistant",
      "Login attempt or request with invalid authentication from 203.0.113.9. Requested URL: '/api/'.",
      { ip: "203.0.113.9" },
    ],
    [
      "Jellyfin",
      '[14:00:00] [INF] [12] Jellyfin.Server.Implementations.Users.UserManager: Authentication request for "admin" has been denied (IP: "203.0.113.7").',
      { ip: "203.0.113.7", detail: "admin" },
    ],
    [
      "Proxmox VE",
      "authentication failure; rhost=::ffff:203.0.113.7 user=root@pam msg=Authentication failure",
      { ip: "203.0.113.7", detail: "root@pam" },
    ],
    [
      "Nextcloud",
      '{"reqId":"x","level":2,"remoteAddr":"203.0.113.7","app":"core","message":"Login failed: admin (Remote IP: 203.0.113.7)"}',
      { ip: "203.0.113.7", detail: "admin" },
    ],
  ])("%s", (name, line, expected) => {
    expect(parseAppLine(line, NOW)).toMatchObject({
      ...expected,
      kind: "app",
      source: `app:${name}`,
    });
  });
});

describe("firewall", () => {
  it("reads ufw, firewalld and iptables drops by port", () => {
    expect(
      parseFirewallLine(
        "[UFW BLOCK] IN=eth0 OUT= MAC=00:00 SRC=203.0.113.7 DST=5.9.10.11 LEN=44 PROTO=TCP SPT=40000 DPT=23 WINDOW=1024 SYN",
        NOW,
      ),
    ).toMatchObject({
      ip: "203.0.113.7",
      detail: "TCP 23",
      kind: "firewall",
      source: "firewall",
    });
    expect(
      parseFirewallLine(
        "filter_IN_public_REJECT: IN=eth0 OUT= SRC=2001:db8::7 DST=2001:db8::1 PROTO=UDP DPT=161",
        NOW,
      ),
    ).toMatchObject({ ip: "2001:db8::7", detail: "UDP 161" });
    expect(
      parseFirewallLine(
        "IPTables-Dropped: IN=eth0 SRC=203.0.113.8 DST=5.9.10.11 PROTO=ICMP TYPE=8",
        NOW,
      ),
    ).toMatchObject({ detail: "ICMP" });
  });

  it("skips packets the firewall let through", () => {
    expect(
      parseFirewallLine(
        "[UFW ALLOW] IN=eth0 SRC=203.0.113.7 PROTO=TCP DPT=22",
        NOW,
      ),
    ).toBeNull();
    expect(
      parseFirewallLine(
        "[UFW AUDIT] IN=eth0 SRC=203.0.113.7 PROTO=TCP DPT=22",
        NOW,
      ),
    ).toBeNull();
  });
});

describe("custom sources", () => {
  it("reads valid lines and reports the rest", () => {
    const { sources, invalid } = parseCustomSources(
      [
        "# a comment",
        "MyApp | docker:myapp | login failed for (?<user>\\S+) from (?<ip>[0-9a-fA-F:.]+)",
        "Legacy | file:/var/log/legacy.log | denied (?<ip>\\S+)",
        "Unit | journal:my-app.service | bad (?<ip>\\S+)",
        "No ip group | docker:x | from (\\S+)",
        "Bad target | docker:$(id) | (?<ip>\\S+)",
        "Bad path | file:/var/log/../../etc/shadow | (?<ip>\\S+)",
        "Bad regex | docker:x | (?<ip>[",
        "Missing parts",
      ].join("\n"),
    );
    expect(sources.map((s) => [s.name, s.type, s.target])).toEqual([
      ["MyApp", "docker", "myapp"],
      ["Legacy", "file", "/var/log/legacy.log"],
      ["Unit", "journal", "my-app.service"],
    ]);
    expect(invalid).toEqual([5, 6, 7, 8, 9]);
    expect(
      parseCustomLine(
        sources[0]!,
        "login failed for bob from 203.0.113.7",
        NOW,
      ),
    ).toMatchObject({
      ip: "203.0.113.7",
      detail: "bob",
      kind: "custom",
      source: "custom:MyApp",
    });
    expect(
      parseCustomLine(sources[0]!, "login failed for bob from nowhere", NOW),
    ).toBeNull();
  });
});

describe("parseCollectOutput", () => {
  it("splits the script output into its parts", () => {
    const custom = parseCustomSources(
      "MyApp | docker:myapp | denied (?<ip>\\S+)",
    ).sources;
    const out = parseCollectOutput(
      [
        `AG:NOW ${NOW / 1000}`,
        "AG:TZ +0100",
        "AG:SSH 203.0.113.50 51234 5.9.10.11 22",
        "AG:ADDR 5.9.10.11 10.0.1.2 2a01:4f8::1",
        "AG:SRC ssh journal",
        `${T(30)} ark sshd[1]: Invalid user oracle from 1.0.1.1 port 2`,
        "No journal files were opened due to insufficient permissions.",
        "AG:FILE 1234 5678 /var/log/nginx/access.log",
        "AG:SRC web file /var/log/nginx/access.log",
        '8.8.8.8 - - [10/Dec/2026:14:20:01 +0000] "GET /.git/config HTTP/1.1" 404 0 "-" "-"',
        "AG:SRC app docker vaultwarden",
        "2026-12-10T14:25:00.000000001Z [vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.7. Username: x@y.z.",
        "AG:SRC mail journal",
        `${T(20)} mx postfix/smtpd[77]: warning: unknown[203.0.113.8]: SASL LOGIN authentication failed: x`,
        "AG:SRC fw journal",
        `${T(10)} ark kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.9 DST=5.9.10.11 PROTO=TCP DPT=3389`,
        "AG:SRC custom docker 0",
        "2026-12-10T14:26:00Z denied 203.0.113.10",
        "AG:WARN truncated",
      ].join("\n"),
      0,
      custom,
    );
    expect(out.now).toBe(NOW / 1000);
    expect(out.tzOffsetMinutes).toBe(60);
    expect(out.sshClient).toBe("203.0.113.50");
    expect(out.sshServer).toBe("5.9.10.11");
    expect(out.addresses).toEqual(["5.9.10.11", "10.0.1.2", "2a01:4f8::1"]);
    expect(out.files).toEqual({
      "/var/log/nginx/access.log": { ino: "1234", off: 5678 },
    });
    expect(out.sources).toEqual([
      "ssh: journal",
      "web: /var/log/nginx/access.log",
      "app: vaultwarden",
      "mail: journal",
      "firewall: journal",
      "custom: MyApp",
    ]);
    expect(out.warnings).toEqual(["journal-permission", "truncated"]);
    const by = Object.fromEntries(out.events.map((e) => [e.kind, e]));
    expect(by.invalid).toMatchObject({ source: "sshd", window: "time" });
    expect(by.http).toMatchObject({
      source: "web:access.log",
      window: "offset",
    });
    expect(by.app).toMatchObject({
      source: "app:Vaultwarden",
      window: "time",
      at: Date.UTC(2026, 11, 10, 14, 25),
    });
    expect(by.mail).toMatchObject({
      source: "mail:Postfix",
      ip: "203.0.113.8",
    });
    expect(by.firewall).toMatchObject({ detail: "TCP 3389" });
    expect(by.custom).toMatchObject({
      source: "custom:MyApp",
      ip: "203.0.113.10",
    });
  });

  it("folds repeats into one row", () => {
    const rows = aggregate([
      {
        at: 1,
        ip: "1.1.1.1",
        kind: "invalid",
        detail: "a",
        source: "sshd",
        count: 1,
      },
      {
        at: 5,
        ip: "1.1.1.1",
        kind: "invalid",
        detail: "a",
        source: "sshd",
        count: 2,
      },
      {
        at: 3,
        ip: "1.1.1.1",
        kind: "invalid",
        detail: "b",
        source: "sshd",
        count: 1,
      },
    ]);
    expect(rows).toEqual([
      {
        at: 5,
        ip: "1.1.1.1",
        kind: "invalid",
        detail: "a",
        source: "sshd",
        count: 3,
      },
      {
        at: 3,
        ip: "1.1.1.1",
        kind: "invalid",
        detail: "b",
        source: "sshd",
        count: 1,
      },
    ]);
  });
});
