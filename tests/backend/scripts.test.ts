/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  banCheckScript,
  banScript,
  collectScript,
  parseBanned,
  parseBanCheck,
  unbanScript,
  type CollectOptions,
  unbanExternalScript,
} from "../../src/backend/scripts.js";
import {
  parseCollectOutput,
  parseCustomSources,
} from "../../src/backend/parse.js";
import {
  geoApplyScript,
  geoCheckScript,
  geoRemoveScript,
  setData,
} from "../../src/backend/geoblock.js";

let dir: string;
let bin: string;
let log: string;

/** A fake command that writes its arguments to the log and runs the body. */
function fake(name: string, body = "exit 0") {
  const file = path.join(bin, name);
  fs.writeFileSync(file, `#!/bin/sh\necho "${name} $*" >> "${log}"\n${body}\n`);
  fs.chmodSync(file, 0o755);
}

function run(script: string, env: Record<string, string> = {}) {
  const calls = () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "");
  try {
    const stdout = execFileSync("/bin/sh", ["-s"], {
      input: script,
      env: { PATH: `${bin}:/usr/bin:/bin`, ...env },
      encoding: "utf8",
    });
    return { code: 0, stdout, calls: calls() };
  } catch (error) {
    const e = error as { status: number; stdout: string };
    return { code: e.status, stdout: e.stdout, calls: calls() };
  }
}

const options = (over: Partial<CollectOptions> = {}): CollectOptions => ({
  since: 1_700_000_000,
  web: true,
  mail: true,
  apps: true,
  firewall: true,
  files: {},
  custom: [],
  ...over,
});

/** Points the script's fixed paths at the test folder. */
function local(script: string, systemd: boolean) {
  return script
    .replace("[ -d /run/systemd/system ]", systemd ? "true" : "false")
    .replaceAll("/var/log/", `${dir}/log/`);
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-"));
  bin = path.join(dir, "bin");
  log = path.join(dir, "calls.log");
  fs.mkdirSync(bin);
  fs.mkdirSync(path.join(dir, "log", "nginx"), { recursive: true });
  // The real ones would answer on the test machine; these say nothing is there.
  for (const name of [
    "journalctl",
    "docker",
    "systemctl",
    "postfix",
    "dovecot",
    "exim",
    "exim4",
  ]) {
    fake(name, "exit 1");
    fs.rmSync(path.join(bin, name));
  }
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("scripts parse under sh", () => {
  it.each([
    ["collect", collectScript(options())],
    [
      "collect, nothing optional",
      collectScript(
        options({ web: false, mail: false, apps: false, firewall: false }),
      ),
    ],
    [
      "collect with files and custom sources",
      collectScript(
        options({
          files: {
            "/var/log/nginx/access.log": { ino: "12", off: 34 },
            "/var/log/it's here.log": { ino: "5", off: 0 },
          },
          custom: [
            { type: "docker", target: "myapp" },
            { type: "file", target: "/var/log/legacy app.log" },
            { type: "journal", target: "my-app.service" },
          ],
        }),
      ),
    ],
    ["ban", banScript("203.0.113.9")],
    ["unban", unbanScript("2001:db8::9")],
    ["ban check", banCheckScript(["203.0.113.9", "2001:db8::9", "bad;rm"])],
    ["ban check, nothing", banCheckScript([])],
    [
      "country block",
      geoApplyScript(
        "block",
        null,
        setData({ v4: ["1.0.1.0/24"], v6: [] }, { v4: [], v6: [] }),
      ),
    ],
    [
      "country allow",
      geoApplyScript(
        "allow",
        2222,
        setData(
          { v4: [], v6: ["2001:db8::/32"] },
          { v4: ["10.0.0.0/8"], v6: [] },
        ),
      ),
    ],
    ["country check", geoCheckScript("allow", 22)],
    ["country remove", geoRemoveScript()],
    [
      "lift fail2ban",
      unbanExternalScript({ via: "fail2ban", jail: "sshd", ip: "1.2.3.4" }),
    ],
    [
      "lift crowdsec",
      unbanExternalScript({
        via: "crowdsec",
        where: "docker:crowdsec",
        ip: "1.2.3.0/24",
      }),
    ],
  ])("%s", (_name, script) => {
    expect(() =>
      execFileSync("/bin/sh", ["-n"], { input: script }),
    ).not.toThrow();
  });
});

describe("collectScript on a systemd host", () => {
  it("reads sshd, mail, apps and the firewall from the journal and Docker by image", () => {
    fake(
      "journalctl",
      `case "$*" in
  *_COMM=sshd*) echo "1700000001.000000 ark sshd[1]: Invalid user x from 1.0.1.1 port 2" ;;
  *SYSLOG_FACILITY=2*) echo "1700000002.000000 mx postfix/smtpd[3]: warning: unknown[203.0.113.8]: SASL LOGIN authentication failed: x"; echo "1700000002.500000 mx postfix/smtpd[3]: connect from somewhere" ;;
  *_TRANSPORT=kernel*) echo "1700000003.000000 ark kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.9 DST=5.9.10.11 PROTO=TCP DPT=23"; echo "1700000003.000000 ark kernel: eth0: link up" ;;
  *vaultwarden.service*) echo "1700000004.000000 ark vaultwarden[9]: [ERROR] Username or password is incorrect. Try again. IP: 203.0.113.7. Username: a@b.c." ;;
esac`,
    );
    fake(
      "systemctl",
      'case "$2" in vaultwarden.service) exit 0 ;; esac; exit 1',
    );
    fake("postfix");
    fake(
      "docker",
      `case "$1" in
  ps) printf 'coolify-proxy traefik:v3.1\\nmy-vault vaultwarden/server:latest\\ndb postgres:16\\n' ;;
  logs) case "$5" in
    coolify-proxy) echo '2026-12-10T14:20:01.000000000Z 1.0.1.1 - - [10/Dec/2026:14:20:01 +0000] "GET /.env HTTP/1.1" 404 0 "-" "-"'; echo '2026-12-10T14:20:02.000000000Z 1.0.1.1 - - [10/Dec/2026:14:20:02 +0000] "GET / HTTP/1.1" 200 5 "-" "-"' ;;
    my-vault) echo '2026-12-10T14:21:00.000000000Z [ERROR] Username or password is incorrect. Try again. IP: 203.0.113.6. Username: x@y.z.' ;;
  esac ;;
esac`,
    );
    fake("hostname", 'echo "5.9.10.11 10.0.0.2"');
    const out = run(local(collectScript(options()), true), {
      SSH_CONNECTION: "203.0.113.50 5000 5.9.10.11 22",
    });
    expect(out.code).toBe(0);
    expect(out.stdout).toContain("AG:SSH 203.0.113.50 5000 5.9.10.11 22");
    expect(out.calls).toContain(
      "journalctl -q --no-pager -o short-unix --since @1700000000 _COMM=sshd",
    );
    expect(out.calls).toContain(
      "docker logs --timestamps --since 1700000000 coolify-proxy",
    );
    expect(out.calls).toContain(
      "docker logs --timestamps --since 1700000000 my-vault",
    );
    // Containers that are neither web servers, apps nor mail servers are left alone.
    expect(out.calls).not.toContain(
      "docker logs --timestamps --since 1700000000 db",
    );
    // Only lines worth reading come back.
    expect(out.stdout).not.toContain("link up");
    expect(out.stdout).not.toContain("connect from somewhere");
    expect(out.stdout).not.toContain('"GET / HTTP/1.1" 200');

    const parsed = parseCollectOutput(out.stdout, 1_765_375_200_000);
    expect(parsed.sources).toEqual([
      "ssh: journal",
      "mail: journal",
      "app: vaultwarden",
      "web: coolify-proxy",
      "app: my-vault",
      "firewall: journal",
    ]);
    expect(
      parsed.events.map((e) => `${e.kind} ${e.source} ${e.ip}`).sort(),
    ).toEqual([
      "app app:Vaultwarden 203.0.113.6",
      "app app:Vaultwarden 203.0.113.7",
      "firewall firewall 203.0.113.9",
      "http web:coolify-proxy 1.0.1.1",
      "invalid sshd 1.0.1.1",
      "mail mail:Postfix 203.0.113.8",
    ]);
  });

  it("reads nothing optional when it is all turned off", () => {
    fake(
      "journalctl",
      'echo "1700000001.000000 ark sshd[1]: Invalid user x from 1.0.1.1 port 2"',
    );
    fake("docker", "echo 'web nginx:latest'");
    fake("postfix");
    const out = run(
      local(
        collectScript(
          options({ web: false, mail: false, apps: false, firewall: false }),
        ),
        true,
      ),
    );
    // docker ps still runs, to find a tarpit or CrowdSec; no logs are read.
    expect(out.calls).not.toContain("docker logs");
    expect(out.calls).not.toContain("SYSLOG_FACILITY");
    expect(out.calls).not.toContain("_TRANSPORT=kernel");
    expect(parseCollectOutput(out.stdout, 0).sources).toEqual(["ssh: journal"]);
  });
});

describe("collectScript on a host without systemd", () => {
  it("reads log files from where it stopped, and from the start after a rotation", () => {
    const auth = path.join(dir, "log", "auth.log");
    const access = path.join(dir, "log", "nginx", "access.log");
    fs.writeFileSync(
      auth,
      "Dec 10 14:00:00 ark sshd[1]: Invalid user a from 1.0.1.1 port 2\nDec 10 14:00:01 ark CRON[2]: x\n",
    );
    fs.writeFileSync(
      access,
      '1.0.1.1 - - [10/Dec/2026:14:20:01 +0000] "GET /old HTTP/1.1" 404 0 "-" "-"\n',
    );

    const first = run(local(collectScript(options()), false));
    const out1 = parseCollectOutput(first.stdout, Date.UTC(2026, 11, 10, 15));
    expect(out1.sources).toEqual([
      `ssh: ${dir}/log/auth.log`,
      `web: ${dir}/log/nginx/access.log`,
    ]);
    expect(out1.events.map((e) => e.detail).sort()).toEqual(["/old", "a"]);
    expect(out1.events.every((e) => e.window === "offset")).toBe(true);

    // New lines arrive; the second round only reads those.
    fs.appendFileSync(
      auth,
      "Dec 10 14:05:00 ark sshd[3]: Invalid user b from 1.0.1.2 port 2\n",
    );
    fs.appendFileSync(
      access,
      '1.0.1.2 - - [10/Dec/2026:14:25:01 +0000] "GET /new HTTP/1.1" 404 0 "-" "-"\n',
    );
    const files = Object.fromEntries(
      Object.entries(out1.files).map(([p, f]) => [
        p.replace(`${dir}/log/`, "/var/log/"),
        f,
      ]),
    );
    const second = run(local(collectScript(options({ files })), false));
    const out2 = parseCollectOutput(second.stdout, Date.UTC(2026, 11, 10, 15));
    expect(out2.events.map((e) => e.detail).sort()).toEqual(["/new", "b"]);

    // The access log was rotated: a new, shorter file is read from its start.
    fs.writeFileSync(
      access,
      '1.0.1.3 - - [10/Dec/2026:14:30:01 +0000] "GET /rotated HTTP/1.1" 404 0 "-" "-"\n',
    );
    const files2 = Object.fromEntries(
      Object.entries(out2.files).map(([p, f]) => [
        p.replace(`${dir}/log/`, "/var/log/"),
        // The old position is past the end of the new, shorter file.
        p === access ? { ...f, off: f.off + 10_000 } : f,
      ]),
    );
    const third = run(local(collectScript(options({ files: files2 })), false));
    expect(
      parseCollectOutput(third.stdout, 0).events.map((e) => e.detail),
    ).toEqual(["/rotated"]);
  });

  it("reads custom sources from Docker, files and the journal", () => {
    const legacy = path.join(dir, "log", "legacy.log");
    fs.writeFileSync(legacy, "2026-12-10T14:00:00Z denied 203.0.113.20\n");
    fake(
      "docker",
      `case "$1" in logs) echo '2026-12-10T14:01:00Z denied 203.0.113.21' ;; esac`,
    );
    const { sources } = parseCustomSources(
      [
        "A | docker:myapp | denied (?<ip>\\S+)",
        "B | file:/var/log/legacy.log | denied (?<ip>\\S+)",
      ].join("\n"),
    );
    const out = run(
      local(
        collectScript(
          options({
            web: false,
            mail: false,
            apps: false,
            firewall: false,
            custom: sources,
          }),
        ),
        false,
      ),
    );
    expect(out.calls).toContain(
      "docker logs --timestamps --since 1700000000 myapp",
    );
    const parsed = parseCollectOutput(out.stdout, 0, sources);
    expect(parsed.events.map((e) => `${e.source} ${e.ip}`).sort()).toEqual([
      "custom:A 203.0.113.21",
      "custom:B 203.0.113.20",
    ]);
  });
});

describe("banScript", () => {
  it("uses iptables for INPUT and DOCKER-USER when ufw is off", () => {
    fake("iptables", 'case "$1" in -C) exit 1;; esac; exit 0');
    const out = run(banScript("203.0.113.9"), {
      SSH_CONNECTION: "198.51.100.1 5000 5.9.10.11 22",
    });
    expect(out.code).toBe(0);
    expect(parseBanned(out.stdout)).toBe("iptables+docker");
    expect(out.calls).toContain(
      "iptables -I INPUT -s 203.0.113.9 -m comment --comment doorman -j DROP",
    );
    expect(out.calls).toContain(
      "iptables -I DOCKER-USER -s 203.0.113.9 -m comment --comment doorman -j DROP",
    );
  });

  it("uses ufw when it is active and ip6tables for IPv6", () => {
    fake("ufw", 'case "$1" in status) echo "Status: active";; esac; exit 0');
    fake("ip6tables", 'case "$1" in -C) exit 1;; -n) exit 1;; esac; exit 0');
    const out = run(banScript("2001:db8::9"));
    expect(parseBanned(out.stdout)).toBe("ufw");
    expect(out.calls).toContain(
      "ufw prepend deny from 2001:db8::9 comment doorman",
    );
    expect(out.calls).not.toContain("ip6tables -I INPUT");
  });

  it("refuses to block the address Termix connects from", () => {
    fake("iptables");
    const out = run(banScript("203.0.113.9"), {
      SSH_CONNECTION: "203.0.113.9 5000 5.9.10.11 22",
    });
    expect(out.code).toBe(1);
    expect(out.stdout).toContain(
      "SCRIPT_ERR: Termix connects to this host from 203.0.113.9",
    );
    expect(out.calls).toBe("");
  });

  it("fails when there is no firewall tool", () => {
    const out = run(banScript("203.0.113.9"), { PATH: `${bin}` });
    expect(out.code).toBe(1);
    expect(out.stdout).toContain("SCRIPT_ERR");
  });
});

describe("banCheckScript", () => {
  it("sets missing iptables and Docker rules again and leaves the others alone", () => {
    // 203.0.113.9 lost both rules in a restart, 203.0.113.10 kept them.
    fake(
      "iptables",
      `case "$*" in
  "-C INPUT -s 203.0.113.9 "*|"-C DOCKER-USER -s 203.0.113.9 "*) exit 1 ;;
esac
exit 0`,
    );
    const out = run(banCheckScript(["203.0.113.9", "203.0.113.10"]), {
      SSH_CONNECTION: "198.51.100.1 5000 5.9.10.11 22",
    });
    expect(out.code).toBe(0);
    expect([...parseBanCheck(out.stdout)!]).toEqual([
      ["203.0.113.9", { result: "restored", method: "iptables+docker" }],
      ["203.0.113.10", { result: "ok", method: null }],
    ]);
    expect(out.calls).toContain(
      "iptables -I INPUT -s 203.0.113.9 -m comment --comment doorman -j DROP",
    );
    expect(out.calls).not.toContain("-I INPUT -s 203.0.113.10");
  });

  it("asks ufw once and adds only the rules it lacks", () => {
    fake(
      "ufw",
      `case "$1" in
  status) printf 'Status: active\\n\\nTo Action From\\n-- ------ ----\\nAnywhere                   DENY        203.0.113.9                # doorman\\n' ;;
esac
exit 0`,
    );
    const out = run(banCheckScript(["203.0.113.9", "203.0.113.90"]));
    expect([...parseBanCheck(out.stdout)!]).toEqual([
      ["203.0.113.9", { result: "ok", method: null }],
      ["203.0.113.90", { result: "restored", method: "ufw" }],
    ]);
    expect(out.calls).toContain(
      "ufw prepend deny from 203.0.113.90 comment doorman",
    );
    expect(out.calls).not.toContain("ufw prepend deny from 203.0.113.9 ");
  });

  it("skips the address Termix connects from and reports what it can't fix", () => {
    const out = run(banCheckScript(["203.0.113.9", "198.51.100.1"]), {
      PATH: bin,
      SSH_CONNECTION: "198.51.100.1 5000 5.9.10.11 22",
    });
    expect([...parseBanCheck(out.stdout)!]).toEqual([
      ["203.0.113.9", { result: "failed", method: null }],
      ["198.51.100.1", { result: "skipped", method: null }],
    ]);
  });

  it("counts an answer that was cut short as no answer", () => {
    expect(parseBanCheck("AG:CHECK 203.0.113.9 ok\n")).toBeNull();
  });
});

describe("unbanScript", () => {
  it("removes every matching rule", () => {
    // -C answers yes twice for INPUT, then no.
    fake(
      "iptables",
      `n=$(grep -c "iptables -C INPUT" "${log}"); case "$1 $2" in "-C INPUT") [ "$n" -le 2 ] && exit 0; exit 1;; "-C DOCKER-USER") exit 1;; esac; exit 0`,
    );
    const out = run(unbanScript("203.0.113.9"));
    expect(out.stdout).toContain("AG:UNBANNED");
    expect(out.calls.match(/iptables -D INPUT/g)).toHaveLength(2);
  });
});

describe("collectScript and the tools around it", () => {
  const asRoot = () =>
    fake(
      "id",
      'case "$1" in -u) echo 0 ;; -un) echo root ;; *) echo root ;; esac',
    );

  it("reads fail2ban's bans by jail, as root", () => {
    asRoot();
    fake("systemctl", "exit 0");
    fake(
      "fail2ban-client",
      `case "$*" in
  status) printf 'Status\\n|- Number of jail:\\t2\\n\`- Jail list:\\tsshd, nginx-botsearch\\n' ;;
  "status sshd") printf 'Status for the jail: sshd\\n\`- Actions\\n   |- Currently banned:\\t2\\n   \`- Banned IP list:\\t1.2.3.4 2001:db8::7\\n' ;;
  "status nginx-botsearch") printf '\`- Actions\\n   \`- Banned IP list:\\t\\n' ;;
esac`,
    );
    const out = run(
      local(
        collectScript(
          options({ web: false, mail: false, apps: false, firewall: false }),
        ),
        false,
      ),
    );
    const parsed = parseCollectOutput(out.stdout, 0);
    expect(parsed.fail2ban).toBe("active");
    expect(parsed.fail2banBans).toEqual({
      sshd: ["1.2.3.4", "2001:db8::7"],
      "nginx-botsearch": [],
    });
  });

  it("does not ask fail2ban without root", () => {
    fake("id", 'case "$1" in -u) echo 1000 ;; *) echo deploy ;; esac');
    fake("systemctl", "exit 0");
    fake("fail2ban-client", "exit 0");
    const out = run(local(collectScript(options()), false));
    expect(out.calls).not.toContain("fail2ban-client status");
    const parsed = parseCollectOutput(out.stdout, 0);
    expect(parsed.root).toBe(false);
    expect(parsed.fail2banBans).toBeNull();
    expect(parsed.keyScan).toBe("deploy");
  });

  it("reads CrowdSec's own decisions on the host and in a container", () => {
    asRoot();
    const csv = `id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id
7,crowdsec,Ip:45.155.205.1,crowdsecurity/ssh-bf,ban,RU,208677 CLOUDRU-AS,6,3h59m30.5s,false,3
8,cscli,Range:203.0.113.0/24,manual ban,ban,,,1,167h,false,4
9,crowdsec,Ip:1.0.1.1,crowdsecurity/http-probing,captcha,CN,,3,1h,false,5`;
    fake("cscli", `printf '%s\\n' "${csv}"`);
    fake("systemctl", "exit 0");
    let parsed = parseCollectOutput(
      run(
        local(
          collectScript(
            options({ web: false, mail: false, apps: false, firewall: false }),
          ),
          false,
        ),
      ).stdout,
      0,
    );
    const now = parsed.now! * 1000;
    expect(parsed.crowdsec).toEqual({
      state: "active",
      via: "host",
      decisions: [
        {
          ip: "45.155.205.1",
          reason: "crowdsecurity/ssh-bf",
          until: now + (3 * 3600 + 59 * 60 + 30.5) * 1000,
        },
        {
          ip: "203.0.113.0/24",
          reason: "manual ban",
          until: now + 167 * 3_600_000,
        },
      ],
    });

    fs.rmSync(path.join(bin, "cscli"));
    fake(
      "docker",
      `case "$1" in
  ps) echo 'crowdsec crowdsecurity/crowdsec:latest' ;;
  exec) printf '%s\\n' 'id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id' '1,crowdsec,Ip:8.8.8.8,crowdsecurity/ssh-slow-bf,ban,US,,2,10m,false,1' ;;
esac`,
    );
    const out = run(
      local(
        collectScript(
          options({ web: false, mail: false, apps: false, firewall: false }),
        ),
        false,
      ),
    );
    expect(out.calls).toContain(
      "docker exec crowdsec cscli decisions list -o raw",
    );
    parsed = parseCollectOutput(out.stdout, 0);
    expect(parsed.crowdsec?.via).toBe("docker:crowdsec");
    expect(parsed.crowdsec?.decisions?.map((d) => d.ip)).toEqual(["8.8.8.8"]);
  });

  it("reads an endlessh tarpit: who came in and how long they stayed", () => {
    fake(
      "systemctl",
      'case "$*" in *endlessh.service*) exit 0 ;; *) exit 1 ;; esac',
    );
    fake(
      "journalctl",
      `case "$*" in
  *endlessh.service*) printf '%s\\n' \\
    '1700000001.000000 ark endlessh[9]: 2023-11-14T22:13:21.000Z ACCEPT host=::ffff:1.0.1.1 port=40000 fd=4 n=1/4096' \\
    '1700000002.000000 ark endlessh[9]: 2023-11-14T22:13:22.000Z ACCEPT host=::ffff:45.155.205.1 port=40001 fd=5 n=2/4096' \\
    '1700000900.000000 ark endlessh[9]: 2023-11-14T22:28:20.000Z CLOSE host=::ffff:1.0.1.1 port=40000 fd=4 time=899.000 bytes=12345' ;;
esac`,
    );
    const parsed = parseCollectOutput(
      run(
        local(
          collectScript(
            options({ web: false, mail: false, apps: false, firewall: false }),
          ),
          true,
        ),
      ).stdout,
      0,
    );
    expect(parsed.sources).toContain("trap: endlessh");
    expect(
      parsed.events
        .filter((e) => e.kind === "tarpit")
        .map((e) => [e.ip, e.source]),
    ).toEqual([
      ["1.0.1.1", "trap:endlessh"],
      ["45.155.205.1", "trap:endlessh"],
    ]);
    expect(parsed.trapClosed).toEqual([
      { at: 1_700_000_900_000, ip: "1.0.1.1", seconds: 899, window: "time" },
    ]);
  });
});

describe("collectScript and the firewall tools", () => {
  it("says which tools a country rule could use", () => {
    fake("nft");
    fake("apt-get");
    let out = parseCollectOutput(
      run(
        local(
          collectScript(
            options({ web: false, mail: false, apps: false, firewall: false }),
          ),
          false,
        ),
      ).stdout,
      0,
    );
    expect(out.fwTools).toEqual({ nft: true, ipset: false, pm: "apt-get" });
    fs.rmSync(path.join(bin, "nft"));
    fake("ipset");
    fake("iptables");
    out = parseCollectOutput(
      run(
        local(
          collectScript(
            options({ web: false, mail: false, apps: false, firewall: false }),
          ),
          false,
        ),
      ).stdout,
      0,
    );
    expect(out.fwTools?.ipset).toBe(true);
  });
});

describe("collectScript and what answers from outside", () => {
  const quiet = () =>
    options({ web: false, mail: false, apps: false, firewall: false });

  it("reads open ports, the firewall, Docker's ports and who is logged in", () => {
    fake(
      "ss",
      `case "$2" in
  -tlnp) printf '%s\\n' 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))' 'LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2,fd=6))' 'LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*' ;;
  -ulnp) printf '%s\\n' 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=3,fd=13))' ;;
esac`,
    );
    fake("ufw");
    fs.mkdirSync(path.join(dir, "etc"), { recursive: true });
    fake(
      "docker",
      `case "$*" in
  *Ports*) printf '%s\\n' 'db|0.0.0.0:27017->27017/tcp, :::27017->27017/tcp' 'worker|' ;;
  ps*) echo 'db mongo:7' ;;
esac`,
    );
    fake(
      "who",
      "printf '%s\\n' 'patrick  pts/0        2026-12-12 13:00 (203.0.113.50)'",
    );
    const out = run(local(collectScript(quiet()), false));
    const parsed = parseCollectOutput(out.stdout, 0);
    expect(parsed.portsVia).toBe("ss");
    expect(parsed.listen).toEqual([
      { proto: "tcp", address: "*", port: 22, process: "sshd" },
      { proto: "tcp", address: "*", port: 6379, process: "redis-server" },
      { proto: "tcp", address: "127.0.0.1", port: 5432, process: null },
      {
        proto: "udp",
        address: "127.0.0.53",
        port: 53,
        process: "systemd-resolve",
      },
    ]);
    expect(parsed.dockerPorts).toEqual([
      { container: "db", address: "*", port: 27017, proto: "tcp" },
    ]);
    // Without root ufw is read from its config.
    expect(["active", "inactive"]).toContain(parsed.firewall?.ufw);
    expect(parsed.sessions).toEqual([
      {
        user: "patrick",
        tty: "pts/0",
        from: "203.0.113.50",
        since: expect.any(Number),
      },
    ]);
    // The package manager is only asked when the round says so.
    expect(parsed.updates).toBeNull();
    expect(out.calls).not.toContain("apt-get");
  });

  it("asks the package manager for waiting updates when told to", () => {
    fake(
      "apt-get",
      `printf '%s\\n' 'Inst openssl [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])' 'Inst curl [7.81.0-1] (7.81.0-1ubuntu1.16 Ubuntu:22.04/jammy-updates [amd64])' 'Conf openssl (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])'`,
    );
    fake("unattended-upgrade");
    fake("apt-config", `echo 'APT::Periodic::Unattended-Upgrade "1";'`);
    const out = run(local(collectScript({ ...quiet(), updates: true }), false));
    expect(out.calls).toContain("apt-get -s -o Debug::NoLocking=1 upgrade");
    const parsed = parseCollectOutput(out.stdout, 0);
    expect(parsed.updates).toMatchObject({
      manager: "apt",
      total: 2,
      security: 1,
      auto: true,
    });
  });

  it("reads a Cowrie honeypot from its JSON log, and from Docker without one", () => {
    fs.mkdirSync(path.join(dir, "log", "cowrie"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "log", "cowrie", "cowrie.json"),
      [
        '{"eventid":"cowrie.session.connect","src_ip":"1.0.1.1","timestamp":"2023-11-14T22:13:20Z"}',
        '{"eventid":"cowrie.login.failed","username":"root","password":"admin","src_ip":"1.0.1.1","timestamp":"2023-11-14T22:13:21Z"}',
        '{"eventid":"cowrie.login.success","username":"root","password":"1234","src_ip":"1.0.1.1","timestamp":"2023-11-14T22:13:22Z"}',
        '{"eventid":"cowrie.command.input","input":"uname -a","src_ip":"1.0.1.1","timestamp":"2023-11-14T22:13:23Z"}',
      ].join("\n") + "\n",
    );
    fake(
      "docker",
      `case "$1" in
  ps) echo 'cowrie cowrie/cowrie:latest' ;;
  logs) printf '%s\\n' '2023-11-14T22:13:21.000000000Z 2023-11-14T22:13:21+0000 [HoneyPotSSHTransport,1,45.155.205.1] login attempt [b'"'"'admin'"'"'/b'"'"'admin'"'"'] failed' ;;
esac`,
    );
    let out = run(local(collectScript(quiet()), false));
    let parsed = parseCollectOutput(out.stdout, 0);
    // The JSON log wins: the container is the same honeypot.
    expect(out.calls).not.toContain("docker logs");
    expect(parsed.sources).toEqual(["honeypot: cowrie"]);
    expect(parsed.events.map((e) => [e.kind, e.detail])).toEqual([
      ["honeypot", "root\tadmin"],
      ["honeypot", "root\t1234"],
      ["command", "uname -a"],
    ]);

    fs.rmSync(path.join(dir, "log", "cowrie"), { recursive: true });
    out = run(local(collectScript(quiet()), false));
    parsed = parseCollectOutput(out.stdout, 0);
    expect(out.calls).toContain("docker logs --timestamps --since");
    expect(parsed.sources).toEqual(["honeypot: cowrie"]);
    expect(parsed.events.map((e) => [e.ip, e.kind, e.detail])).toEqual([
      ["45.155.205.1", "honeypot", "admin\tadmin"],
    ]);
  });
});
