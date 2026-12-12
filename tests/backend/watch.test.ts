/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { describe, expect, it } from "vitest";
import { diffWatch } from "../../src/backend/watch.js";
import { trapStats } from "../../src/backend/collector.js";
import { mergeTrap } from "../../src/backend/routes-extra.js";
import { goDuration, parseTrapLine } from "../../src/backend/parse.js";
import { milestoneOf, nextMilestone } from "../../src/shared/types.js";

const reading = (over: Record<string, unknown> = {}) => ({
  users: ["root", "deploy"],
  sudo: { sudo: ["deploy"] },
  uid0: ["root"],
  keyScan: "*" as string | null,
  keys: { deploy: ["1 laptop"] } as Record<string, string[]>,
  keysUnreadable: [] as string[],
  sudoers: "5" as string | null,
  ...over,
});

describe("change watch", () => {
  it("learns on the first reading and reports what changed after", () => {
    const first = diffWatch(null, reading(), 1);
    expect(first.changes).toEqual([]);
    const next = diffWatch(
      first.next,
      reading({
        users: ["root"],
        keys: { deploy: ["1 laptop"], root: ["9 ci"] },
        sudo: { sudo: [] },
      }),
      2,
    );
    expect(next.changes.map((c) => `${c.kind}:${c.user}:${c.detail}`)).toEqual([
      "user-removed:deploy:",
      "sudo-removed:deploy:sudo",
      "key-added:root:ci",
    ]);
  });

  it("does not report keys it could not see before or now", () => {
    // Without root only Termix's own user's keys are read.
    const mine = diffWatch(
      null,
      reading({ keyScan: "deploy", keys: { deploy: ["1 laptop"] } }),
      1,
    );
    // With root now: root's key is learned, not reported.
    const all = diffWatch(
      mine.next,
      reading({ keys: { deploy: ["1 laptop"], root: ["9 ci"] } }),
      2,
    );
    expect(all.changes).toEqual([]);
    expect(all.next.keyScope).toBe("*");
    // An unreadable file keeps what was known.
    const unreadable = diffWatch(
      all.next,
      reading({ keys: { deploy: ["1 laptop"] }, keysUnreadable: ["root"] }),
      3,
    );
    expect(unreadable.changes).toEqual([]);
    expect(unreadable.next.keys.root).toEqual(["9 ci"]);
    // Root is gone again: nothing about other accounts changes.
    const back = diffWatch(
      unreadable.next,
      reading({ keyScan: "deploy", keys: {} }),
      4,
    );
    expect(back.changes.map((c) => c.kind)).toEqual(["key-removed"]);
    expect(back.next.keys.root).toEqual(["9 ci"]);
  });
});

describe("tarpit", () => {
  it("reads endlessh and endlessh-go lines", () => {
    expect(
      parseTrapLine(
        "2023-11-14T22:13:21.000Z ACCEPT host=::ffff:1.0.1.1 port=1 fd=4 n=1/4096",
      ),
    ).toEqual({ type: "accept", ip: "1.0.1.1" });
    expect(
      parseTrapLine(
        "I1212 06:00:00.123456 1 client.go:64] CLOSE host=2001:db8::1 port=5 time=12.5 bytes=9",
      ),
    ).toEqual({ type: "close", ip: "2001:db8::1", seconds: 12.5 });
    expect(parseTrapLine("CLOSE host=1.2.3.4 port=1")).toBeNull();
  });

  it("adds visits and stays and keeps the longest", () => {
    const row = (ip: string) => ({
      at: 1000,
      ip,
      kind: "tarpit" as const,
      detail: "",
      source: "trap:endlessh",
      count: 2,
      country: "CN",
    });
    const a = trapStats(
      null,
      [row("1.0.1.1")],
      {
        trapClosed: [
          { at: 1500, ip: "1.0.1.1", seconds: 900, window: "time" },
          { at: 9_999_999, ip: "1.0.1.1", seconds: 5, window: "time" },
        ],
      },
      1,
      2000,
      7,
    );
    expect(a).toEqual({
      connections: 2,
      seconds: 900,
      longest: { ip: "1.0.1.1", country: "CN", seconds: 900, at: 1500 },
      since: 7,
    });
    expect(trapStats(null, [], { trapClosed: [] }, 1, 2, 3)).toBeNull();
    expect(
      mergeTrap(a, {
        connections: 1,
        seconds: 4000,
        longest: { ip: "2.2.2.2", country: null, seconds: 4000, at: 1 },
        since: 3,
      }),
    ).toEqual({
      connections: 3,
      seconds: 4900,
      longest: { ip: "2.2.2.2", country: null, seconds: 4000, at: 1 },
      since: 3,
    });
  });
});

describe("small helpers", () => {
  it("reads Go durations", () => {
    expect(goDuration("3h59m30.5s")).toBe((3 * 3600 + 59 * 60 + 30.5) * 1000);
    expect(goDuration("167h")).toBe(167 * 3_600_000);
    expect(goDuration("-2s")).toBe(-2000);
    expect(goDuration("soon")).toBeNull();
  });

  it("finds milestones", () => {
    expect(milestoneOf(999)).toBe(0);
    expect(milestoneOf(100_000)).toBe(100_000);
    expect(nextMilestone(100_000)).toBe(250_000);
    expect(nextMilestone(150_000_000)).toBe(200_000_000);
  });
});

describe("tarpit in live mode", () => {
  it("turns a bot coming into endlessh into a live attempt", async () => {
    const { LiveParser } = await import("../../src/backend/live-parse.js");
    const p = new LiveParser();
    p.line("AG:TZ +0000");
    p.line("AG:SRC 3 trap docker endlessh");
    expect(
      p.line(
        "3|2026-12-12T06:00:00.000000000Z I1212 06:00:00.123456 1 client.go:64] ACCEPT host=45.155.205.1 port=5555 n=1/4096",
      ),
    ).toEqual([
      {
        at: Date.parse("2026-12-12T06:00:00.000Z"),
        ip: "45.155.205.1",
        kind: "tarpit",
        detail: "",
        source: "trap:endlessh",
        count: 1,
      },
    ]);
  });
});
