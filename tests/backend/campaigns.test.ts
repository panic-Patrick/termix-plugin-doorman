/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { describe, expect, it } from "vitest";
import { findCampaigns } from "../../src/backend/campaigns.js";
import { hardeningFindings } from "../../src/backend/security.js";

const row = (ip: string, detail: string, kind = "invalid", count = 1) => ({
  ip,
  kind,
  detail,
  country: ip.startsWith("1.") ? "CN" : "US",
  count,
  firstAt: 1_000,
  lastAt: 2_000,
});

describe("campaigns", () => {
  it("groups addresses that tried the very same things, and only those", () => {
    const bot = ["1.0.0.1", "1.0.0.2", "1.0.0.3", "9.9.9.9"].flatMap((ip) => [
      row(ip, "ubnt"),
      row(ip, "admin"),
      row(ip, "support", "invalid", 2),
    ]);
    const others = [
      // Only root: too common to say anything.
      ...["2.0.0.1", "2.0.0.2", "2.0.0.3", "2.0.0.4"].map((ip) =>
        row(ip, "root", "password"),
      ),
      // Same paths, but only two addresses.
      ...["3.0.0.1", "3.0.0.2"].flatMap((ip) => [
        row(ip, "/.env", "http"),
        row(ip, "/.git/config", "http"),
      ]),
    ];
    const found = findCampaigns([...bot, ...others]);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({
      group: "ssh",
      details: ["admin", "support", "ubnt"],
      addresses: 4,
      count: 16,
      countries: [
        { key: "CN", count: 3 },
        { key: "US", count: 1 },
      ],
    });
    expect(findCampaigns(bot)[0]!.id).toBe(found[0]!.id);
  });
});

describe("hardening findings", () => {
  const h = (
    settings: Record<string, string>,
    source: "sshd" | "config" = "sshd",
  ) => ({
    source,
    settings,
    fail2ban: "active" as const,
    at: 1,
  });

  it("finds nothing on a hardened server", () => {
    expect(
      hardeningFindings(
        h({
          permitrootlogin: "prohibit-password",
          passwordauthentication: "no",
          kbdinteractiveauthentication: "no",
          usepam: "yes",
          port: "2222",
          maxauthtries: "3",
          x11forwarding: "no",
          permitemptypasswords: "no",
        }),
        false,
        0,
      ),
    ).toEqual([]);
  });

  it("reads a missing setting in sshd_config as its default", () => {
    expect(
      hardeningFindings(h({ permitrootlogin: "no" }, "config"), true, 0).map(
        (f) => f.id,
      ),
    ).toEqual(["password-auth", "port-22", "max-auth-tries"]);
  });

  it("says when nothing was read yet and nothing blocks", () => {
    expect(hardeningFindings(null, false, 0)).toEqual([
      { id: "no-blocker", level: "medium" },
      { id: "unknown", level: "low" },
    ]);
  });
});

describe("exports and the weekly report", () => {
  it("keeps spreadsheet formulas from running and quotes what needs it", async () => {
    const { csvCell, blocklistText } =
      await import("../../src/backend/export.js");
    expect(csvCell("=cmd|' /C calc'!A0")).toBe("'=cmd|' /C calc'!A0");
    expect(csvCell("-1+1")).toBe("'-1+1");
    expect(csvCell('say "hi", ok')).toBe('"say ""hi"", ok"');
    expect(csvCell(null)).toBe("");
    expect(
      blocklistText(["10.0.0.9", "10.0.0.10", "10.0.0.9"], "t", 0).split("\n"),
    ).toEqual([
      "# t",
      "# Doorman, 1970-01-01T00:00:00.000Z, 2 entries",
      "10.0.0.9",
      "10.0.0.10",
      "",
    ]);
  });

  it("is due from Monday 07:00 UTC", async () => {
    const { weeklyDue, change } = await import("../../src/backend/report.js");
    expect(new Date(weeklyDue(Date.UTC(2026, 11, 11, 12))).toISOString()).toBe(
      "2026-12-07T07:00:00.000Z",
    );
    expect(new Date(weeklyDue(Date.UTC(2026, 11, 7, 6))).toISOString()).toBe(
      "2026-11-30T07:00:00.000Z",
    );
    expect(new Date(weeklyDue(Date.UTC(2026, 11, 13, 23))).toISOString()).toBe(
      "2026-12-07T07:00:00.000Z",
    );
    expect(change(120, 100)).toBe(" (+20 % on the week before)");
    expect(change(50, 100)).toBe(" (−50 % on the week before)");
    expect(change(5, null)).toBe("");
  });
});
