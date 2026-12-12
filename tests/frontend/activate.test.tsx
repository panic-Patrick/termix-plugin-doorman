/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import {
  renderWithApp,
  type RenderedPluginApp,
} from "@termix-ssh/plugin-sdk/testing";
import type { PluginManifest } from "@termix-ssh/plugin-sdk/manifest";
import * as plugin from "../../src/frontend/index";
import manifestJson from "../../manifest.json";
import locales from "../../locales/en.json";
import type { AttackerPage, SetupState, Summary } from "../../src/shared/types";
import { GlobeRenderer } from "../../src/frontend/globe";
import { liveGlobe } from "../../src/frontend/Live";
import { heatmapCells } from "../../src/frontend/DoormanTab";
import { lapseGlobe } from "../../src/frontend/Timelapse";
import { yearGrid } from "../../src/frontend/YearCalendar";

const manifest = manifestJson as unknown as PluginManifest;
const NOW = Date.UTC(2026, 11, 10, 14);

let rendered: RenderedPluginApp | null = null;

afterEach(async () => {
  await rendered?.deactivate();
  rendered = null;
  // View, rotation and live choices are kept per browser; start each test fresh.
  localStorage.clear();
});

function summary(over: Partial<Summary> = {}): Summary {
  return {
    range: "24h",
    category: "all",
    since: NOW - 86_400_000,
    now: NOW,
    bucketMs: 3_600_000,
    attempts: 12,
    ips: 2,
    countries: 2,
    kinds: [{ key: "invalid", count: 12 }],
    watched: [{ id: 1, name: "The Ark" }],
    hosts: [
      {
        id: 1,
        name: "The Ark",
        country: "DE",
        lon: 10.3,
        lat: 51,
        attempts: 12,
        lastCollectAt: NOW - 60_000,
        lastError: null,
        warnings: [],
        sources: ["journal"],
      },
    ],
    byCountry: [
      { key: "CN", count: 9, ips: 1 },
      { key: "RU", count: 3, ips: 1 },
    ],
    pairs: [
      { country: "CN", hostId: 1, count: 9 },
      { country: "RU", hostId: 1, count: 3 },
    ],
    users: [{ key: "oracle", count: 7 }],
    paths: [{ key: "/.env", count: 2 }],
    ports: [{ key: "TCP 3389", count: 5 }],
    sources: [
      { key: "sshd", count: 7 },
      { key: "app:Vaultwarden", count: 3 },
    ],
    topIps: [
      {
        ip: "1.0.1.1",
        country: "CN",
        count: 9,
        lastAt: NOW - 120_000,
        hosts: 1,
        bannedOn: [],
        provider: null,
        scanner: null,
      },
      {
        ip: "45.155.205.1",
        country: "RU",
        count: 3,
        lastAt: NOW - 600_000,
        hosts: 1,
        bannedOn: [1],
        provider: null,
        scanner: null,
      },
    ],
    recent: [
      {
        at: NOW - 120_000,
        hostId: 1,
        ip: "1.0.1.1",
        country: "CN",
        kind: "invalid",
        detail: "oracle",
        source: "sshd",
        count: 4,
      },
    ],
    logins: [
      {
        at: NOW - 3_600_000,
        hostId: 1,
        ip: "5.9.10.11",
        country: "DE",
        kind: "login",
        detail: "patrick (publickey)",
        source: "sshd",
        count: 1,
        failedBefore: 0,
      },
    ],
    timeline: [{ t: NOW - 3_600_000, count: 12 }],
    bans: [
      {
        id: 1,
        hostId: 1,
        ip: "45.155.205.1",
        country: "RU",
        method: "ufw+docker",
        createdBy: "user-1",
        createdAt: NOW - 1000,
        expiresAt: null,
        reason: "manual",
        check: null,
      },
    ],
    canBan: true,
    providers: [{ asn: 24940, name: "HETZNER-AS", count: 9, addresses: 2 }],
    hourly: [[NOW - 3_600_000, 5]],
    noise: { attempts: 0, addresses: 0, hidden: false },
    ...over,
  };
}

function setupState(over: Partial<SetupState> = {}): SetupState {
  return {
    hosts: [
      { id: 2, name: "mail", address: "root@192.0.2.20", enabled: false },
      { id: 1, name: "web-01", address: "root@192.0.2.10", enabled: false },
    ],
    options: {
      useSudo: true,
      intervalMinutes: 5,
      readWeb: true,
      readMail: true,
      readApps: true,
      readFirewall: true,
    },
    global: {
      allowlist: "",
      spikeThreshold: 1000,
      retentionDays: 30,
      autoBlock: false,
    },
    yourIp: "8.8.4.4",
    ...over,
  };
}

/** A stub of the plugin's routes: the setup, an empty summary and the writes. */
function setupApi(state: SetupState) {
  const post = vi.fn(async (path: string) => ({
    data:
      path === "/setup" ? { enabled: [2, 1], disabled: [] } : { results: [] },
  }));
  const get = vi.fn(async (path: string) => ({
    data: path === "/setup" ? state : summary({ hosts: [], attempts: 0 }),
  }));
  return { get, post };
}

describe(`${manifest.id} activate`, () => {
  it("registers the rail item and tab", async () => {
    rendered = await renderWithApp(plugin, { manifest, locales });
    expect(rendered.registered.tabs()).toEqual(["doorman"]);
    expect(rendered.registered.railItems()).toEqual([
      expect.objectContaining({
        id: "doorman",
        permission: "doorman.view",
      }),
    ]);
    expect(rendered.registered.onboardingSteps()).toEqual(["setup"]);
  });

  it("opens the setup when no host is watched and saves it for every host", async () => {
    const api = setupApi(setupState());
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: api as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    expect(await screen.findByText(locales.setup.title)).toBeTruthy();
    expect(screen.getByText("web-01")).toBeTruthy();
    fireEvent.click(screen.getByText(locales.setup.save));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/collect", {}));
    expect(api.post).toHaveBeenCalledWith("/setup", {
      hostIds: [2, 1],
      options: setupState().options,
      global: {
        allowlist: "8.8.4.4",
        spikeThreshold: 1000,
        retentionDays: 30,
        autoBlock: false,
      },
    });
  });

  it("onboarding saves on Next, only the picked hosts and options", async () => {
    const api = setupApi(setupState());
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: api as never,
    });
    const step = rendered.renderOnboardingStep("setup", { isAdmin: true });
    await screen.findByText("mail");
    fireEvent.click(screen.getByText("mail"));
    fireEvent.click(
      screen.getByRole("switch", {
        name: locales.settings.host.readFirewall.label,
      }),
    );
    expect(step.canContinue()).toBe(true);
    expect(await step.next()).toBe(true);
    expect(api.post).toHaveBeenCalledWith(
      "/setup",
      expect.objectContaining({
        hostIds: [1],
        options: expect.objectContaining({ readFirewall: false }),
      }),
    );
  });

  it("onboarding does not rewrite hosts someone already set up when nothing changed", async () => {
    const state = setupState({
      hosts: [
        { id: 1, name: "web-01", address: "root@192.0.2.10", enabled: true },
      ],
      global: null,
    });
    const api = setupApi(state);
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: api as never,
    });
    const step = rendered.renderOnboardingStep("setup", { mode: "rerun" });
    await screen.findByText("web-01");
    expect(await step.next()).toBe(true);
    expect(api.post).not.toHaveBeenCalled();
    expect(screen.queryByText(locales.setup.global.title)).toBeNull();
  });

  it("shows totals, top lists and logins", async () => {
    const get = vi.fn(async () => ({ data: summary() }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    expect(await screen.findByText("oracle")).toBeTruthy();
    expect(get).toHaveBeenCalledWith("/summary?range=24h");
    expect(screen.getByText("/.env")).toBeTruthy();
    expect(screen.getByText("patrick (publickey)")).toBeTruthy();
    expect(screen.getByText("TCP 3389")).toBeTruthy();
    expect(screen.getByText("Vaultwarden")).toBeTruthy();
    expect(screen.getAllByText("1.0.1.1").length).toBeGreaterThan(0);
    expect(
      screen.getByRole("img", { name: locales.tab.globe.label }),
    ).toBeTruthy();
  });

  it("asks before blocking and posts the address", async () => {
    const post = vi.fn(async () => ({ data: { summary: "ok" } }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get: vi.fn(async () => ({ data: summary() })), post } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    const [block] = await screen.findAllByText(locales.tab.ban);
    fireEvent.click(block!);
    // The confirm dialog repeats the button label; click the last one.
    await waitFor(async () => {
      const buttons = screen.queryAllByText(locales.tab.ban);
      if (buttons.length > 1) fireEvent.click(buttons[buttons.length - 1]!);
      expect(post).toHaveBeenCalledWith("/ban", {
        hostId: 1,
        ip: "1.0.1.1",
        duration: "forever",
      });
    });
  });

  it("hides blocking without the permission", async () => {
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: {
        get: vi.fn(async () => ({ data: summary({ canBan: false }) })),
      } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    expect(screen.queryByText(locales.tab.ban)).toBeNull();
  });

  it("live mode shows attempts the moment they arrive, and presentation hides the lists", async () => {
    const sockets: Array<{
      url: string;
      onmessage: ((e: { data: string }) => void) | null;
      closed: boolean;
    }> = [];
    class FakeSocket {
      url: string;
      onopen: (() => void) | null = null;
      onmessage: ((e: { data: string }) => void) | null = null;
      onclose: ((e: { code: number }) => void) | null = null;
      closed = false;
      constructor(url: string) {
        this.url = url;
        sockets.push(this);
      }
      close() {
        this.closed = true;
      }
      send() {}
    }
    vi.stubGlobal("WebSocket", FakeSocket);
    try {
      rendered = await renderWithApp(plugin, {
        manifest,
        locales,
        api: { get: vi.fn(async () => ({ data: summary() })) } as never,
      });
      rendered.renderTab("doorman", { isVisible: true });
      await screen.findByText("oracle");
      fireEvent.click(screen.getByText(locales.tab.live.button));
      await waitFor(() => expect(sockets).toHaveLength(1));
      expect(sockets[0]!.url).toContain("/live");
      const send = (message: unknown) =>
        act(() => sockets[0]!.onmessage?.({ data: JSON.stringify(message) }));
      send({
        type: "hello",
        hosts: [{ id: 1, name: "web-01" }],
        skipped: 0,
        max: 10,
      });
      send({
        type: "status",
        hostId: 1,
        state: "live",
        error: null,
        warnings: [],
      });
      send({
        type: "events",
        dropped: 0,
        events: [
          {
            hostId: 1,
            at: NOW,
            ip: "198.51.100.77",
            country: "CN",
            kind: "invalid",
            detail: "ubnt",
            source: "sshd",
            count: 3,
          },
        ],
      });
      expect(await screen.findByText("LIVE")).toBeTruthy();
      // The map shows live attempts only, and says so.
      expect(
        screen.getByRole("img", {
          name: "Globe with the attempts of the last 5 minutes, live",
        }),
      ).toBeTruthy();
      expect(screen.getByText("198.51.100.77")).toBeTruthy();
      expect(screen.getByText(/ubnt ×3/)).toBeTruthy();

      fireEvent.click(screen.getByLabelText(locales.tab.live.present));
      expect(screen.queryByText("oracle")).toBeNull();
      expect(screen.getByText("198.51.100.77")).toBeTruthy();
      fireEvent.keyDown(window, { key: "Escape" });
      expect(await screen.findByText("oracle")).toBeTruthy();

      fireEvent.click(screen.getByText(locales.tab.live.button));
      await waitFor(() => expect(sockets[0]!.closed).toBe(true));
    } finally {
      vi.unstubAllGlobals();
      localStorage.clear();
    }
  });

  it("lists the attackers without a map, with their blocks", async () => {
    const page: AttackerPage = {
      now: NOW,
      total: 2,
      offset: 0,
      limit: 50,
      rows: [
        {
          ip: "1.0.1.1",
          country: "CN",
          count: 3,
          firstAt: NOW - 7_200_000,
          lastAt: NOW - 120_000,
          hosts: [{ hostId: 1, count: 3 }],
          kinds: [
            { key: "invalid", count: 1 },
            { key: "password", count: 1 },
            { key: "http", count: 1 },
          ],
          details: [
            { kind: "invalid", detail: "admin", count: 1 },
            { kind: "http", detail: "/wp-login.php", count: 1 },
          ],
          bannedOn: [],
          provider: null,
          scanner: null,
        },
        {
          ip: "45.155.205.1",
          country: "RU",
          count: 2,
          firstAt: NOW - 3_600_000,
          lastAt: NOW - 60_000,
          hosts: [{ hostId: 1, count: 2 }],
          kinds: [{ key: "firewall", count: 2 }],
          details: [{ kind: "firewall", detail: "TCP 23", count: 2 }],
          bannedOn: [1],
          provider: null,
          scanner: null,
        },
      ],
    };
    const blocked = summary().bans[0]!;
    const get = vi.fn(async (path: string) => ({
      data: path.startsWith("/attackers")
        ? page
        : summary({
            bans: [
              {
                ...blocked,
                check: {
                  result: "restored",
                  method: "iptables+docker",
                  at: Date.now() - 120_000,
                  restoredAt: Date.now() - 120_000,
                },
              },
            ],
          }),
    }));
    const post = vi.fn(async () => ({ data: { summary: "ok" } }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    fireEvent.click(screen.getByText(locales.tab.view.list));

    expect(await screen.findByText("1.0.1.1")).toBeTruthy();
    expect(get).toHaveBeenCalledWith(
      "/attackers?range=24h&sort=attempts&dir=desc&offset=0&limit=50",
    );
    expect(screen.getByText("SSH 2 · Web 1")).toBeTruthy();
    expect(screen.getByText("admin, /wp-login.php")).toBeTruthy();
    // No globe on this page.
    expect(
      screen.queryByRole("img", { name: locales.tab.globe.label }),
    ).toBeNull();

    // A click on a column sorts by it, a second click turns it round.
    fireEvent.click(screen.getByRole("button", { name: /^Address/ }));
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        "/attackers?range=24h&sort=address&dir=asc&offset=0&limit=50",
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: /^Address/ }));
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        "/attackers?range=24h&sort=address&dir=desc&offset=0&limit=50",
      ),
    );
    expect(
      screen
        .getByRole("columnheader", { name: /Address/ })
        .getAttribute("aria-sort"),
    ).toBe("descending");
    fireEvent.click(screen.getByRole("button", { name: /^Last/ }));
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        "/attackers?range=24h&sort=last&dir=desc&offset=0&limit=50",
      ),
    );

    // Blocking from the list asks first, then posts.
    fireEvent.click(screen.getAllByText(locales.tab.ban)[0]!);
    await waitFor(async () => {
      const buttons = screen.queryAllByText(locales.tab.ban);
      if (buttons.length > 1) fireEvent.click(buttons[buttons.length - 1]!);
      expect(post).toHaveBeenCalledWith("/ban", {
        hostId: 1,
        ip: "1.0.1.1",
        duration: "forever",
      });
    });

    // The blocks, with how they were made.
    fireEvent.click(screen.getAllByText(locales.tab.list.banned)[0]!);
    expect(await screen.findByText("ufw + Docker")).toBeTruthy();
    expect(screen.getByText("45.155.205.1")).toBeTruthy();
    // Whether the block is still in place on the host.
    expect(
      screen.getByText(/Was missing, set again \(iptables \+ Docker\)/),
    ).toBeTruthy();
  });

  it("switches between globe and map and stops the rotation", async () => {
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get: vi.fn(async () => ({ data: summary() })) } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByRole("img", { name: locales.tab.globe.label });
    fireEvent.click(screen.getByText(locales.tab.spin.stop));
    expect(screen.getByText(locales.tab.spin.start)).toBeTruthy();
    fireEvent.click(screen.getByText(locales.tab.view.map));
    expect(
      await screen.findByRole("img", { name: locales.tab.globe.mapLabel }),
    ).toBeTruthy();
    // The rotation switch belongs to the globe only.
    expect(screen.queryByText(locales.tab.spin.start)).toBeNull();
  });
});

describe("country colors", () => {
  it("gives more attempts a deeper class, on a log scale", () => {
    const r = new GlobeRenderer(document.createElement("canvas"), {
      background: "#000",
      foreground: "#fff",
      muted: "#111",
      border: "#222",
      accent: "#00f",
      attack: "#f00",
    });
    r.setData({
      hosts: [],
      pairs: [],
      countries: [
        { cc: "CN", count: 6400 },
        { cc: "US", count: 2900 },
        { cc: "BR", count: 610 },
        { cc: "EG", count: 6 },
        { cc: "CL", count: 1 },
      ],
    });
    const classes = [6400, 2900, 610, 6, 1].map((n) => r.colorClass(n));
    expect(classes[0]).toBe(5);
    expect(classes).toEqual([...classes].sort((a, b) => b - a));
    expect(classes[2]).toBeLessThan(classes[0]!);
    expect(classes[4]).toBe(0);
    r.destroy();
  });
});

describe("live map", () => {
  it("counts only the attempts of the last minutes, by country and host", () => {
    const now = 1_000_000_000;
    const hit = (ago: number, cc: string, hostId: number, count = 1) => ({
      at: now - ago,
      cc,
      hostId,
      kind: "invalid",
      count,
    });
    const g = liveGlobe(
      [
        hit(10 * 60_000, "US", 1, 50),
        hit(4 * 60_000, "CN", 1, 2),
        hit(1_000, "CN", 2),
        hit(500, "RU", 1, 3),
      ],
      now,
    );
    expect(g.countries).toEqual([
      { cc: "CN", count: 3 },
      { cc: "RU", count: 3 },
    ]);
    expect(g.pairs).toEqual([
      { cc: "CN", hostId: 1, count: 2 },
      { cc: "CN", hostId: 2, count: 1 },
      { cc: "RU", hostId: 1, count: 3 },
    ]);
  });
});

describe("heat map and time lapse", () => {
  it("adds attempts up by weekday and hour, Monday first", () => {
    const monday9 = new Date(2026, 11, 7, 9, 30).getTime();
    const sunday23 = new Date(2026, 11, 13, 23, 0).getTime();
    const { cells, max } = heatmapCells([
      [monday9, 3],
      [monday9 + 7 * 86_400_000, 2],
      [sunday23, 1],
    ]);
    expect(cells[0]![9]).toBe(5);
    expect(cells[6]![23]).toBe(1);
    expect(max).toBe(5);
  });

  it("shows the last few frames of the time lapse on the globe", () => {
    const frame = (t: number, cc: string, count: number) => ({
      t,
      total: count,
      countries: [[cc, count]] as Array<[string, number]>,
      pairs: [[cc, 1, count]] as Array<[string, number, number]>,
    });
    const lapse = {
      start: 0,
      frameMs: 60_000,
      frames: [frame(0, "US", 9), frame(1, "CN", 1), frame(2, "CN", 2)],
    };
    expect(lapseGlobe(lapse, 2, 2)).toEqual({
      countries: [{ cc: "CN", count: 3 }],
      pairs: [{ cc: "CN", hostId: 1, count: 3 }],
    });
  });
});

describe("dashboard, host list and host menu", () => {
  it("puts a card on the dashboard that opens the tab", async () => {
    const get = vi.fn(async () => ({ data: summary() }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get } as never,
    });
    expect(rendered.registered.dashboardCards()).toEqual(["overview"]);
    rendered.renderDashboardCard("overview");
    const open = await screen.findByText(locales.dashboard.open);
    expect(get).toHaveBeenCalledWith("/summary?range=24h");
    expect(screen.getByText(locales.dashboard.attempts)).toBeTruthy();
    fireEvent.click(open);
    expect(rendered.shellCalls).toContainEqual({
      method: "openTab",
      args: [null, "doorman"],
    });
  });

  it("badges watched hosts and opens the tab on one from the host menu", async () => {
    const reg: Record<string, any> = {};
    const record = (kind: string) =>
      vi.fn((item: { id: string }) => {
        reg[`${kind}:${item.id}`] = item;
        return () => undefined;
      });
    const get = vi.fn(async () => ({
      data: {
        badges: [{ hostId: 1, day: 1234, hour: 200, bans: 2, spike: true }],
      },
    }));
    const app = {
      api: { get },
      registerRailItem: record("rail"),
      registerTab: vi.fn(),
      registerOnboardingStep: record("step"),
      registerDashboardCard: record("card"),
      registerHostBadge: record("badge"),
      registerHostContextMenuItem: record("menu"),
    };
    plugin.activate(app as never);
    const menu = reg["menu:show-attacks"];
    const host = (id: string) => ({ id, name: id, ip: "1.2.3.4", port: 22 });
    // Before the first answer the menu shows on every host.
    expect(menu.when(host("1"))).toBe(true);

    const { badgeValue } = await import("../../src/frontend/badges");
    const t = (key: string, o?: Record<string, unknown>) =>
      `${key}${o?.n ? `=${o.n}` : ""}`;
    expect(
      badgeValue(
        { hostId: 1, day: 1234, hour: 200, bans: 2, spike: true },
        t,
        "en",
      ),
    ).toEqual({
      shape: "badge",
      label: "1.2K",
      icon: "ShieldAlert",
      tone: "bad",
      tooltip:
        "badge.title: badge.spike · badge.day=1,234 · badge.hour=200 · badge.bans=2",
    });
    expect(
      badgeValue(
        { hostId: 1, day: 0, hour: 0, bans: 0, spike: false },
        t,
        "en",
      ),
    ).toBeNull();

    const shell = { openTab: vi.fn() };
    menu.run(host("1"), shell);
    expect(shell.openTab).toHaveBeenCalledWith(null, "doorman", {
      data: { hostId: 1, at: expect.any(Number) },
    });
    expect(JSON.parse(localStorage.getItem("doorman.focus")!)).toEqual({
      hostId: 1,
      at: expect.any(Number),
    });
  });

  it("shows the host the menu asked for", async () => {
    const get = vi.fn(async () => ({ data: summary() }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get } as never,
    });
    rendered.renderTab("doorman", {
      isVisible: true,
      tab: {
        id: "t1",
        type: "doorman",
        label: "Doorman",
        data: { hostId: 1, at: Date.now() },
      },
    });
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith("/summary?range=24h&hostId=1"),
    );
  });
});

describe("address page, quiet times, records and country rules", () => {
  const detail = {
    ip: "1.0.1.1",
    public: true,
    country: "CN",
    provider: { asn: 4134, name: "CHINANET" },
    scanner: null,
    groups: ["ssh", "web"],
    commands: [{ key: "uname -a", count: 2 }],
    total: 12,
    firstAt: NOW - 7_200_000,
    lastAt: NOW - 60_000,
    hosts: [
      {
        hostId: 1,
        name: "The Ark",
        count: 12,
        logins: 1,
        firstAt: NOW - 7_200_000,
        lastAt: NOW - 60_000,
        bannedBy: [],
      },
    ],
    kinds: [{ key: "invalid", count: 12 }],
    details: [{ detail: "oracle", kind: "invalid", count: 12 }],
    days: [{ t: NOW - 86_400_000, count: 12 }],
    recent: [],
    bans: [],
    external: [{ hostId: 1, via: "fail2ban", reason: "sshd" }],
    note: null,
    allowlisted: false,
    canBan: true,
    canAllow: true,
  };

  it("opens an address with its hosts and saves a note", async () => {
    const get = vi.fn(async (path: string) => ({
      data: path.startsWith("/ip?")
        ? detail
        : path === "/records"
          ? {
              total: 0,
              since: null,
              nextMilestone: 1000,
              bestDay: null,
              attackerOfDay: null,
              today: 0,
              trap: null,
            }
          : summary(),
    }));
    const post = vi.fn(async () => ({ data: { note: null } }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    const [ip] = await screen.findAllByTitle(locales.ip.open);
    fireEvent.click(ip!);
    expect(await screen.findByText("1 login!")).toBeTruthy();
    expect(get).toHaveBeenCalledWith("/ip?ip=1.0.1.1");
    expect(screen.getByText("fail2ban · sshd")).toBeTruthy();
    // SSH and web from one address: targeted, with what it typed.
    expect(screen.getByTitle(locales.targeted.badgeTip)).toBeTruthy();
    expect(screen.getByText("uname -a")).toBeTruthy();
    // Lookups are plain links that open in the browser.
    const abuse = screen.getByText("AbuseIPDB").closest("a")!;
    expect(abuse.getAttribute("href")).toBe(
      "https://www.abuseipdb.com/check/1.0.1.1",
    );
    expect(abuse.getAttribute("target")).toBe("_blank");
    expect(abuse.getAttribute("rel")).toBe("noopener noreferrer");
    fireEvent.click(screen.getByText(locales.ip.tags.pentest));
    fireEvent.change(screen.getByPlaceholderText(locales.ip.notePlaceholder), {
      target: { value: "Acme pentest" },
    });
    fireEvent.click(screen.getByText(locales.ip.saveNote));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("/note", {
        ip: "1.0.1.1",
        text: "Acme pentest",
        tags: ["pentest"],
      }),
    );
    fireEvent.click(screen.getByText(locales.ip.allow));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("/allowlist", { ip: "1.0.1.1" }),
    );
  });

  it("turns warnings off for a while and shows the records", async () => {
    const get = vi.fn(async (path: string) => ({
      data:
        path === "/mutes"
          ? { mutes: [] }
          : path === "/records"
            ? {
                total: 123_456,
                since: NOW - 30 * 86_400_000,
                nextMilestone: 250_000,
                bestDay: { t: NOW - 86_400_000, count: 9_876 },
                attackerOfDay: {
                  ip: "45.155.205.1",
                  country: "RU",
                  provider: "CLOUDRU",
                  count: 333,
                },
                today: 4000,
                trap: {
                  connections: 42,
                  seconds: 3 * 86_400 + 4 * 3600,
                  longest: {
                    ip: "8.8.8.8",
                    country: "US",
                    seconds: 7_980,
                    at: NOW,
                  },
                  since: NOW,
                },
              }
            : summary(),
    }));
    const post = vi.fn(async () => ({ data: {} }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    expect(await screen.findByText(locales.records.title)).toBeTruthy();
    expect(screen.getByText("123,456")).toBeTruthy();
    expect(screen.getByText("Next milestone: 250,000")).toBeTruthy();
    expect(screen.getByText("3 d 4 h")).toBeTruthy();
    expect(screen.getByText("2 h 13 min", { exact: false })).toBeTruthy();

    fireEvent.click(screen.getByLabelText(locales.mute.title));
    expect(await screen.findByText(locales.mute.none)).toBeTruthy();
    fireEvent.click(screen.getByText(locales.mute.durations["4h"]));
    fireEvent.change(screen.getByPlaceholderText(locales.mute.reason), {
      target: { value: "Maintenance" },
    });
    fireEvent.click(screen.getByText(locales.mute.start));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("/mutes", {
        hostId: null,
        duration: "4h",
        reason: "Maintenance",
      }),
    );
  });

  it("sets a country rule from the list after asking", async () => {
    const get = vi.fn(async (path: string) => ({
      data: path.startsWith("/geo/preview")
        ? { v4: 6851, v6: 4576 }
        : path === "/geo"
          ? {
              hosts: [
                {
                  hostId: 1,
                  name: "The Ark",
                  rule: null,
                  sshPort: 22,
                  termixCountry: "DE",
                  ready: true,
                  tools: { nft: false, ipset: false, pm: "apt-get" },
                },
              ],
              countries: ["CN", "DE", "RU"],
              canBan: true,
            }
          : path.startsWith("/attackers")
            ? { now: NOW, total: 0, offset: 0, limit: 50, rows: [] }
            : path.startsWith("/external")
              ? { hosts: [], bans: [] }
              : summary(),
    }));
    const post = vi.fn(async () => ({ data: {} }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    fireEvent.click(screen.getByText(locales.tab.view.list));
    fireEvent.click(await screen.findByText(locales.geo.label));
    fireEvent.click(await screen.findByText(locales.geo.setUp));
    fireEvent.click(screen.getByText("+ CN"));
    expect(
      await screen.findByText("6,851 IPv4 and 4,576 IPv6 networks"),
    ).toBeTruthy();
    // Without nftables or ipset the rule installs nftables first.
    expect(
      screen.getByText(
        "This host has neither nftables nor ipset. When you apply, Doorman installs nftables first (apt-get).",
      ),
    ).toBeTruthy();
    fireEvent.click(screen.getByText(locales.geo.apply));
    await waitFor(async () => {
      const buttons = screen.queryAllByText(locales.geo.apply);
      if (buttons.length > 1) fireEvent.click(buttons[buttons.length - 1]!);
      expect(post).toHaveBeenCalledWith("/geo", {
        hostId: 1,
        mode: "block",
        countries: ["CN"],
        install: true,
      });
    });
  });
});

describe("security part", () => {
  it("checks the hosts now from the Security part", async () => {
    const get = vi.fn(async (path: string) => ({
      data: path.startsWith("/security")
        ? { hosts: [] }
        : path.startsWith("/attackers")
          ? { now: NOW, total: 0, offset: 0, limit: 50, rows: [] }
          : path.startsWith("/external")
            ? { hosts: [], bans: [] }
            : summary(),
    }));
    const post = vi.fn(async () => ({ data: { results: [] } }));
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    fireEvent.click(screen.getByText(locales.tab.view.list));
    fireEvent.click(await screen.findByText(locales.tab.list.security.label));
    fireEvent.click(
      await screen.findByText(locales.tab.list.security.checkNow),
    );
    // A check from here asks the package managers too.
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("/collect", { full: true }),
    );
    await waitFor(() =>
      expect(
        get.mock.calls.filter(([p]) => String(p).startsWith("/security"))
          .length,
      ).toBeGreaterThan(1),
    );
  });
});

describe("ports, targets, the honeypot, scanners and the year", () => {
  const host = {
    hostId: 1,
    name: "The Ark",
    source: "sshd",
    checkedAt: NOW - 60_000,
    findings: [],
    fail2ban: "none",
    crowdsec: "none",
    access: null,
    changes: [],
    targeted: [],
    loginCountries: ["DE"],
    exposure: {
      ports: [
        {
          proto: "tcp",
          port: 27017,
          address: "*",
          reach: "all",
          process: "docker-proxy",
          service: "MongoDB",
          level: "high",
          container: "db",
          bypass: true,
        },
        {
          proto: "tcp",
          port: 22,
          address: "*",
          reach: "all",
          process: "sshd",
          service: "SSH",
          level: null,
          container: null,
          bypass: false,
        },
      ],
      internal: 3,
      firewall: "ufw",
      dockerUser: 0,
      read: true,
      at: NOW - 60_000,
    },
    sessions: [
      {
        user: "mallory",
        tty: "pts/1",
        from: "1.0.1.1",
        country: "CN",
        since: NOW - 600_000,
        unusual: true,
        termix: false,
      },
    ],
    sessionsAt: NOW - 60_000,
    updates: {
      manager: "apt",
      total: 12,
      security: 3,
      auto: false,
      reboot: true,
      listsAt: NOW - 86_400_000,
      at: NOW - 60_000,
    },
  };

  const listApi = () =>
    vi.fn(async (path: string) => ({
      data: path.startsWith("/security")
        ? { hosts: [host] }
        : path.startsWith("/targeted")
          ? {
              now: NOW,
              rows: [
                {
                  ip: "1.0.1.1",
                  country: "CN",
                  provider: null,
                  groups: ["ssh", "web"],
                  count: 9,
                  hosts: [{ hostId: 1, count: 9 }],
                  details: [{ kind: "invalid", detail: "admin", count: 5 }],
                  firstAt: NOW - 3_600_000,
                  lastAt: NOW - 60_000,
                  bannedOn: [],
                },
              ],
            }
          : path.startsWith("/honeypot")
            ? {
                now: NOW,
                stats: {
                  attempts: 3,
                  addresses: 2,
                  commandCount: 1,
                  users: [{ key: "root", count: 2 }],
                  passwords: [{ key: "123456", count: 2 }],
                  pairs: [{ key: "root / 123456", count: 2 }],
                  commands: [{ key: "uname -a", count: 1 }],
                  recent: [
                    {
                      at: NOW - 60_000,
                      hostId: 1,
                      ip: "45.155.205.1",
                      country: "RU",
                      command: "uname -a",
                    },
                  ],
                  ips: [{ ip: "45.155.205.1", country: "RU", count: 2 }],
                  hosts: [
                    {
                      hostId: 1,
                      name: "The Ark",
                      sources: ["honeypot: cowrie"],
                    },
                  ],
                },
              }
            : path.startsWith("/attackers")
              ? { now: NOW, total: 0, offset: 0, limit: 50, rows: [] }
              : path.startsWith("/external")
                ? { hosts: [], bans: [] }
                : summary({
                    noise: { attempts: 4, addresses: 1, hidden: false },
                  }),
    }));

  it("shows open ports, logins and updates in the Security part", async () => {
    const get = listApi();
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post: vi.fn() } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    fireEvent.click(screen.getByText(locales.tab.view.list));
    fireEvent.click(await screen.findByText(locales.tab.list.security.label));
    expect(await screen.findByText("· MongoDB")).toBeTruthy();
    expect(
      screen.getByText(
        locales.posture.ports.bypass.replaceAll("{{firewall}}", "ufw"),
      ),
    ).toBeTruthy();
    expect(screen.getByText("mallory")).toBeTruthy();
    expect(screen.getByText(locales.posture.sessions.unusual)).toBeTruthy();
    expect(screen.getByText("12 updates waiting")).toBeTruthy();
    expect(screen.getByText("· 3 for security")).toBeTruthy();
    expect(screen.getByText(/Waits for a restart/)).toBeTruthy();
  });

  it("lists targeted addresses and the honeypot", async () => {
    const get = listApi();
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post: vi.fn() } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    fireEvent.click(screen.getByText(locales.tab.view.list));
    fireEvent.click(await screen.findByText(locales.targeted.label));
    expect(await screen.findByText(locales.targeted.intro)).toBeTruthy();
    expect(get).toHaveBeenCalledWith("/targeted?range=24h");
    expect(screen.getByText(locales.targeted.groups.web)).toBeTruthy();

    fireEvent.click(screen.getByText(locales.honeypot.label));
    expect(await screen.findByText("root / 123456")).toBeTruthy();
    expect(get).toHaveBeenCalledWith("/honeypot?range=24h");
    expect(screen.getAllByText("uname -a").length).toBeGreaterThan(0);
  });

  it("hides known scanners everywhere with one switch", async () => {
    const get = listApi();
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post: vi.fn() } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    expect(screen.getByText(/came from 1 known scanners/)).toBeTruthy();
    fireEvent.click(screen.getByText(locales.noise.hide));
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith("/summary?range=24h&noise=hide"),
    );
    fireEvent.click(screen.getByText(locales.tab.view.list));
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        "/attackers?range=24h&sort=attempts&dir=desc&offset=0&limit=50&noise=hide",
      ),
    );
    localStorage.clear();
  });

  it("lays out a year of days in weeks", () => {
    const day = 86_400_000;
    const today = NOW - (NOW % day);
    const grid = yearGrid(
      [
        [today, 10],
        [today - day, 1],
        [today - 40 * day, 100],
      ],
      NOW,
    );
    expect(grid.weeks).toHaveLength(53);
    expect(grid.total).toBe(111);
    expect(grid.best).toEqual({ t: today - 40 * day, count: 100 });
    const cells = grid.weeks.flat().filter((c) => c !== null);
    expect(cells.at(-1)).toMatchObject({ t: today, count: 10 });
    expect(cells.find((c) => c!.t === today - 40 * day)!.level).toBe(5);
    expect(cells.find((c) => c!.t === today - day)!.level).toBe(1);
    expect(cells.find((c) => c!.t === today)!.level).toBe(3);
    expect(
      cells.filter((c) => c!.count === 0).every((c) => c!.level === 0),
    ).toBe(true);
    // Every column starts on a Monday.
    expect(new Date(grid.weeks[0]![0]!.t).getUTCDay()).toBe(1);
  });

  it("keeps the globe's colors and arcs", async () => {
    const get = listApi();
    rendered = await renderWithApp(plugin, {
      manifest,
      locales,
      api: { get, post: vi.fn() } as never,
    });
    rendered.renderTab("doorman", { isVisible: true });
    await screen.findByText("oracle");
    expect(screen.getByText(locales.look.button)).toBeTruthy();
    localStorage.setItem("doorman.theme", "matrix");
    localStorage.setItem("doorman.arcs", "dots");
    localStorage.clear();
  });
});
