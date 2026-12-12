/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type {
  PluginContext,
  PluginWebSocketConnection,
} from "@termix-ssh/plugin-sdk/backend";
import { scriptShell, scrub } from "@termix-ssh/plugin-sdk/host-scripts";
import type { LiveEvent, LiveHostState, LiveMessage } from "../shared/types.js";
import type { Collector } from "./collector.js";
import type { AsnTable } from "./asn.js";
import type { Noise } from "./noise.js";
import type { GeoIp } from "./geoip.js";
import { isPublicIp, parseIp } from "./ip.js";
import { LiveParser } from "./live-parse.js";
import type { LogEvent } from "./parse.js";
import { liveScript } from "./scripts.js";

/** Live follows at most this many hosts per viewer. */
export const LIVE_MAX_HOSTS = 10;
/** A host nobody watches live any more is let go after this long. */
export const STOP_GRACE_MS = 15_000;
/** Events are sent to a viewer at most this often, folded together. */
export const FLUSH_MS = 300;
const MAX_BATCH = 200;
const MAX_QUEUE = 2_000;
const RETRY_MS = [5_000, 15_000, 30_000, 60_000, 120_000];
/** After this many failed tries in a row a host shows its error and waits. */
export const MAX_FAILURES = 6;

export interface FollowHandlers {
  line: (line: string) => void;
  /** The script ended without being stopped, with the reason when known. */
  end: (error: string | null) => void;
}

/** Runs a script on a host and hands its output over line by line until stopped. */
export type Follow = (
  hostId: number,
  ownerId: string,
  command: string,
  script: string,
  handlers: FollowHandlers,
) => Promise<{ stop: () => void }>;

/** The parts of an ssh2 client and channel the live mode uses. */
interface SshChannel {
  on(event: "data", listener: (chunk: { toString(): string }) => void): unknown;
  on(event: "close", listener: () => void): unknown;
  on(event: "error", listener: (error: Error) => void): unknown;
  stderr?: {
    on(
      event: "data",
      listener: (chunk: { toString(): string }) => void,
    ): unknown;
  };
  write(data: string): unknown;
  end(): unknown;
}
interface SshClient {
  exec(
    command: string,
    callback: (error: Error | undefined, channel: SshChannel) => void,
  ): unknown;
}

/** Follow over Termix's SSH pipeline, as the host's owner like the regular reading. */
export function sshFollow(ctx: PluginContext): Follow {
  return async (hostId, ownerId, command, script, handlers) => {
    const conn = await ctx.asUser(ownerId, () =>
      ctx.ssh.connect<SshClient>(hostId, {
        purpose: "doorman",
        profile: "stream",
      }),
    );
    let channel: SshChannel;
    try {
      channel = await new Promise<SshChannel>((resolve, reject) => {
        conn.client.exec(command, (error, ch) =>
          error ? reject(error) : resolve(ch),
        );
      });
    } catch (error) {
      conn.dispose();
      throw error;
    }
    let done = false;
    let buffer = "";
    let stderr = "";
    const finish = (error: string | null) => {
      if (done) return;
      done = true;
      conn.dispose();
      handlers.end(error);
    };
    channel.on("data", (chunk) => {
      buffer += chunk.toString();
      let i: number;
      while ((i = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, i);
        buffer = buffer.slice(i + 1);
        handlers.line(line);
      }
      // A line this long is not a log line; drop it rather than grow.
      if (buffer.length > 64 * 1024) buffer = "";
    });
    channel.stderr?.on("data", (chunk) => {
      if (stderr.length < 2_000) stderr += chunk.toString();
    });
    channel.on("error", (error) => finish(scrub(error.message, 300)));
    channel.on("close", () =>
      finish(stderr.trim() ? scrub(stderr.trim(), 300) : null),
    );
    // The script reads itself from stdin and then waits for stdin to end:
    // it stays open until stop.
    channel.write(script);
    return {
      stop: () => {
        if (done) return;
        done = true;
        try {
          channel.end();
        } catch {
          // Already gone.
        }
        // Give the script a moment to stop its followers, then hang up.
        setTimeout(() => conn.dispose(), 1_000);
      },
    };
  };
}

export interface LiveHost {
  id: number;
  name: string;
  /** Whose connection is used, like the regular reading. */
  ownerId: string;
}

export interface Viewer {
  readonly id: number;
  readonly hostIds: ReadonlySet<number>;
}

interface ViewerState extends Viewer {
  hostIds: Set<number>;
  send: (message: LiveMessage) => void;
  queue: LiveEvent[];
  dropped: number;
  timer: ReturnType<typeof setTimeout> | null;
}

interface Stream {
  hostId: number;
  ownerId: string;
  viewers: Set<number>;
  state: LiveHostState;
  error: string | null;
  warnings: string[];
  handle: { stop: () => void } | null;
  failures: number;
  /** Bumped on every start and stop, so late callbacks of an old run are ignored. */
  generation: number;
  retry: ReturnType<typeof setTimeout> | null;
  idle: ReturnType<typeof setTimeout> | null;
}

const errorText = (error: unknown) =>
  scrub(error instanceof Error ? error.message : String(error), 300);

/**
 * Keeps one live script per host for everyone who watches it, starts it with
 * the first viewer and stops it a little after the last one left.
 */
export function createLiveHub(deps: {
  collector: Pick<Collector, "settings">;
  geo: GeoIp | null;
  /** Names the operator of each address; may arrive after the hub starts. */
  asn?: () => AsnTable | null;
  follow: Follow;
  /** Tells known scanners apart. */
  noise?: () => Promise<Noise>;
}) {
  const { collector, geo, follow } = deps;
  let noise: Noise | null = null;
  let noiseAt = 0;
  /** Reads the scanner list again at most once a minute. */
  const refreshNoise = () => {
    if (!deps.noise || Date.now() - noiseAt < 60_000) return;
    noiseAt = Date.now();
    void deps
      .noise()
      .then((n) => {
        noise = n;
      })
      .catch(() => undefined);
  };
  const viewers = new Map<number, ViewerState>();
  const streams = new Map<number, Stream>();
  let nextViewer = 1;

  const statusOf = (s: Stream): LiveMessage => ({
    type: "status",
    hostId: s.hostId,
    state: s.state,
    error: s.error,
    warnings: s.warnings,
  });

  function announce(s: Stream): void {
    const message = statusOf(s);
    for (const id of s.viewers) viewers.get(id)?.send(message);
  }

  function toLive(hostId: number, e: LogEvent): LiveEvent {
    const ip = parseIp(e.ip);
    return {
      hostId,
      at: e.at,
      ip: e.ip,
      country: ip && geo && isPublicIp(ip) ? geo.lookup(ip) : null,
      kind: e.kind,
      detail: e.detail,
      source: e.source,
      count: e.count,
      ...(ip && isPublicIp(ip) && deps.asn?.()
        ? { provider: deps.asn()!.lookup(ip)?.name }
        : {}),
      ...(() => {
        const scanner = noise?.scanner(e.ip);
        return scanner ? { scanner } : {};
      })(),
    };
  }

  function flush(v: ViewerState): void {
    v.timer = null;
    const folded = new Map<string, LiveEvent>();
    for (const e of v.queue) {
      const key = `${e.hostId}|${e.ip}|${e.kind}|${e.detail}|${e.source}`;
      const row = folded.get(key);
      if (row) {
        row.count += e.count;
        row.at = Math.max(row.at, e.at);
      } else folded.set(key, { ...e });
    }
    v.queue = [];
    const events = [...folded.values()];
    const dropped = v.dropped + Math.max(0, events.length - MAX_BATCH);
    v.dropped = 0;
    v.send({ type: "events", events: events.slice(0, MAX_BATCH), dropped });
  }

  function deliver(s: Stream, events: LiveEvent[]): void {
    for (const id of s.viewers) {
      const v = viewers.get(id);
      if (!v) continue;
      v.queue.push(...events);
      if (v.queue.length > MAX_QUEUE) {
        v.dropped += v.queue.length - MAX_QUEUE;
        v.queue.splice(0, v.queue.length - MAX_QUEUE);
      }
      if (!v.timer) v.timer = setTimeout(() => flush(v), FLUSH_MS);
    }
  }

  function ended(s: Stream, error: string): void {
    s.handle = null;
    if (!s.viewers.size) {
      streams.delete(s.hostId);
      return;
    }
    s.failures += 1;
    s.error = error;
    if (s.failures >= MAX_FAILURES) {
      s.state = "error";
      announce(s);
      return;
    }
    s.state = "retrying";
    announce(s);
    const wait = RETRY_MS[Math.min(s.failures, RETRY_MS.length) - 1]!;
    s.retry = setTimeout(() => {
      s.retry = null;
      if (s.viewers.size) void start(s);
    }, wait);
  }

  async function start(s: Stream): Promise<void> {
    const generation = ++s.generation;
    refreshNoise();
    s.state = "connecting";
    s.error = null;
    announce(s);
    try {
      const settings = await collector.settings(s.hostId);
      if (!settings.enabled) throw new Error("Doorman is off for this host");
      const parser = new LiveParser(settings.custom);
      const handle = await follow(
        s.hostId,
        s.ownerId,
        scriptShell(settings.sudo ? "auto" : "plain"),
        liveScript({
          web: settings.web,
          mail: settings.mail,
          apps: settings.apps,
          firewall: settings.firewall,
          custom: settings.custom,
        }),
        {
          line: (line) => {
            if (generation !== s.generation) return;
            const events = parser.line(line);
            if (parser.ready && s.state !== "live") {
              s.state = "live";
              s.failures = 0;
              s.error = null;
              s.warnings = [...parser.warnings];
              announce(s);
            }
            // Commands typed in a honeypot are no attempts of their own.
            const attempts = events.filter((e) => e.kind !== "command");
            if (attempts.length) {
              refreshNoise();
              deliver(
                s,
                attempts.map((e) => toLive(s.hostId, e)),
              );
            }
          },
          end: (error) => {
            if (generation !== s.generation) return;
            ended(s, error ?? "The live connection ended");
          },
        },
      );
      if (generation !== s.generation) {
        handle.stop();
        return;
      }
      s.handle = handle;
    } catch (error) {
      if (generation !== s.generation) return;
      ended(s, errorText(error));
    }
  }

  function stop(s: Stream): void {
    s.generation += 1;
    if (s.retry) clearTimeout(s.retry);
    if (s.idle) clearTimeout(s.idle);
    s.retry = s.idle = null;
    s.handle?.stop();
    s.handle = null;
    streams.delete(s.hostId);
  }

  return {
    /** Adds a viewer for these hosts and starts what is not running yet. */
    attach(
      hosts: LiveHost[],
      skipped: number,
      send: (message: LiveMessage) => void,
    ): Viewer {
      const v: ViewerState = {
        id: nextViewer++,
        hostIds: new Set(hosts.map((h) => h.id)),
        send,
        queue: [],
        dropped: 0,
        timer: null,
      };
      viewers.set(v.id, v);
      send({
        type: "hello",
        hosts: hosts.map((h) => ({ id: h.id, name: h.name })),
        skipped,
        max: LIVE_MAX_HOSTS,
      });
      for (const host of hosts) {
        let s = streams.get(host.id);
        if (!s) {
          s = {
            hostId: host.id,
            ownerId: host.ownerId,
            viewers: new Set(),
            state: "connecting",
            error: null,
            warnings: [],
            handle: null,
            failures: 0,
            generation: 0,
            retry: null,
            idle: null,
          };
          streams.set(host.id, s);
        }
        if (s.idle) {
          clearTimeout(s.idle);
          s.idle = null;
        }
        s.viewers.add(v.id);
        const running = s.handle || s.retry || s.state === "connecting";
        if (s.generation === 0 || (s.state === "error" && !running)) {
          s.failures = 0;
          void start(s);
        } else {
          send(statusOf(s));
        }
      }
      return v;
    },

    /** Removes a viewer; hosts nobody watches stop after a short grace. */
    detach(viewer: Viewer): void {
      const v = viewers.get(viewer.id);
      if (!v) return;
      viewers.delete(v.id);
      if (v.timer) clearTimeout(v.timer);
      for (const hostId of v.hostIds) {
        const s = streams.get(hostId);
        if (!s) continue;
        s.viewers.delete(v.id);
        if (!s.viewers.size && !s.idle) {
          s.idle = setTimeout(() => {
            s.idle = null;
            if (!s.viewers.size) stop(s);
          }, STOP_GRACE_MS);
        }
      }
    },

    /** What runs, for tests and diagnostics. */
    hosts(): Array<{ hostId: number; state: LiveHostState; viewers: number }> {
      return [...streams.values()].map((s) => ({
        hostId: s.hostId,
        state: s.state,
        viewers: s.viewers.size,
      }));
    },

    stopAll(): void {
      for (const v of viewers.values()) if (v.timer) clearTimeout(v.timer);
      viewers.clear();
      for (const s of [...streams.values()]) stop(s);
    },
  };
}

export type LiveHub = ReturnType<typeof createLiveHub>;

/** The ws socket as the route uses it. */
interface LiveSocket {
  readonly readyState: number;
  readonly bufferedAmount?: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  on(event: "close", listener: () => void): unknown;
  on(event: "message", listener: (data: unknown) => void): unknown;
}

/**
 * /plugin-ws/doorman/live: the attempts on the caller's watched hosts as
 * they happen, for the tab's live mode.
 */
export function registerLive(
  ctx: PluginContext,
  collector: Pick<Collector, "enabledHosts">,
  hub: LiveHub,
): void {
  /** The watched hosts the acting user can see, like the summary shows them. */
  async function liveHosts(): Promise<{ list: LiveHost[]; skipped: number }> {
    const owners = new Map(
      (await collector.enabledHosts()).map((h) => [h.hostId, h.userId]),
    );
    const list: LiveHost[] = [];
    for (const host of await ctx.hosts.list()) {
      const ownerId = owners.get(host.id);
      if (ownerId)
        list.push({
          id: host.id,
          name: host.name || host.ip || `#${host.id}`,
          ownerId,
        });
    }
    list.sort((a, b) => a.name.localeCompare(b.name) || a.id - b.id);
    return {
      list: list.slice(0, LIVE_MAX_HOSTS),
      skipped: Math.max(0, list.length - LIVE_MAX_HOSTS),
    };
  }

  ctx.ws.route("/live", async (conn: PluginWebSocketConnection) => {
    const socket = conn.socket as LiveSocket;
    const userId = conn.userId;
    const allowed =
      !!userId &&
      conn.isDataUnlocked() &&
      (await ctx.asUser(userId, () => ctx.rbac.has("view")));
    if (!allowed) {
      socket.close(1008, "Not allowed");
      return;
    }
    let viewer: Viewer | null = null;
    let closed = false;
    socket.on("close", () => {
      closed = true;
      if (viewer) hub.detach(viewer);
    });
    socket.on("message", () => {
      if (!conn.isDataUnlocked()) socket.close(1008, "Session ended");
    });
    const hosts = await ctx.asUser(userId, liveHosts);
    if (closed) return;
    viewer = hub.attach(hosts.list, hosts.skipped, (message) => {
      if (socket.readyState !== 1) return;
      if (!conn.isDataUnlocked()) {
        socket.close(1008, "Session ended");
        return;
      }
      // A viewer that can't keep up misses events rather than piling them up.
      if ((socket.bufferedAmount ?? 0) > 2_000_000 && message.type === "events")
        return;
      socket.send(JSON.stringify(message));
    });
  });
}
