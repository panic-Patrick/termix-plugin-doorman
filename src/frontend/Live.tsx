/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { useEffect, useRef, useState } from "react";
import type { TermixApp } from "@termix-ssh/plugin-sdk/frontend";
import type { LiveEvent, LiveHostState, LiveMessage } from "../shared/types";

/** How many attempts the ticker keeps. */
const FEED_SIZE = 60;
const RATE_WINDOW_MS = 60_000;
/** In live mode the map shows the attempts of this long, nothing older. */
export const LIVE_WINDOW_MS = 5 * 60_000;
/** The most attempts kept for the live map; older ones fold away first. */
const MAX_HITS = 5_000;

/** An attempt live saw, for the live map: when it came in and from where. */
export interface LiveHit {
  /** When it arrived here, so the host's clock does not matter. */
  at: number;
  cc: string;
  hostId: number;
  kind: string;
  count: number;
}

/**
 * The map in live mode: countries colored and arcs drawn only by the
 * attempts that came in during the last few minutes.
 */
export function liveGlobe(
  hits: LiveHit[],
  now: number,
  windowMs = LIVE_WINDOW_MS,
): {
  countries: Array<{ cc: string; count: number }>;
  pairs: Array<{ cc: string; hostId: number; count: number }>;
} {
  const since = now - windowMs;
  const countries = new Map<string, number>();
  const pairs = new Map<
    string,
    { cc: string; hostId: number; count: number }
  >();
  for (const h of hits) {
    if (h.at < since) continue;
    countries.set(h.cc, (countries.get(h.cc) ?? 0) + h.count);
    const key = `${h.cc}|${h.hostId}`;
    const pair = pairs.get(key);
    if (pair) pair.count += h.count;
    else pairs.set(key, { cc: h.cc, hostId: h.hostId, count: h.count });
  }
  return {
    countries: [...countries].map(([cc, count]) => ({ cc, count })),
    pairs: [...pairs.values()],
  };
}

export interface FeedEvent extends LiveEvent {
  key: number;
}

export interface LiveHostStatus {
  name: string;
  state: LiveHostState;
  error: string | null;
  warnings: string[];
}

export type LiveStatus = "off" | "connecting" | "live" | "unavailable";

export interface LiveState {
  status: LiveStatus;
  hosts: Map<number, LiveHostStatus>;
  /** Watched hosts live leaves to the regular reading. */
  skipped: number;
  max: number;
  /** Newest first. */
  feed: FeedEvent[];
  /** Attempts in the last minute. */
  perMinute: number;
  /** The attempts with a country of the last LIVE_WINDOW_MS, for the map. */
  hits: LiveHit[];
}

const OFF: LiveState = {
  status: "off",
  hosts: new Map(),
  skipped: 0,
  max: 0,
  feed: [],
  perMinute: 0,
  hits: [],
};

/**
 * Keeps the live socket open while `on` is true and hands every batch of
 * attempts to `onEvents` the moment it arrives. Reconnects with a growing
 * pause, and gives up when the server refuses (1008).
 */
export function useLive(
  app: TermixApp,
  on: boolean,
  onEvents: (events: LiveEvent[]) => void,
): LiveState {
  const [state, setState] = useState<LiveState>(OFF);
  const handler = useRef(onEvents);
  handler.current = onEvents;

  useEffect(() => {
    if (!on) {
      setState(OFF);
      return;
    }
    let closed = false;
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    let nextKey = 1;
    const rate: Array<{ at: number; count: number }> = [];
    const perMinute = () => {
      const since = Date.now() - RATE_WINDOW_MS;
      while (rate.length && rate[0]!.at < since) rate.shift();
      return rate.reduce((sum, r) => sum + r.count, 0);
    };

    const overall = (hosts: Map<number, LiveHostStatus>): LiveStatus =>
      [...hosts.values()].some((h) => h.state === "live")
        ? "live"
        : "connecting";

    const receive = (message: LiveMessage) => {
      if (message.type === "hello") {
        const hosts = new Map<number, LiveHostStatus>();
        for (const h of message.hosts)
          hosts.set(h.id, {
            name: h.name,
            state: "connecting",
            error: null,
            warnings: [],
          });
        setState((s) => ({
          ...s,
          status: "connecting",
          hosts,
          skipped: message.skipped,
          max: message.max,
        }));
      } else if (message.type === "status") {
        setState((s) => {
          const hosts = new Map(s.hosts);
          const known = hosts.get(message.hostId);
          hosts.set(message.hostId, {
            name: known?.name ?? `#${message.hostId}`,
            state: message.state,
            error: message.error,
            warnings: message.warnings,
          });
          return { ...s, hosts, status: overall(hosts) };
        });
      } else if (message.type === "events" && message.events.length) {
        const now = Date.now();
        rate.push({
          at: now,
          count: message.events.reduce((sum, e) => sum + e.count, 0),
        });
        const fresh = [...message.events]
          .sort((a, b) => b.at - a.at)
          .map((e) => ({ ...e, key: nextKey++ }));
        const arrived: LiveHit[] = message.events
          .filter((e) => e.country)
          .map((e) => ({
            at: now,
            cc: e.country!,
            hostId: e.hostId,
            kind: e.kind,
            count: e.count,
          }));
        setState((s) => ({
          ...s,
          feed: [...fresh, ...s.feed].slice(0, FEED_SIZE),
          perMinute: perMinute(),
          hits: [
            ...s.hits.filter((h) => h.at >= now - LIVE_WINDOW_MS),
            ...arrived,
          ].slice(-MAX_HITS),
        }));
        handler.current(message.events);
      }
    };

    const schedule = () => {
      attempt += 1;
      setState((s) => ({ ...s, status: "connecting" }));
      retry = setTimeout(connect, Math.min(30_000, 1_000 * 2 ** attempt));
    };

    async function connect() {
      retry = null;
      setState((s) => ({ ...s, status: "connecting" }));
      let target: { url: string; protocols?: string[] } | null = null;
      try {
        target = await app.wsUrl("/live");
      } catch {
        target = null;
      }
      if (closed) return;
      if (!target || typeof WebSocket === "undefined") {
        setState((s) => ({ ...s, status: "unavailable" }));
        return;
      }
      const ws = new WebSocket(target.url, target.protocols);
      socket = ws;
      ws.onopen = () => {
        attempt = 0;
      };
      ws.onmessage = (event) => {
        try {
          receive(JSON.parse(String(event.data)) as LiveMessage);
        } catch {
          // Not ours to read.
        }
      };
      ws.onclose = (event) => {
        if (socket === ws) socket = null;
        if (closed) return;
        if (event.code === 1008) {
          setState((s) => ({ ...s, status: "unavailable" }));
          return;
        }
        schedule();
      };
    }

    void connect();
    // The rate falls off by itself when nothing comes in.
    const decay = setInterval(() => {
      const since = Date.now() - LIVE_WINDOW_MS;
      setState((s) => ({
        ...s,
        perMinute: perMinute(),
        // Countries go dark again once their attempts are older than the window.
        hits:
          s.hits.length && s.hits[0]!.at < since
            ? s.hits.filter((h) => h.at >= since)
            : s.hits,
      }));
    }, 5_000);
    return () => {
      closed = true;
      clearInterval(decay);
      if (retry) clearTimeout(retry);
      socket?.close(1000);
      socket = null;
    };
  }, [on]);

  return state;
}
