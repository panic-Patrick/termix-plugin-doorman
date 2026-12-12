/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { HostChange } from "../shared/types.js";
import type { CollectOutput } from "./parse.js";

/** Who may get into a host, as last read: compared with each reading. */
export interface Watch {
  /** Accounts people can log in with. */
  users: string[];
  /** "group:user" for the sudo, wheel and admin groups. */
  sudo: string[];
  /** Accounts with user id 0. */
  uid0: string[];
  /** Keys in authorized_keys, "<hash> <comment>", by account. */
  keys: Record<string, string[]>;
  /** Whose keys are known: "*" for everyone, or these accounts. */
  keyScope: "*" | string[];
  /** A checksum of the sudo rules. */
  sudoers: string | null;
}

/** Changes worth a warning; the others are only listed. */
export const ALERT_CHANGES: ReadonlySet<HostChange["kind"]> = new Set([
  "user-added",
  "key-added",
  "sudo-added",
  "uid0-added",
  "sudoers-changed",
]);

/** How many changes a host keeps for the Security part. */
export const MAX_CHANGES = 50;

const diff = (before: string[], after: string[]) => ({
  added: after.filter((x) => !before.includes(x)),
  removed: before.filter((x) => !after.includes(x)),
});

const keyComment = (entry: string) => entry.split(" ").slice(1).join(" ");

/**
 * Compares a reading with what was known. The first reading only learns.
 * Keys are compared only for accounts both readings could see, so a host
 * where sudo starts or stops working doesn't flood with changes.
 */
export function diffWatch(
  prev: Watch | null,
  out: Pick<
    CollectOutput,
    | "users"
    | "sudo"
    | "uid0"
    | "keyScan"
    | "keys"
    | "keysUnreadable"
    | "sudoers"
  >,
  at: number,
): { next: Watch; changes: HostChange[] } {
  const sudo = out.sudo
    ? Object.entries(out.sudo)
        .flatMap(([group, members]) => members.map((u) => `${group}:${u}`))
        .sort()
    : null;
  const scanned: "*" | string[] | null =
    out.keyScan === "*" ? "*" : out.keyScan ? [out.keyScan] : null;
  const seenNow = (user: string) =>
    scanned !== null &&
    (scanned === "*" || scanned.includes(user)) &&
    !out.keysUnreadable.includes(user);

  if (!prev) {
    return {
      next: {
        users: out.users ?? [],
        sudo: sudo ?? [],
        uid0: out.uid0,
        keys: scanned ? out.keys : {},
        keyScope: scanned ?? [],
        sudoers: out.sudoers,
      },
      changes: [],
    };
  }

  const changes: HostChange[] = [];
  const add = (kind: HostChange["kind"], user: string, detail = "") =>
    changes.push({ at, kind, user, detail });

  const users = out.users ?? prev.users;
  if (out.users) {
    const d = diff(prev.users, out.users);
    d.added.forEach((u) => add("user-added", u));
    d.removed.forEach((u) => add("user-removed", u));
  }
  if (sudo) {
    const d = diff(prev.sudo, sudo);
    d.added.forEach((x) => {
      const [group, user] = x.split(":");
      add("sudo-added", user!, group!);
    });
    d.removed.forEach((x) => {
      const [group, user] = x.split(":");
      add("sudo-removed", user!, group!);
    });
  }
  const d0 = diff(prev.uid0, out.uid0);
  if (out.uid0.length) d0.added.forEach((u) => add("uid0-added", u));

  // Keys: only accounts both readings saw.
  const keys = { ...prev.keys };
  const knewBefore = (user: string) =>
    prev.keyScope === "*" || prev.keyScope.includes(user);
  if (scanned) {
    const accounts = new Set([
      ...Object.keys(out.keys),
      ...(scanned === "*" ? Object.keys(prev.keys) : scanned),
    ]);
    for (const user of accounts) {
      if (!seenNow(user)) continue;
      const now = out.keys[user] ?? [];
      if (knewBefore(user)) {
        const d = diff(prev.keys[user] ?? [], now);
        d.added.forEach((k) => add("key-added", user, keyComment(k)));
        d.removed.forEach((k) => add("key-removed", user, keyComment(k)));
      }
      if (now.length) keys[user] = now;
      else delete keys[user];
    }
  }
  const keyScope: "*" | string[] =
    scanned === "*" || prev.keyScope === "*"
      ? "*"
      : [...new Set([...prev.keyScope, ...(scanned ?? [])])];

  if (out.sudoers && prev.sudoers && out.sudoers !== prev.sudoers)
    add("sudoers-changed", "");

  return {
    next: {
      users,
      sudo: sudo ?? prev.sudo,
      uid0: out.uid0.length ? out.uid0 : prev.uid0,
      keys,
      keyScope,
      sudoers: out.sudoers ?? prev.sudoers,
    },
    changes,
  };
}

/** The warning for a change, in English like the other notifications. */
export function changeText(
  c: HostChange,
  host: string,
): { title: string; body: string; severity: "warning" | "critical" } {
  const why =
    "If nobody on your team did this, check the host now: it is a common way attackers keep access.";
  switch (c.kind) {
    case "user-added":
      return {
        title: `New account on ${host}: ${c.user}`,
        body: `A new account that can log in appeared on ${host}: ${c.user}. ${why}`,
        severity: "warning",
      };
    case "key-added":
      return {
        title: `New SSH key for ${c.user} on ${host}`,
        body: `A key${c.detail ? ` (${c.detail})` : ""} was added to the authorized_keys of ${c.user} on ${host}. Whoever has it can log in as ${c.user} without a password. ${why}`,
        severity: "warning",
      };
    case "sudo-added":
      return {
        title: `${c.user} can now use sudo on ${host}`,
        body: `${c.user} was added to the ${c.detail} group on ${host} and can now run anything as root. ${why}`,
        severity: "warning",
      };
    case "uid0-added":
      return {
        title: `Another root account on ${host}: ${c.user}`,
        body: `${c.user} has user id 0 on ${host}, so it is root under another name. ${why}`,
        severity: "critical",
      };
    default:
      return {
        title: `The sudo rules on ${host} changed`,
        body: `/etc/sudoers or a file in /etc/sudoers.d changed on ${host}. ${why}`,
        severity: "warning",
      };
  }
}
