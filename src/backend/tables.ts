/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import {
  bigint,
  defineTable,
  id,
  integer,
  refHost,
  refUser,
  varchar,
} from "@termix-ssh/plugin-sdk/db";

/**
 * What one collection found, folded by address, kind, detail and source. `at` is the
 * newest attempt in the fold, in milliseconds. Stored as
 * p_doorman_events and removed with the host.
 */
export const events = defineTable(
  "events",
  {
    id: id(),
    hostId: refHost(),
    at: bigint().notNull(),
    ip: varchar(45).notNull(),
    country: varchar(2),
    kind: varchar(12).notNull(),
    detail: varchar(160).notNull().default(""),
    source: varchar(48).notNull().default(""),
    count: integer().notNull().default(1),
  },
  {
    indexes: [
      { name: "idx_p_doorman_events_host_at", columns: ["hostId", "at"] },
      { name: "idx_p_doorman_events_at", columns: ["at"] },
    ],
  },
);

/** Addresses blocked on a host through this plugin. */
export const bans = defineTable(
  "bans",
  {
    id: id(),
    hostId: refHost(),
    ip: varchar(45).notNull(),
    country: varchar(2),
    method: varchar(32).notNull(),
    createdBy: refUser(),
    createdAt: bigint().notNull(),
    /** When the block lifts itself, null for never. */
    expiresAt: bigint(),
    /** "manual", or "auto" for the automatic rules. */
    reason: varchar(16),
  },
  {
    indexes: [
      { name: "idx_p_doorman_bans_host_ip", columns: ["hostId", "ip"] },
    ],
  },
);

// termix-plugin migrations reads this list.
export const tables = [events, bans];
