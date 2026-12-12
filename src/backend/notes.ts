/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { NOTE_TAGS, type IpNote, type NoteTag } from "../shared/types.js";

export { NOTE_TAGS };

const KEY = "notes";
/** At most this many addresses carry a note. */
export const MAX_NOTES = 2000;
export const MAX_NOTE_TEXT = 500;

/** Every note, by address. */
export async function readNotes(
  ctx: PluginContext,
): Promise<Record<string, IpNote>> {
  const raw = await ctx.kv.get(KEY);
  return raw && typeof raw === "object" && !Array.isArray(raw)
    ? (raw as Record<string, IpNote>)
    : {};
}

export function notesFor(
  notes: Record<string, IpNote>,
  ip: string,
): IpNote | null {
  return Object.prototype.hasOwnProperty.call(notes, ip) ? notes[ip]! : null;
}

/** Saves a note; an empty text with no tags removes it. */
export async function saveNote(
  ctx: PluginContext,
  ip: string,
  note: { text: string; tags: string[]; by: string },
): Promise<IpNote | null> {
  const notes = await readNotes(ctx);
  const text = note.text
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ")
    .trim()
    .slice(0, MAX_NOTE_TEXT);
  const tags = [...new Set(note.tags)].filter((t): t is NoteTag =>
    (NOTE_TAGS as readonly string[]).includes(t),
  );
  if (!text && !tags.length) {
    delete notes[ip];
    await ctx.kv.set(KEY, notes);
    return null;
  }
  if (!notesFor(notes, ip) && Object.keys(notes).length >= MAX_NOTES)
    throw new Error(`At most ${MAX_NOTES} addresses can carry a note`);
  const saved: IpNote = { text, tags, by: note.by, at: Date.now() };
  notes[ip] = saved;
  await ctx.kv.set(KEY, notes);
  return saved;
}
