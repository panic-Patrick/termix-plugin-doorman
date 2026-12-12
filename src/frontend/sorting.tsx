/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { useCallback, useState, type ReactNode } from "react";
import { useTranslation } from "@termix-ssh/plugin-sdk/frontend";
import type { SortDir } from "../shared/types";

export interface Sort<K extends string> {
  key: K;
  dir: SortDir;
}

function read<K extends string>(
  storageKey: string,
  keys: readonly K[],
  fallback: Sort<K>,
): Sort<K> {
  try {
    const raw = JSON.parse(localStorage.getItem(storageKey) ?? "null") as {
      key?: string;
      dir?: string;
    } | null;
    if (
      raw &&
      (keys as readonly string[]).includes(raw.key ?? "") &&
      (raw.dir === "asc" || raw.dir === "desc")
    )
      return { key: raw.key as K, dir: raw.dir };
  } catch {
    // Storage can be off in a frame.
  }
  return fallback;
}

/**
 * The sort of one table, kept in this browser. Clicking a column sorts by
 * it in its natural direction (numbers and times high first, names A
 * first); clicking it again turns the direction round.
 */
export function useSort<K extends string>(
  storageKey: string,
  keys: readonly K[],
  firstDir: Record<K, SortDir>,
  fallback: K,
) {
  const [sort, setSort] = useState<Sort<K>>(() =>
    read(storageKey, keys, { key: fallback, dir: firstDir[fallback] }),
  );
  const toggle = useCallback(
    (key: K) => {
      setSort((now) => {
        const next: Sort<K> =
          now.key === key
            ? { key, dir: now.dir === "asc" ? "desc" : "asc" }
            : { key, dir: firstDir[key] };
        try {
          localStorage.setItem(storageKey, JSON.stringify(next));
        } catch {
          // Storage can be off in a frame.
        }
        return next;
      });
    },
    [storageKey, firstDir],
  );
  return { sort, toggle };
}

/** Compares two values for a sort; null and undefined always go last. */
export function compareBy<T>(
  rows: T[],
  value: (row: T) => string | number | null | undefined,
  dir: SortDir,
): T[] {
  const sign = dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const x = value(a);
    const y = value(b);
    if (x === null || x === undefined)
      return y === null || y === undefined ? 0 : 1;
    if (y === null || y === undefined) return -1;
    if (typeof x === "number" && typeof y === "number") return (x - y) * sign;
    return (
      String(x).localeCompare(String(y), undefined, { numeric: true }) * sign
    );
  });
}

/**
 * A column head that sorts its table: shows which way it sorts, and says so
 * to screen readers.
 */
export function SortTh<K extends string>({
  label,
  sortKey,
  sort,
  onSort,
  className = "",
  right = false,
  children,
}: {
  label: string;
  sortKey: K;
  sort: Sort<K>;
  onSort: (key: K) => void;
  className?: string;
  right?: boolean;
  /** More sortable labels in the same head, like "· Country". */
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const active = sort.key === sortKey;
  const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <th
      className={className}
      aria-sort={
        active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"
      }
    >
      <span
        className={`inline-flex items-center gap-1 ${right ? "flex-row-reverse" : ""}`}
      >
        <SortButton
          label={label}
          active={active}
          icon={<Icon className={`size-3 ${active ? "" : "opacity-40"}`} />}
          title={t(active && sort.dir === "asc" ? "sort.desc" : "sort.asc", {
            column: label,
          })}
          onClick={() => onSort(sortKey)}
        />
        {children}
      </span>
    </th>
  );
}

/** A second sortable label inside a column head. */
export function SortExtra<K extends string>({
  label,
  sortKey,
  sort,
  onSort,
}: {
  label: string;
  sortKey: K;
  sort: Sort<K>;
  onSort: (key: K) => void;
}) {
  const { t } = useTranslation();
  const active = sort.key === sortKey;
  const Icon = sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <>
      <span className="opacity-50">·</span>
      <SortButton
        label={label}
        active={active}
        icon={active ? <Icon className="size-3" /> : null}
        title={t(active && sort.dir === "asc" ? "sort.desc" : "sort.asc", {
          column: label,
        })}
        onClick={() => onSort(sortKey)}
      />
    </>
  );
}

function SortButton({
  label,
  active,
  icon,
  title,
  onClick,
}: {
  label: string;
  active: boolean;
  icon: ReactNode;
  title: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      className={`inline-flex items-center gap-1 uppercase tracking-wider hover:text-foreground ${
        active ? "text-foreground" : ""
      }`}
    >
      {label}
      {icon}
    </button>
  );
}
