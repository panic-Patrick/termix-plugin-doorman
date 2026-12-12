/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type { Finding } from "../shared/types.js";
import type { HostRuntime } from "./collector.js";

const ORDER: Record<Finding["level"], number> = { high: 0, medium: 1, low: 2 };

/**
 * What the hardening check finds in a host's SSH settings, worst first.
 * `passwordAttempts` are the wrong passwords in the time range: with
 * password logins on, they make it a high finding instead of a medium one.
 */
export function hardeningFindings(
  hardening: HostRuntime["hardening"],
  autoBlock: boolean,
  passwordAttempts: number,
): Finding[] {
  const out: Finding[] = [];
  if (!hardening) {
    out.push({ id: "unknown", level: "low" });
  } else {
    const s = hardening.settings;
    if (s.permitrootlogin === "yes")
      out.push({ id: "root-password", level: "high" });
    if (s.permitemptypasswords === "yes")
      out.push({ id: "empty-passwords", level: "high" });
    if (
      s.passwordauthentication === "yes" ||
      (hardening.source === "config" && s.passwordauthentication === undefined)
    ) {
      // Unset in the config means the default, which is yes.
      out.push({
        id: "password-auth",
        level: passwordAttempts > 0 ? "high" : "medium",
      });
    }
    const kbd =
      s.kbdinteractiveauthentication ?? s.challengeresponseauthentication;
    if (kbd === "yes" && s.usepam === "yes")
      out.push({ id: "kbd-interactive", level: "medium" });
    const ports = (s.port ?? (hardening.source === "config" ? "22" : "")).split(
      /\s+/,
    );
    if (ports.includes("22")) out.push({ id: "port-22", level: "low" });
    const tries = Number(
      s.maxauthtries ?? (hardening.source === "config" ? 6 : NaN),
    );
    if (Number.isFinite(tries) && tries > 4)
      out.push({ id: "max-auth-tries", level: "low", value: String(tries) });
    if (s.x11forwarding === "yes") out.push({ id: "x11", level: "low" });
  }
  if (!autoBlock && hardening?.fail2ban !== "active")
    out.push({ id: "no-blocker", level: "medium" });
  return out.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
}
