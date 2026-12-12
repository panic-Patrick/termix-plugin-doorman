/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import type {
  PluginContext,
  PluginSshExecOptions,
  PluginSshExecResult,
} from "@termix-ssh/plugin-sdk/backend";

/** Runs a command on a host. ctx.ssh.exec, or a fake one in tests. */
export type Exec = (
  hostId: number,
  command: string,
  options: PluginSshExecOptions,
) => Promise<PluginSshExecResult>;

export function sshExec(ctx: PluginContext): Exec {
  return (hostId, command, options) => ctx.ssh.exec(hostId, command, options);
}
