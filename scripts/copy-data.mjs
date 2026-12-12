#!/usr/bin/env node
/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
// Puts the IP to country and IP to operator tables next to the built backend, where
// src/backend/geoip.ts looks for it. Runs after termix-plugin build.
import fs from "node:fs";

for (const file of ["geoip.bin", "asn.bin"]) {
  fs.copyFileSync(`data/${file}`, `dist/${file}`);
  console.log(`copied data/${file} to dist/${file}`);
}
