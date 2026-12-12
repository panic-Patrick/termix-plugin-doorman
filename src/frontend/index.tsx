/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { DoorClosed, Radar } from "lucide-react";
import type { TermixApp } from "@termix-ssh/plugin-sdk/frontend";
import { createTab, FOCUS_KEY } from "./DoormanTab";
import { createBadgeCache, useHostBadge } from "./badges";
import { createDashboardCard } from "./Dashboard";
import { createOnboardingStep } from "./Setup";

export const TAB_ID = "doorman";

export function activate(app: TermixApp): void {
  app.registerRailItem({
    id: TAB_ID,
    icon: DoorClosed,
    titleKey: "tab.title",
    kind: "tab",
    permission: "view",
  });
  app.registerTab(TAB_ID, createTab(app), {
    icon: DoorClosed,
    titleKey: "tab.title",
    singleton: true,
    hostless: true,
  });
  app.registerDashboardCard({
    id: "overview",
    titleKey: "dashboard.title",
    component: createDashboardCard(app, TAB_ID),
    defaultPanel: "main",
    defaultSize: { w: 6, h: 4 },
    frame: "framed",
  });

  // Every row of the host list shares one fetch of the numbers.
  const badges = createBadgeCache(app);
  app.registerHostBadge({
    id: "attempts",
    when: (host) => badges.watched(String(host.id)) !== false,
    useValue: useHostBadge(badges),
    order: 50,
  });
  app.registerHostContextMenuItem({
    id: "show-attacks",
    titleKey: "menu.showAttacks",
    icon: Radar,
    when: (host) => badges.watched(String(host.id)) !== false,
    run: (host, shell) => {
      const focus = { hostId: Number(host.id), at: Date.now() };
      // An open tab hears this even when the shell only brings it forward.
      try {
        localStorage.setItem(FOCUS_KEY, JSON.stringify(focus));
      } catch {
        // Storage can be off in a frame; the tab data still carries it.
      }
      shell.openTab(null, TAB_ID, { data: focus });
    },
  });

  // Right after installing, admins get one step that turns the plugin on for
  // their hosts with the same options. It can run again from the tab.
  app.registerOnboardingStep({
    id: "setup",
    version: 1,
    titleKey: "setup.step.title",
    descriptionKey: "setup.step.description",
    icon: DoorClosed,
    component: createOnboardingStep(app),
    audience: "admin",
    permission: "view",
    section: "setup",
  });
}
