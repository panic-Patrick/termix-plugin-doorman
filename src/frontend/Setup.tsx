/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { Globe } from "lucide-react";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ComponentType,
} from "react";
import * as frontend from "@termix-ssh/plugin-sdk/frontend";
import {
  useToast,
  useTranslation,
  type OnboardingStepProps,
  type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  Button,
  Checkbox,
  EmptyState,
  LoadingState,
  NoticePanel,
  NumberField,
  SwitchRow,
  TextAreaField,
} from "@termix-ssh/plugin-sdk/ui";
import type {
  SetupGlobal,
  SetupOptions,
  SetupRequest,
  SetupResult,
  SetupState,
} from "../shared/types";
import { errorText } from "./format";

/** What the person picked, before it is saved. */
export interface SetupDraft {
  hostIds: number[];
  options: SetupOptions;
  global: SetupGlobal | null;
  /** Adds the caller's own address to the never block list on save. */
  addMe: boolean;
}

/** Hosts already watched stay picked; on a first setup every host is. */
export function initialDraft(state: SetupState): SetupDraft {
  const watched = state.hosts.filter((h) => h.enabled).map((h) => h.id);
  return {
    hostIds: watched.length ? watched : state.hosts.map((h) => h.id),
    options: { ...state.options },
    global: state.global ? { ...state.global } : null,
    addMe: Boolean(
      state.global &&
      state.yourIp &&
      !state.global.allowlist.includes(state.yourIp),
    ),
  };
}

export function setupRequest(
  state: SetupState,
  draft: SetupDraft,
): SetupRequest {
  const request: SetupRequest = {
    hostIds: draft.hostIds,
    options: draft.options,
  };
  if (draft.global) {
    let allowlist = draft.global.allowlist;
    if (draft.addMe && state.yourIp && !allowlist.includes(state.yourIp)) {
      allowlist = allowlist.trim()
        ? `${allowlist.trimEnd()}\n${state.yourIp}`
        : state.yourIp;
    }
    request.global = { ...draft.global, allowlist };
  }
  return request;
}

/** Loads the setup and saves it, for the onboarding step and the tab. */
export function useSetup(app: TermixApp) {
  const [state, setState] = useState<SetupState | null>(null);
  const [draft, setDraftState] = useState<SetupDraft | null>(null);
  const [failed, setFailed] = useState(false);
  const [saving, setSaving] = useState(false);
  const changed = useRef(false);
  // The onboarding stage calls save from its own Next button, after any
  // number of renders: it has to see the latest picks.
  const latest = useRef<{ state: SetupState; draft: SetupDraft } | null>(null);
  if (state && draft) latest.current = { state, draft };

  useEffect(() => {
    let live = true;
    app.api
      .get<SetupState>("/setup")
      .then(({ data }) => {
        if (!live) return;
        setState(data);
        setDraftState(initialDraft(data));
      })
      .catch(() => {
        if (live) setFailed(true);
      });
    return () => {
      live = false;
    };
  }, []);

  const setDraft = useCallback((next: SetupDraft) => {
    changed.current = true;
    setDraftState(next);
  }, []);

  /**
   * Whether Next should save: always on a first setup, otherwise only when
   * something was changed, so a rerun does not flatten settings someone made
   * per host.
   */
  const shouldSave = useCallback(() => {
    const now = latest.current;
    if (!now || !now.state.hosts.length) return false;
    return changed.current || !now.state.hosts.some((h) => h.enabled);
  }, []);

  const save = useCallback(async (): Promise<SetupResult | null> => {
    const now = latest.current;
    if (!now) return null;
    setSaving(true);
    try {
      const { data } = await app.api.post<SetupResult>(
        "/setup",
        setupRequest(now.state, now.draft),
      );
      changed.current = false;
      return data;
    } finally {
      setSaving(false);
    }
  }, []);

  return { state, draft, setDraft, failed, saving, save, shouldSave };
}

function SectionTitle({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col gap-0.5">
      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
        {title}
      </h3>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

/** The setup form: hosts, what they read, and the install-wide settings. */
export function SetupFields({
  state,
  draft,
  onChange,
}: {
  state: SetupState;
  draft: SetupDraft;
  onChange: (next: SetupDraft) => void;
}) {
  const { t } = useTranslation();
  const picked = new Set(draft.hostIds);
  const pick = (id: number, on: boolean) =>
    onChange({
      ...draft,
      hostIds: on
        ? [...draft.hostIds.filter((x) => x !== id), id]
        : draft.hostIds.filter((x) => x !== id),
    });
  const option = <K extends keyof SetupOptions>(
    key: K,
    value: SetupOptions[K],
  ) => onChange({ ...draft, options: { ...draft.options, [key]: value } });
  const global = <K extends keyof SetupGlobal>(key: K, value: SetupGlobal[K]) =>
    draft.global &&
    onChange({ ...draft, global: { ...draft.global, [key]: value } });

  const switches: Array<[keyof SetupOptions, string]> = [
    ["readWeb", "settings.host.readWeb.label"],
    ["readMail", "settings.host.readMail.label"],
    ["readApps", "settings.host.readApps.label"],
    ["readFirewall", "settings.host.readFirewall.label"],
  ];

  return (
    <div className="flex flex-col gap-6 text-sm">
      <section className="flex flex-col gap-2">
        <div className="flex items-end justify-between gap-2">
          <SectionTitle title={t("setup.hosts.title")} />
          <div className="flex items-center gap-1">
            <span className="mr-1 text-xs tabular-nums text-muted-foreground">
              {t("setup.hosts.count", {
                count: picked.size,
                total: state.hosts.length,
              })}
            </span>
            <Button
              size="xs"
              variant="ghost"
              onClick={() =>
                onChange({ ...draft, hostIds: state.hosts.map((h) => h.id) })
              }
            >
              {t("setup.hosts.all")}
            </Button>
            <Button
              size="xs"
              variant="ghost"
              onClick={() => onChange({ ...draft, hostIds: [] })}
            >
              {t("setup.hosts.none")}
            </Button>
          </div>
        </div>
        <ul className="max-h-64 divide-y divide-border overflow-y-auto border border-border">
          {state.hosts.map((h) => (
            <li key={h.id}>
              <label className="flex cursor-pointer items-center gap-3 px-3 py-2 hover:bg-muted/40">
                <Checkbox
                  checked={picked.has(h.id)}
                  onCheckedChange={(value) => pick(h.id, value === true)}
                />
                <span className="min-w-0 flex-1 truncate">{h.name}</span>
                {h.enabled && (
                  <span className="shrink-0 text-[11px] text-muted-foreground">
                    {t("setup.hosts.watched")}
                  </span>
                )}
                <span className="max-w-[45%] shrink truncate font-mono text-xs text-muted-foreground">
                  {h.address}
                </span>
              </label>
            </li>
          ))}
        </ul>
      </section>

      <section className="flex flex-col gap-3">
        <SectionTitle
          title={t("setup.options.title")}
          hint={t("setup.options.hint")}
        />
        <SwitchRow
          label={t("settings.host.useSudo.label")}
          description={t("setup.options.sudo")}
          checked={draft.options.useSudo}
          onChange={(v) => option("useSudo", v)}
        />
        {switches.map(([key, label]) => (
          <SwitchRow
            key={key}
            label={t(label)}
            checked={draft.options[key] as boolean}
            onChange={(v) => option(key, v as never)}
          />
        ))}
        <NumberField
          label={t("settings.host.intervalMinutes.label")}
          value={draft.options.intervalMinutes}
          min={1}
          max={60}
          onChange={(v) =>
            option(
              "intervalMinutes",
              Math.min(60, Math.max(1, Math.round(v) || 1)),
            )
          }
        />
      </section>

      {draft.global && (
        <section className="flex flex-col gap-3">
          <SectionTitle
            title={t("setup.global.title")}
            hint={t("setup.global.hint")}
          />
          <SwitchRow
            label={t("settings.admin.autoBlock.label")}
            description={t("setup.global.autoBlock")}
            checked={draft.global.autoBlock}
            onChange={(v) => global("autoBlock", v)}
          />
          <TextAreaField
            label={t("settings.admin.allowlist.label")}
            value={draft.global.allowlist}
            onChange={(v) => global("allowlist", v)}
            rows={3}
            mono
            placeholder={t("settings.admin.allowlist.placeholder")}
            hint={t("settings.admin.allowlist.description")}
          />
          {state.yourIp && !draft.global.allowlist.includes(state.yourIp) && (
            <label className="flex cursor-pointer items-center gap-3 text-sm">
              <Checkbox
                checked={draft.addMe}
                onCheckedChange={(value) =>
                  onChange({ ...draft, addMe: value === true })
                }
              />
              <span>{t("setup.global.addMe", { ip: state.yourIp })}</span>
            </label>
          )}
          <div className="grid gap-3 sm:grid-cols-2">
            <NumberField
              label={t("settings.admin.spikeThreshold.label")}
              value={draft.global.spikeThreshold}
              min={0}
              max={1_000_000}
              hint={t("setup.global.spikeHint")}
              onChange={(v) =>
                global(
                  "spikeThreshold",
                  Math.min(1_000_000, Math.max(0, Math.round(v) || 0)),
                )
              }
            />
            <NumberField
              label={t("settings.admin.retentionDays.label")}
              value={draft.global.retentionDays}
              min={1}
              max={365}
              onChange={(v) =>
                global(
                  "retentionDays",
                  Math.min(365, Math.max(1, Math.round(v) || 1)),
                )
              }
            />
          </div>
        </section>
      )}
    </div>
  );
}

/** Asks Termix to scroll the view at its full height, where it can. */
function useFullHeight(): void {
  const hook = (frontend as { useShellScroll?: (on: boolean) => void })
    .useShellScroll;
  (hook ?? (() => undefined))(true);
}

/** Starts the first read now instead of at the next round. */
function readNow(app: TermixApp): void {
  void app.api.post("/collect", {}).catch(() => undefined);
}

/**
 * The step Termix shows admins right after installing the plugin (and new
 * users in their first run): pick the hosts, set what they read, done.
 */
export function createOnboardingStep(
  app: TermixApp,
): ComponentType<OnboardingStepProps> {
  return function DoormanSetupStep({ setBeforeNext, setCanContinue }) {
    useFullHeight();
    const { t } = useTranslation();
    const toast = useToast();
    const setup = useSetup(app);
    const { state, draft, setDraft, failed, save, shouldSave } = setup;

    useEffect(() => {
      setCanContinue(true);
      if (!state || !state.hosts.length) {
        setBeforeNext(null);
        return;
      }
      setBeforeNext(async () => {
        if (!shouldSave()) return true;
        try {
          const result = await save();
          if (result?.enabled.length) {
            readNow(app);
            toast.success(t("setup.saved", { count: result.enabled.length }));
          }
          return true;
        } catch (error) {
          toast.error(t("setup.failed", { error: errorText(error) }));
          return false;
        }
      });
      return () => setBeforeNext(null);
    }, [state]);

    if (failed)
      return <NoticePanel tone="destructive" title={t("setup.loadFailed")} />;
    if (!state || !draft) return <LoadingState />;
    if (!state.hosts.length) {
      return (
        <p className="text-sm text-muted-foreground">{t("setup.noHosts")}</p>
      );
    }
    return <SetupFields state={state} draft={draft} onChange={setDraft} />;
  };
}

/** The same setup inside the tab, with its own save button. */
export function SetupView({
  app,
  onCancel,
  onSaved,
}: {
  app: TermixApp;
  onCancel?: () => void;
  onSaved: (result: SetupResult) => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const { state, draft, setDraft, failed, saving, save } = useSetup(app);

  if (failed) {
    return <NoticePanel tone="destructive" title={t("setup.loadFailed")} />;
  }
  if (!state || !draft) return <LoadingState />;
  if (!state.hosts.length) {
    return (
      <EmptyState
        icon={Globe}
        title={t("tab.empty.title")}
        hint={t("setup.noHosts")}
      />
    );
  }

  const submit = async () => {
    try {
      const result = await save();
      if (!result) return;
      toast.success(t("setup.saved", { count: result.enabled.length }));
      onSaved(result);
    } catch (error) {
      toast.error(t("setup.failed", { error: errorText(error) }));
    }
  };

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-5 px-4 py-5">
        <div className="flex flex-col gap-1">
          <h2 className="text-base font-semibold">{t("setup.title")}</h2>
          <p className="text-xs text-muted-foreground">
            {t("setup.description")}
          </p>
        </div>
        <SetupFields state={state} draft={draft} onChange={setDraft} />
        <div className="flex justify-end gap-2 border-t border-border pt-4">
          {onCancel && (
            <Button variant="outline" size="sm" onClick={onCancel}>
              {t("setup.cancel")}
            </Button>
          )}
          <Button size="sm" disabled={saving} onClick={() => void submit()}>
            {saving ? t("setup.saving") : t("setup.save")}
          </Button>
        </div>
      </div>
    </div>
  );
}
