# AGENTS.md

This repo is a [Termix](https://github.com/Termix-SSH/Termix) plugin. These notes are for AI coding tools.

## Read first

Before changing anything, read `node_modules/@termix-ssh/plugin-sdk/PLUGIN-GUIDE.md`. It covers the
manifest, backend, database, frontend, UI, testing, releasing and submitting to the community registry,
and it matches the SDK version installed here. If it is missing, run `npm install`. If it is still missing,
the SDK is older than 1.0.6: run `npm install -D @termix-ssh/plugin-sdk@latest` or read
https://docs.termix.site/develop instead.

If the guide and the SDK's TypeScript types disagree, the types are right.

## Commands

```bash
npm run build        # bundle into dist/
npm test             # run the tests
npm run typecheck    # type check
npm run validate     # check manifest.json, migrations, changelog and docs
npm run migrations   # write migrations after changing src/backend/tables.ts
npm run pack         # write <id>-<version>.tmxplug
npm run format       # format with Prettier
```

`npx termix-plugin dev --server <url> --key <tmx_...>` installs the plugin on a Termix server with
developer mode on and reinstalls it on every save. Don't start it unless the user asks.

## The plugin process

The backend runs in its own Node process (plugin API 2). It reaches Termix only through `ctx`, can read only
its own folder and opens no sockets or child processes unless a capability grants it. List every
`ctx.schedule.every` id, `ctx.events.on` topic and `ctx.registry.provide` key in the manifest's `sandbox`
block, await `services.get` and `registry.consume`, and pass only plain data to `ctx`. The tests run with
`createMockCtx({ sandbox: true })`, which applies the same rules. The guide's "The plugin process" section
has the details.

The frontend runs in a sandboxed frame that reaches only its own routes. `tests/frontend/frame.test.ts`
(`checkFrameApp`) and `frame-views.test.ts` (`checkFrameViews`) fail when the plugin registers or reads
something a frame can't. Keep both; the guide's "Frames" section has the rules.

## Actions

Declare what the plugin can do in `contributes.operations` and register each handler with `ctx.operations.register` (see `src/backend/operations.ts`). Every surface then finds it on its own: Operations Center, Automations, the CLI, the phone app and the command palette. Read the Operations section of PLUGIN-GUIDE.md before adding one.

## Layouts and themes

A plugin can also be a layout (`contributes.layouts`, capability `ui:layout`, `app.registerLayout` in the
frontend, shell state from `useShell()`) or add themes (`contributes.themes`, capability `ui:theme`, one CSS
file per theme scoped under `.<id>`). A theme only plugin has no `src/`: just `manifest.json`, `themes/*.css`,
`locales/` and a test that runs `validateThemeCss()`. The guide's "Layouts and themes" section has the rules.

## Done means

- `npm test`, `npm run typecheck`, `npm run validate`, `npm run build` and `npm run format:check` pass
- `npx termix-plugin migrations --check` passes
- New UI text is in `locales/en.json`, new routes have an `@openapi` block and a test
- New routes and sockets have an entry in `authz.json` (the guide's "Authorization table" section)
- `docs/` and the section below still match what the plugin does
- User facing changes are in `CHANGELOG.md` under the version they ship in

## About this plugin

- What it does: reads failed logins (SSH, mail servers, web apps), web scans (4xx in access logs), firewall
  drops and user defined sources on hosts that turn it on, places each address in a country offline and draws
  them on a globe or flat map. People with `doorman.ban` can block an address on a host they can edit.
- Collection: `src/backend/collector.ts` runs every minute (`sandbox.schedules` "collect"), finds hosts with
  `enableDoorman` through `ctx.settings.listHostValues` and collects the ones whose interval is up as the
  host's owner (`ctx.asUser`, hence `users:impersonate`). `collectScript` in `src/backend/scripts.ts` finds the
  sources on the host (journal, log files, Docker containers by image, systemd units, custom sources) and
  prints each as an `AG:SRC <tag> <via> <label>` section; `parseCollectOutput` in `src/backend/parse.ts` reads
  them. Journal and Docker lines are read by time: each event belongs to the round from the last round's host
  clock (`cursor`, in ctx.kv) up to the second the host's clock showed when this round started. Log files are
  read by position: `AG:FILE <inode> <offset> <path>` lines are kept in the runtime and passed back next round.
- The service rules (`MAIL_RULES`, `APP_RULES`) follow the patterns the services document for fail2ban. Add a
  service with a rule, a sample line in `tests/backend/parse.test.ts`, its image or unit in `scripts.ts` and a
  line in the docs.
- One SSH connection (sshd pid + address) counts once, or once per wrong password. Accepted logins are kept as
  kind `login` and never counted as attacks.
- GeoIP: `data/geoip.bin` (see `scripts/build-geoip.mjs`) is copied into `dist/` by the build script and read
  with `node:fs`, which needs `files:own`. Private ranges are dropped when the table is built, and only public
  addresses are looked up. No network calls at run time.
- Blocking: `banScript` refuses the address Termix connects from (SSH_CONNECTION, read from the parent process
  under sudo), uses ufw when it is active, else iptables INPUT, plus DOCKER-USER so Docker published ports are
  covered. The backend also refuses private addresses, the allow list, the caller's own address and the host's
  own addresses. Routes go through `ctx.operations.run` so blocks land in the operations history.
- Watching who may get in: the collect script prints `AG:USERS`, `AG:SUDO`, `AG:UID0`, `AG:KEYSCAN` and one `AG:KEY
<user> <cksum> <comment>` per authorized_keys line (other users' keys and `AG:SUDOERS` only as root).
  `diffWatch` in `src/backend/watch.ts` compares a reading with the last one; the first reading only learns, and keys
  are compared only for accounts both readings could see. Changes are kept in the runtime and alert through `warn`.
- fail2ban and CrowdSec: `AG:F2BJAIL`/`AG:F2BIP` and `AG:CS`/`AG:CSD` (`cscli decisions list -o raw`, on the host or
  via `docker exec`) land in the runtime's `external`; lifting one runs `unbanExternalScript` as the
  `doorman.unban-external` operation.
- Country rules: `src/backend/geoblock.ts` turns countries into CIDRs from the GeoIP table (`GeoIp.networks`) and
  ships them gzipped and base64 encoded as `g4|g6|a4|a6 <cidr>` lines. On the host the script prefers nftables
  (its own table `inet doorman`, replaced in one `nft -f` transaction: interval sets plus an input chain,
  and forward when blocking), falls back to ipset and iptables (sets swapped in whole, one DROP rule per family at
  the top of INPUT, plus DOCKER-USER when blocking), and with neither installs nftables when the request says
  `install`, else prints `AG:GEONEED <package manager>` (answered with 409). The collect script reports the tools
  as `AG:FWTOOLS`. The allow sets (local networks, Termix's address, the caller, the host, the allow list) always
  win. The rule lives in ctx.kv as `geo:<hostId>` with the backend that holds it and is checked after each
  reading (hourly, or when the boot id changed). Routes go through the `block-countries` and
  `unblock-countries` operations.
- Warnings go through `warn` in the collector, which checks quiet times (`src/backend/mutes.ts`, ctx.kv `mutes`).
- Tarpits: endlessh lines (`AG:SRC trap ...`) give `tarpit` events on ACCEPT; CLOSE lines add up the time in the
  runtime's `trap`. Records (`/records`) add up the runtime's `total` per host.
- Exposure, sessions and updates: the collect script prints `AG:PORTS ss|proc|none`, `AG:LISTEN <proto> <addr:port>
<process>` (or `AG:PTCP <hex>` from `/proc/net/tcp`), `AG:FW ufw=.. firewalld=..`, `AG:DOCKERPS` plus one `AG:DPORT
<container>|<ports>` per container, `AG:DOCKERUSER <n>` (root only, Doorman's own rules left out), `AG:WHO` plus
  `AG:SESS <who line>`, and `AG:UPD <manager> <all> <security|-> <auto|-> <reboot|-> <lists|->` only when the round
  passes `updates` (every `UPDATES_MS`, or `full` from Check now). `buildExposure` in `src/backend/exposure.ts`
  rates ports with `PORT_RISKS` and marks Docker ports past an active firewall (`bypass`, not for web and mail
  ports); `portAlerts` in the collector warns once per new risky key in `portsSeen`.
- Scanners: `src/backend/noise.ts` knows research scanners by AS number (`SCANNER_ASNS`) plus the `scannerList`
  setting (AS numbers and networks). Routes take `noise=hide` and pass the scanner addresses of the range as
  `exclude` to the store, which adds `notInArray` (at most `MAX_EXCLUDE`). Every attacker row carries `scanner`.
- Targeted: `serviceGroups` in `src/shared/types.ts` maps kinds to ssh, web, mail, app and custom. `/targeted` finds
  candidates with one SQL `count(distinct case ...)`, `targetAlerts` in the collector checks the last day per host.
- Honeypot: Cowrie sections are `AG:SRC pot file|docker cowrie`; `parsePotLine` reads both the JSON log and the
  text log. A login is kind `honeypot` with `user\tpassword` as detail (`detailText` shows it as `user / password`),
  a typed command is kind `command`, which like `login` is no attempt (left out of `ATTACK_KINDS`). A JSON log on
  the host wins over a cowrie container (`ag_pot`). `TRAP_KINDS` are left out of the automatic block rule.
- The year: `src/backend/calendar.ts` keeps attempts per UTC day per host in ctx.kv `days:<hostId>` (400 days),
  started from the events the first time, before the reading is stored.
- Frontend: `src/frontend/globe.ts` draws on a 2D canvas with d3-geo, as a globe (orthographic) or a flat map
  (Natural Earth), from world-atlas 110m plus the 50m shapes of small countries in `src/frontend/map-data.ts`
  (generated by `scripts/build-map-data.mjs`). Countries get one of six color classes on a log scale from a
  thousandth of the top country to the top; light and dark themes use different ramps (`isDark` paints the
  background color to measure it). Colors come from theme probes in `GlobeView.tsx`, or from `THEME_COLORS` for the globe's own looks; arcs follow
  `ARC_STYLES`. View and rotation choices
  live in the frame's localStorage. jsdom has no canvas, so the renderer must cope with a null context.
- Tests: `tests/backend/scripts.test.ts` runs the shell scripts under `/bin/sh` with fake ufw, iptables,
  journalctl and docker commands.
