/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { gzipSync } from "node:zlib";
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { HostScriptError } from "@termix-ssh/plugin-sdk/host-scripts";
import { runAsRoot, type BanDeps } from "./ban.js";
import type { HostRuntime } from "./collector.js";
import { parseCidrList, parseIp, cidrText } from "./ip.js";
import { isMuted } from "./mutes.js";
import { SSH_CONNECTION_SNIPPET } from "./scripts.js";
import type { GeoBlock, GeoMode } from "../shared/types.js";

/** At most this many countries in one rule. */
export const MAX_GEO_COUNTRIES = 60;
/** At most this many networks per address family on a host. */
export const MAX_GEO_ENTRIES = 400_000;
/** Checked this often, and after every restart. */
export const GEO_CHECK_MS = 3_600_000;

/** Addresses that are never country-blocked: local networks and loopback. */
export const PRIVATE_NETS = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
];

const SETS = [
  "doorman-geo4",
  "doorman-geo6",
  "doorman-allow4",
  "doorman-allow6",
] as const;
const COMMENT = "doorman-geo";
const NFT_TABLE = "doorman";

const key = (hostId: number) => `geo:${hostId}`;

export async function readGeo(
  ctx: PluginContext,
  hostId: number,
): Promise<GeoBlock | null> {
  const raw = await ctx.kv.get(key(hostId));
  return raw && typeof raw === "object" ? (raw as GeoBlock) : null;
}

async function saveGeo(ctx: PluginContext, hostId: number, g: GeoBlock | null) {
  if (g) await ctx.kv.set(key(hostId), g);
  else await ctx.kv.delete(key(hostId));
}

/** The networks of some countries, from the offline table. */
export function countryNetworks(
  deps: Pick<BanDeps, "geo">,
  countries: string[],
): { v4: string[]; v6: string[] } {
  const v4: string[] = [];
  const v6: string[] = [];
  for (const cc of countries) {
    const n = deps.geo?.networks(cc);
    if (!n) continue;
    v4.push(...n.v4);
    v6.push(...n.v6);
  }
  return { v4, v6 };
}

/**
 * The networks as "g4|g6|a4|a6 <cidr>" lines, grouped by set, gzipped and
 * base64 encoded. The host turns them into nft or ipset input.
 */
export function setData(
  nets: { v4: string[]; v6: string[] },
  allow: { v4: string[]; v6: string[] },
): string {
  const lines = [
    ...nets.v4.map((n) => `g4 ${n}`),
    ...nets.v6.map((n) => `g6 ${n}`),
    ...allow.v4.map((n) => `a4 ${n}`),
    ...allow.v6.map((n) => `a6 ${n}`),
  ];
  return gzipSync(Buffer.from(`${lines.join("\n")}\n`)).toString("base64");
}

/** Which tool sets the rule: nftables where it is there, else ipset. */
export type GeoBackend = "nftables" | "ipset";

/** The iptables rule for a mode, without the chain. */
function ruleArgs(mode: GeoMode, port: number | null, family: 4 | 6): string {
  const match =
    mode === "block"
      ? `-m set --match-set doorman-geo${family} src`
      : `-p tcp --dport ${port} -m set ! --match-set doorman-geo${family} src`;
  return `${match} -m set ! --match-set doorman-allow${family} src -m comment --comment ${COMMENT} -j DROP`;
}

/** The nftables chains: allowed addresses pass, then the countries. */
function nftChains(mode: GeoMode, port: number | null): string {
  const pass = `ip saddr @allow4 return
    ip6 saddr @allow6 return`;
  const body =
    mode === "block"
      ? `${pass}
    ip saddr @geo4 drop
    ip6 saddr @geo6 drop`
      : `tcp dport != ${port} return
    ${pass}
    ip saddr @geo4 return
    ip6 saddr @geo6 return
    drop`;
  const chain = (hook: string) => `  chain ${hook} {
    type filter hook ${hook} priority -10; policy accept;
    ${body}
  }`;
  // Blocking covers forwarded packets too: ports Docker publishes.
  return mode === "block"
    ? `${chain("input")}\n${chain("forward")}`
    : chain("input");
}

const REMOVE_RULES = `for T in iptables ip6tables; do
  command -v "$T" >/dev/null 2>&1 || continue
  for chain in INPUT DOCKER-USER; do
    "$T" -S "$chain" 2>/dev/null | grep -- '--comment ${COMMENT}' | sed 's/^-A /-D /' | while read -r rule; do
      eval "$T $rule" 2>/dev/null || true
    done
  done
done`;

const REMOVE_IPSETS = `if command -v ipset >/dev/null 2>&1; then
  for s in ${SETS.join(" ")} ${SETS.map((s) => `${s}-new`).join(" ")}; do ipset destroy "$s" 2>/dev/null || true; done
fi`;

const REMOVE_NFT = `command -v nft >/dev/null 2>&1 && nft delete table inet ${NFT_TABLE} 2>/dev/null || true`;

/** Installs nftables with the host's package manager. */
const INSTALL_NFT = `case "$(ag_pm)" in
  apt-get) { DEBIAN_FRONTEND=noninteractive apt-get install -y -q nftables || { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q nftables; }; } >/dev/null 2>&1 ;;
  dnf) dnf install -y nftables >/dev/null 2>&1 ;;
  yum) yum install -y nftables >/dev/null 2>&1 ;;
  zypper) zypper --non-interactive install nftables >/dev/null 2>&1 ;;
  apk) apk add --no-cache nftables >/dev/null 2>&1 ;;
  pacman) pacman -S --noconfirm --needed nftables >/dev/null 2>&1 ;;
esac`;

/** Finds the tools: prints nothing, sets $ag_fw to nftables, ipset or "". */
const FIND_TOOLS = `ag_have() { command -v "$1" >/dev/null 2>&1; }
ag_pm() { for pm in apt-get dnf yum zypper apk pacman; do ag_have "$pm" && { echo "$pm"; return; }; done; }
ag_fw=""
if ag_have nft && nft list tables >/dev/null 2>&1; then ag_fw=nftables
elif ag_have ipset && ag_have iptables; then ag_fw=ipset
fi`;

/**
 * Sets the country rule. With nftables (there on most current systems) it
 * replaces the table doorman in one transaction: interval sets for the
 * countries and the allowed addresses, and a chain at the input hook (plus
 * forward when blocking, for Docker ports). Without nftables it uses ipset
 * and iptables: the sets are swapped in whole, one DROP rule per family at
 * the top of INPUT, plus DOCKER-USER when blocking. With neither, it
 * installs nftables when asked to, else prints AG:GEONEED and the package
 * manager. The allowed addresses (local networks, the address Termix
 * connects from, the allow list) always win. Prints AG:GEO and what it used.
 */
export function geoApplyScript(
  mode: GeoMode,
  port: number | null,
  data: string,
  install = false,
): string {
  if (mode === "allow" && !(port && port >= 1 && port <= 65535))
    throw new Error("A port is needed");
  const r4 = ruleArgs(mode, port, 4);
  const r6 = ruleArgs(mode, port, 6);
  return `${SSH_CONNECTION_SNIPPET}
${FIND_TOOLS}
if [ -z "$ag_fw" ] && [ ${install ? 1 : 0} = 1 ]; then
${INSTALL_NFT}
  ag_have nft && nft list tables >/dev/null 2>&1 && ag_fw=nftables
fi
if [ -z "$ag_fw" ]; then
  echo "AG:GEONEED $(ag_pm)"
  exit 0
fi
for c in base64 gzip awk mktemp; do
  ag_have "$c" || { echo "SCRIPT_ERR: $c is missing on this host"; exit 1; }
done
ag_tmp=$(mktemp) || { echo "SCRIPT_ERR: no temporary file"; exit 1; }
trap 'rm -f "$ag_tmp" "$ag_tmp.in"' EXIT
base64 -d <<'AGGEODATA' | gzip -dc > "$ag_tmp" || { echo "SCRIPT_ERR: the networks did not arrive whole"; exit 1; }
${data.replace(/(.{76})/g, "$1\n")}
AGGEODATA
# The address this very session comes from, whatever it is right now.
set -- $ag_ssh
case "\${1:-}" in
  *:*) echo "a6 $1" >> "$ag_tmp" ;;
  ?*) echo "a4 $1" >> "$ag_tmp" ;;
esac
if [ "$ag_fw" = nftables ]; then
  {
    echo "table inet ${NFT_TABLE}"
    echo "delete table inet ${NFT_TABLE}"
    cat <<'AGNFT'
table inet ${NFT_TABLE} {
  set geo4 { type ipv4_addr; flags interval; auto-merge; }
  set geo6 { type ipv6_addr; flags interval; auto-merge; }
  set allow4 { type ipv4_addr; flags interval; auto-merge; }
  set allow6 { type ipv6_addr; flags interval; auto-merge; }
${nftChains(mode, port)}
}
AGNFT
    awk 'function flush() { if (n) printf "add element inet ${NFT_TABLE} %s { %s }\\n", cur, buf; n = 0; buf = "" }
      { set = ($1 == "g4") ? "geo4" : ($1 == "g6") ? "geo6" : ($1 == "a4") ? "allow4" : "allow6"
        if (set != cur || n >= 2000) { flush(); cur = set }
        buf = n ? buf ", " $2 : $2; n++ }
      END { flush() }' "$ag_tmp"
  } > "$ag_tmp.in"
  nft -f "$ag_tmp.in" || { echo "SCRIPT_ERR: nftables did not take the rule"; exit 1; }
  # A rule set with ipset before is taken away.
  ${REMOVE_RULES.replace(/\n/g, "\n  ")}
  ${REMOVE_IPSETS.replace(/\n/g, "\n  ")}
  echo "AG:GEO nftables"
  exit 0
fi
for s in doorman-geo4-new doorman-allow4-new; do ipset create "$s" hash:net family inet maxelem 1048576 -exist && ipset flush "$s"; done
for s in doorman-geo6-new doorman-allow6-new; do ipset create "$s" hash:net family inet6 maxelem 1048576 -exist && ipset flush "$s"; done
sed -e 's/^g4 /add doorman-geo4-new /' -e 's/^g6 /add doorman-geo6-new /' -e 's/^a4 /add doorman-allow4-new /' -e 's/^a6 /add doorman-allow6-new /' "$ag_tmp" | ipset restore -exist \\
  || { echo "SCRIPT_ERR: ipset did not take the networks"; exit 1; }
for s in doorman-geo4 doorman-allow4; do ipset create "$s" hash:net family inet maxelem 1048576 -exist; ipset swap "$s-new" "$s"; ipset destroy "$s-new"; done
for s in doorman-geo6 doorman-allow6; do ipset create "$s" hash:net family inet6 maxelem 1048576 -exist; ipset swap "$s-new" "$s"; ipset destroy "$s-new"; done
${REMOVE_RULES}
${REMOVE_NFT}
iptables -I INPUT 1 ${r4} || { echo "SCRIPT_ERR: iptables refused the rule"; exit 1; }
done="ipset"
if command -v ip6tables >/dev/null 2>&1 && ip6tables -I INPUT 1 ${r6} 2>/dev/null; then done="$done+v6"; fi
${
  mode === "block"
    ? `if iptables -n -L DOCKER-USER >/dev/null 2>&1; then
  iptables -I DOCKER-USER 1 ${r4} && done="$done+docker"
  ip6tables -n -L DOCKER-USER >/dev/null 2>&1 && ip6tables -I DOCKER-USER 1 ${r6} 2>/dev/null
fi`
    : ""
}
echo "AG:GEO $done"
`;
}

/** Takes the country rule away, whichever tool set it. */
export function geoRemoveScript(): string {
  return `${REMOVE_NFT}
${REMOVE_RULES}
${REMOVE_IPSETS}
echo "AG:GEO removed"
`;
}

/** Whether the rule is still in place. Prints AG:GEOCHECK ok|missing. */
export function geoCheckScript(
  mode: GeoMode,
  port: number | null,
  backend: GeoBackend = "ipset",
): string {
  if (backend === "nftables")
    return `if command -v nft >/dev/null 2>&1 && nft list chain inet ${NFT_TABLE} input >/dev/null 2>&1; then echo "AG:GEOCHECK ok"; else echo "AG:GEOCHECK missing"; fi
`;
  return `ok=1
command -v ipset >/dev/null 2>&1 || ok=""
for s in doorman-geo4 doorman-allow4; do ipset list "$s" -t >/dev/null 2>&1 || ok=""; done
iptables -C INPUT ${ruleArgs(mode, port, 4)} 2>/dev/null || ok=""
if [ -n "$ok" ]; then echo "AG:GEOCHECK ok"; else echo "AG:GEOCHECK missing"; fi
`;
}

/** What the allow set holds: local networks, Termix, the caller, the allow list, the host. */
export function allowNets(
  state: Pick<HostRuntime, "sshClient" | "addresses">,
  allowlist: unknown,
  keep: string[],
): { v4: string[]; v6: string[] } {
  const v4: string[] = [];
  const v6: string[] = [];
  const add = (text: string) => {
    if (text.includes(":")) v6.push(text);
    else v4.push(text);
  };
  PRIVATE_NETS.forEach(add);
  for (const raw of [state.sshClient, ...state.addresses, ...keep]) {
    const ip = parseIp(raw ?? "");
    if (ip) add(ip.text);
  }
  for (const c of parseCidrList(allowlist)) add(cidrText(c));
  return { v4: [...new Set(v4)], v6: [...new Set(v6)] };
}

/**
 * Country blocking on the hosts: apply, remove, and a check after each
 * reading that sets it again after a restart or a firewall reload.
 */
export function createGeoBlock(deps: BanDeps) {
  const { ctx, collector } = deps;

  function validate(
    mode: unknown,
    countries: unknown,
    port: unknown,
  ): { mode: GeoMode; countries: string[]; port: number | null } {
    if (mode !== "block" && mode !== "allow")
      throw new HostScriptError("mode must be block or allow", 400);
    const known = new Set(deps.geo?.knownCountries() ?? []);
    const list = Array.isArray(countries)
      ? [...new Set(countries.map((c) => String(c).trim().toUpperCase()))]
      : [];
    if (!list.length)
      throw new HostScriptError("Pick at least one country", 400);
    if (list.length > MAX_GEO_COUNTRIES)
      throw new HostScriptError(`At most ${MAX_GEO_COUNTRIES} countries`, 400);
    const unknown = list.filter((c) => !known.has(c));
    if (unknown.length)
      throw new HostScriptError(
        `Unknown country: ${unknown.slice(0, 5).join(", ")}`,
        400,
      );
    let p: number | null = null;
    if (mode === "allow") {
      p = Number(port);
      if (!Number.isInteger(p) || p < 1 || p > 65535)
        throw new HostScriptError("port must be a port number", 400);
    }
    return { mode, countries: list.sort(), port: p };
  }

  /** Sets the country rule on a host. The caller's addresses stay allowed. */
  async function apply(
    hostId: number,
    input: { mode: unknown; countries: unknown; port?: unknown },
    keep: string[],
    by: string,
    install = false,
  ): Promise<GeoBlock> {
    if (!deps.geo)
      throw new HostScriptError("The country table is missing", 500);
    const v = validate(input.mode, input.countries, input.port);
    const state = await collector.runtime(hostId);
    if (!state.sshClient)
      throw new HostScriptError(
        "Read the host's logs once first, so Doorman knows where Termix connects from and keeps it allowed",
        400,
      );
    const nets = countryNetworks(deps, v.countries);
    if (nets.v4.length > MAX_GEO_ENTRIES || nets.v6.length > MAX_GEO_ENTRIES)
      throw new HostScriptError(
        "These countries hold too many networks for one rule; pick fewer",
        400,
      );
    const keepIps = keep
      .map((k) => parseIp(k)?.text)
      .filter((k): k is string => !!k);
    const allow = allowNets(
      state,
      await ctx.settings.get("allowlist"),
      keepIps,
    );
    const stdout = await runAsRoot(
      deps,
      hostId,
      geoApplyScript(v.mode, v.port, setData(nets, allow), install),
      // Installing nftables can take a while.
      install ? 240_000 : 90_000,
    );
    const need = /^AG:GEONEED ?(\S*)/m.exec(stdout);
    if (need)
      throw new HostScriptError(
        need[1]
          ? `Country blocking needs nftables, which is missing on this host. Let Doorman install it (${need[1]}), or install nftables or ipset yourself.`
          : "Country blocking needs nftables or ipset, and this host has neither and no package manager Doorman knows.",
        409,
      );
    const m = /^AG:GEO (\S+)/m.exec(stdout);
    const now = Date.now();
    const method = m?.[1] ?? "ipset";
    const g: GeoBlock = {
      hostId,
      mode: v.mode,
      countries: v.countries,
      port: v.port,
      keep: keepIps,
      networks: { v4: nets.v4.length, v6: nets.v6.length },
      backend: method === "nftables" ? "nftables" : "ipset",
      method,
      by,
      at: now,
      bootId: state.bootId,
      checkedAt: now,
      check: "ok",
    };
    await saveGeo(ctx, hostId, g);
    return g;
  }

  async function remove(hostId: number): Promise<void> {
    await runAsRoot(deps, hostId, geoRemoveScript());
    await saveGeo(ctx, hostId, null);
  }

  /**
   * After each reading: when the host restarted since the rule was set, or
   * an hour went by, checks it and sets it again if it is gone.
   */
  async function check(hostId: number, state: HostRuntime): Promise<void> {
    const g = await readGeo(ctx, hostId);
    if (!g) return;
    const now = Date.now();
    const restarted = !!state.bootId && !!g.bootId && state.bootId !== g.bootId;
    if (!restarted && now - (g.checkedAt ?? 0) < GEO_CHECK_MS) return;
    let result: GeoBlock["check"] = "ok";
    try {
      const out = await runAsRoot(
        deps,
        hostId,
        geoCheckScript(g.mode, g.port, g.backend ?? "ipset"),
      );
      if (!/AG:GEOCHECK ok/.test(out)) {
        const again = await apply(
          hostId,
          { mode: g.mode, countries: g.countries, port: g.port },
          g.keep,
          g.by,
        );
        Object.assign(g, again);
        result = "restored";
      }
    } catch (error) {
      result = "failed";
      ctx.log.warn?.(
        `Country rule on host ${hostId}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    g.checkedAt = now;
    g.check = result;
    g.bootId = state.bootId;
    await saveGeo(ctx, hostId, g);
    if (result !== "ok" && !(await isMuted(ctx, hostId, now))) {
      const host = await ctx.hosts.get(hostId).catch(() => null);
      const name = host?.name || host?.ip || `#${hostId}`;
      await ctx.notify
        .send({
          title:
            result === "restored"
              ? `Country rule set again on ${name}`
              : `Country rule on ${name} could not be checked`,
          body:
            result === "restored"
              ? `${restarted ? "After a restart of" : "On"} ${name}, the country rule (${g.mode === "block" ? "blocking" : "only allowing"} ${g.countries.join(", ")}) was gone. Doorman set it again.`
              : `Doorman could not check or set again the country rule on ${name}. Check that ipset and iptables work and that Termix can use root or sudo.`,
          severity: result === "restored" ? "info" : "warning",
          category: "doorman.bans",
          link: { tab: "doorman" },
          dedupeKey: `doorman.geo.${hostId}.${result}`,
          context: { hostId, hostName: name },
        })
        .catch(() => undefined);
    }
  }

  return { apply, remove, check, validate };
}

export type GeoBlocker = ReturnType<typeof createGeoBlock>;
