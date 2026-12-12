/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { shellQuote } from "@termix-ssh/plugin-sdk/host-scripts";
import type { CustomSource } from "./parse.js";

/** Most sshd lines one round reads from the journal. */
export const MAX_LINES = 15_000;
/** Most lines one round reads from any other journal query or container. */
export const SECTION_LINES = 5_000;
/** Most bytes one round reads from one log file. */
export const MAX_FILE_BYTES = 512 * 1024;
/** Most log files whose read position is remembered per host. */
export const MAX_FILES = 40;
/** At most this many fail2ban jails are read. */
export const MAX_JAILS = 30;
/** At most this many fail2ban or CrowdSec bans are read per jail or host. */
export const MAX_EXTERNAL_BANS = 2000;

/**
 * Prints SSH_CONNECTION of the session that runs the script. Under sudo the
 * variable is gone, so it is read from the nearest parent process that has
 * it (root can read every process's environment).
 */
export const SSH_CONNECTION_SNIPPET = `ag_ssh="\${SSH_CONNECTION:-}"
if [ -z "$ag_ssh" ]; then
  p=$PPID; i=0
  while [ -z "$ag_ssh" ] && [ "\${p:-1}" -gt 1 ] && [ $i -lt 8 ]; do
    ag_ssh=$(tr '\\0' '\\n' < /proc/$p/environ 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n 1)
    p=$(sed -n 's/^PPid:[[:space:]]*//p' /proc/$p/status 2>/dev/null)
    i=$((i + 1))
  done
fi`;

/** What a web server line must contain to be worth reading: a 4xx status. */
const WEB_GREP = `'" 4[0-9][0-9] |"(DownstreamStatus|status)": ?4[0-9][0-9]'`;
const MAIL_GREP = `'authentication failed|auth failed|authenticator failed'`;
const APP_GREP = `'Username or password is incorrect|Invalid TOTP code|Failed authentication attempt|invalid authentication from|has been denied \\(IP|authentication failure; rhost|Login failed:'`;

/** Images whose containers are read, by what they are. */
const DOCKER_CASES = `      *traefik*|*nginx*|*caddy*|*httpd*|*openresty*) [ -n "$want_web" ] && kind=web ;;
      *vaultwarden*|*bitwarden_rs*|*gitea*|*forgejo*|*home-assistant*|*homeassistant*|*jellyfin*|*nextcloud*) [ -n "$want_apps" ] && kind=app ;;
      *mailserver*|*mailcow*|*postfix*|*dovecot*|*exim*) [ -n "$want_mail" ] && kind=mail ;;
      *endlessh*) kind=trap ;;
      *cowrie*) [ -z "\${ag_pot:-}" ] && kind=pot ;;`;

/** What a Cowrie JSON line must contain: a login attempt or a command. */
const POT_GREP = `'"eventid": ?"cowrie\\.(login\\.(failed|success)|command\\.input)"'`;
/** Where Cowrie keeps its JSON log when it runs on the host (or T-Pot mounts it). */
const POT_FILES =
  "/home/cowrie/cowrie/var/log/cowrie/cowrie.json /opt/cowrie/var/log/cowrie/cowrie.json /srv/cowrie/var/log/cowrie/cowrie.json /var/log/cowrie/cowrie.json /data/cowrie/log/cowrie.json";

export interface CollectOptions {
  /** Journal and Docker logs are read from this time on, in seconds. */
  since: number;
  web: boolean;
  mail: boolean;
  apps: boolean;
  firewall: boolean;
  /** Where each log file was read up to last round, by path. */
  files: Record<string, { ino: string; off: number }>;
  custom: Array<Pick<CustomSource, "type" | "target">>;
  /** Also asks the package manager for waiting updates (slower, so not every round). */
  updates?: boolean;
}

/**
 * Asks the package manager how many updates wait, from its local lists only
 * (nothing is downloaded): apt, dnf or yum, zypper, apk or pacman. Prints
 * `AG:UPD <manager> <all> <security|-> <auto 1|0|-> <reboot 1|0|-> <lists time|->`.
 */
export const UPDATES_SNIPPET = `ag_to() { if command -v timeout >/dev/null 2>&1; then timeout 90 "$@"; else "$@"; fi; }
ag_reboot=-
if [ -e /var/run/reboot-required ]; then ag_reboot=1; elif [ -d /var/lib/dpkg ]; then ag_reboot=0; fi
if command -v apt-get >/dev/null 2>&1; then
  ag_up=$(ag_to env LC_ALL=C apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst ')
  ag_all=$(printf '%s\\n' "$ag_up" | grep -c '^Inst ')
  ag_sec=$(printf '%s\\n' "$ag_up" | grep -ci 'securi')
  ag_auto=0
  if command -v unattended-upgrade >/dev/null 2>&1 || [ -x /usr/bin/unattended-upgrade ]; then
    apt-config dump 2>/dev/null | grep -qE '^APT::Periodic::Unattended-Upgrade "(1|always)";' && ag_auto=1
  fi
  ag_lists=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || stat -c %Y /var/lib/apt/lists 2>/dev/null || echo -)
  echo "AG:UPD apt $ag_all $ag_sec $ag_auto $ag_reboot $ag_lists"
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  ag_pm=dnf; command -v dnf >/dev/null 2>&1 || ag_pm=yum
  ag_all=$(ag_to "$ag_pm" -q -C check-update 2>/dev/null | grep -cE '^[[:alnum:]_.+-]+\\.(x86_64|aarch64|noarch|i686|armv7hl|ppc64le|s390x)[[:space:]]')
  ag_sec=$(ag_to "$ag_pm" -q -C updateinfo list --security 2>/dev/null | grep -ciE '/sec\\.|[[:space:]]security[[:space:]]')
  ag_auto=0
  for u in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron.service; do
    systemctl is-enabled --quiet "$u" 2>/dev/null && ag_auto=1
  done
  if command -v needs-restarting >/dev/null 2>&1; then
    needs-restarting -r >/dev/null 2>&1
    case $? in 1) ag_reboot=1 ;; 0) ag_reboot=0 ;; esac
  fi
  echo "AG:UPD $ag_pm $ag_all $ag_sec $ag_auto $ag_reboot -"
elif command -v zypper >/dev/null 2>&1; then
  ag_all=$(ag_to zypper --non-interactive --no-refresh -q lu 2>/dev/null | grep -c '^v ')
  ag_sec=$(ag_to zypper --non-interactive --no-refresh -q lp -g security 2>/dev/null | grep -c '| security')
  zypper needs-rebooting >/dev/null 2>&1
  case $? in 102) ag_reboot=1 ;; 0) ag_reboot=0 ;; esac
  echo "AG:UPD zypper $ag_all $ag_sec - $ag_reboot -"
elif command -v apk >/dev/null 2>&1; then
  echo "AG:UPD apk $(apk version -l '<' 2>/dev/null | tail -n +2 | grep -c .) - - - -"
elif command -v pacman >/dev/null 2>&1; then
  echo "AG:UPD pacman $(pacman -Qu 2>/dev/null | grep -c .) - - - -"
fi`;

/**
 * Reads everything that logs failed logins and scans on a host, from the
 * time (journal, Docker) or file position (log files) the last round got to:
 *
 * - sshd, from the journal or auth.log / secure / messages
 * - web servers and proxies: nginx, Apache and Caddy log files, and Docker
 *   containers of Traefik, nginx, Caddy, Apache and OpenResty
 * - mail servers (Postfix, Dovecot, Exim) from the journal, mail.log or Docker
 * - web apps: Vaultwarden, Gitea, Forgejo, Home Assistant, Jellyfin and
 *   Nextcloud in Docker or as systemd services, and Proxmox VE
 * - packets the firewall dropped and logged (ufw, firewalld, iptables)
 * - the custom sources from the host settings
 *
 * Each part starts with an `AG:SRC` line; `AG:FILE` lines say where each log
 * file was read up to. Nothing on the host is changed.
 */
export function collectScript(o: CollectOptions): string {
  const s = Math.max(0, Math.floor(o.since));
  const known = Object.entries(o.files)
    .filter(
      ([path, f]) =>
        !path.includes("\n") &&
        /^\d+$/.test(f.ino) &&
        Number.isInteger(f.off) &&
        f.off >= 0,
    )
    .slice(0, MAX_FILES)
    .map(
      ([path, f]) => `    ${shellQuote(`${path}|${f.ino}`)}) echo ${f.off} ;;`,
    )
    .join("\n");
  const custom = o.custom
    .map((c, i) => {
      const t = shellQuote(c.target);
      if (c.type === "docker") {
        return `if command -v docker >/dev/null 2>&1; then
  echo "AG:SRC custom docker ${i}"
  docker logs --timestamps --since "$since" ${t} 2>&1 | tail -n ${SECTION_LINES} | cut -c1-1000
fi`;
      }
      if (c.type === "journal") {
        return `if [ -n "$jrnl" ]; then
  echo "AG:SRC custom journal ${i}"
  ag_j -u ${t} | tail -n ${SECTION_LINES} | cut -c1-1000
fi`;
      }
      return `ag_file custom ${i} ${t} ''`;
    })
    .join("\n");

  return `since=${s}
maxb=${MAX_FILE_BYTES}
want_web=${o.web ? 1 : '""'}
want_mail=${o.mail ? 1 : '""'}
want_apps=${o.apps ? 1 : '""'}
want_fw=${o.firewall ? 1 : '""'}
want_upd=${o.updates ? 1 : '""'}
echo "AG:NOW $(date +%s)"
echo "AG:TZ $(date +%z)"
${SSH_CONNECTION_SNIPPET}
echo "AG:SSH $ag_ssh"
echo "AG:ADDR $(hostname -I 2>/dev/null)"
echo "AG:BOOT $(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
# Accounts people can log in with (root and regular users with a shell).
echo "AG:USERS $({ getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null; } | awk -F: '($3 == 0 || ($3 >= 1000 && $3 != 65534)) && $7 !~ /(nologin|false|sync|halt|shutdown)$/ { printf "%s ", $1 }' | head -c 2000)"
# The SSH server's effective settings, for the hardening check.
ag_sshd_keys='permitrootlogin|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|usepam|port|maxauthtries|pubkeyauthentication|x11forwarding|permitemptypasswords'
ag_sshd_bin=$(command -v sshd 2>/dev/null || { [ -x /usr/sbin/sshd ] && echo /usr/sbin/sshd; })
ag_sshd=""
[ -n "$ag_sshd_bin" ] && ag_sshd=$("$ag_sshd_bin" -T 2>/dev/null | grep -iE "^($ag_sshd_keys) " | head -n 40)
if [ -n "$ag_sshd" ]; then
  echo "AG:SSHDSRC sshd"
  printf '%s\\n' "$ag_sshd" | sed 's/^/AG:SSHD /'
elif [ -r /etc/ssh/sshd_config ]; then
  echo "AG:SSHDSRC config"
  for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
    [ -r "$f" ] && grep -iE "^($ag_sshd_keys)[[:space:]]" "$f"
  done | awk '{ k = tolower($1); if (!(k in seen)) { seen[k] = 1; print "AG:SSHD " k " " tolower($2) } }' | head -n 40
fi
ag_root=""
[ "$(id -u)" = 0 ] && ag_root=1
echo "AG:ROOT \${ag_root:-0}"
# What a country rule could use: nftables, ipset, or a package manager to get nftables.
echo "AG:FWTOOLS $(command -v nft >/dev/null 2>&1 && echo nft) $(command -v ipset >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 && echo ipset) pm=$(for pm in apt-get dnf yum zypper apk pacman; do command -v "$pm" >/dev/null 2>&1 && { echo "$pm"; break; }; done)"
# What answers from outside: listening ports, the firewall and the ports
# Docker publishes past it.
if command -v ss >/dev/null 2>&1; then
  echo "AG:PORTS ss"
  for p in t u; do
    { ss -H -\${p}lnp 2>/dev/null || ss -\${p}lnp 2>/dev/null | tail -n +2; } | head -n 200 | awk -v proto="$p" '{ n = "-"; if (match($0, /users:\\(\\("[^"]+"/)) n = substr($0, RSTART + 9, RLENGTH - 10); print "AG:LISTEN " (proto == "t" ? "tcp" : "udp") " " $4 " " n }'
  done
elif [ -r /proc/net/tcp ]; then
  echo "AG:PORTS proc"
  for f in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$f" ] && awk 'NR > 1 && $4 == "0A" { print "AG:PTCP " $2 }' "$f"
  done | head -n 200
else
  echo "AG:PORTS none"
fi
ag_ufw=none
if command -v ufw >/dev/null 2>&1; then
  if [ -n "$ag_root" ]; then
    if ufw status 2>/dev/null | grep -q '^Status: active'; then ag_ufw=active; else ag_ufw=inactive; fi
  elif grep -qE '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null; then ag_ufw=active
  else ag_ufw=inactive
  fi
fi
ag_fwd=none
if command -v firewall-cmd >/dev/null 2>&1; then
  if systemctl is-active --quiet firewalld 2>/dev/null; then ag_fwd=running; else ag_fwd=stopped; fi
fi
echo "AG:FW ufw=$ag_ufw firewalld=$ag_fwd"
if command -v docker >/dev/null 2>&1; then
  if ag_dps=$(docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null); then
    echo "AG:DOCKERPS"
    printf '%s\\n' "$ag_dps" | grep -e '->' | head -n 100 | sed 's/^/AG:DPORT /'
  fi
  if [ -n "$ag_root" ] && command -v iptables >/dev/null 2>&1 && iptables -n -L DOCKER-USER >/dev/null 2>&1; then
    echo "AG:DOCKERUSER $(iptables -S DOCKER-USER 2>/dev/null | grep -E '^-A DOCKER-USER' | grep -vE ' -j RETURN$|doorman' | wc -l | tr -d ' ')"
  fi
fi
# Who is logged in right now.
echo "AG:WHO"
{ who --ips 2>/dev/null || who 2>/dev/null; } | head -n 50 | sed 's/^/AG:SESS /'
if [ -n "$want_upd" ]; then
${UPDATES_SNIPPET}
fi
ag_f2b=""
if command -v fail2ban-client >/dev/null 2>&1; then
  if systemctl is-active --quiet fail2ban 2>/dev/null || pgrep -x fail2ban-server >/dev/null 2>&1; then echo "AG:F2B active"; ag_f2b=1; else echo "AG:F2B inactive"; fi
else
  echo "AG:F2B none"
fi
# Addresses fail2ban has banned, by jail (its socket needs root).
if [ -n "$ag_f2b" ] && [ -n "$ag_root" ]; then
  fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' '\\n' | tr -d ' \\t' | head -n ${MAX_JAILS} | while read -r j; do
    case "$j" in ""|*[!A-Za-z0-9_.-]*) continue ;; esac
    echo "AG:F2BJAIL $j"
    fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' \\t' '\\n\\n' | grep -E '^[0-9a-fA-F:.]+(/[0-9]+)?$' | head -n ${MAX_EXTERNAL_BANS} | sed "s/^/AG:F2BIP $j /"
  done
fi
# CrowdSec, on the host or in a container, and its own decisions.
ag_cs=""
if command -v cscli >/dev/null 2>&1; then
  ag_cs="host"
  if systemctl is-active --quiet crowdsec 2>/dev/null || pgrep -x crowdsec >/dev/null 2>&1; then echo "AG:CS active host"; else echo "AG:CS inactive host"; fi
elif command -v docker >/dev/null 2>&1; then
  ag_csc=$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk 'index(tolower($2), "crowdsecurity/crowdsec") { print $1; exit }')
  if [ -n "$ag_csc" ]; then ag_cs="docker:$ag_csc"; echo "AG:CS active $ag_cs"; fi
fi
[ -n "$ag_cs" ] || echo "AG:CS none"
if [ "$ag_cs" = "host" ] && [ -n "$ag_root" ]; then
  cscli decisions list -o raw --limit ${MAX_EXTERNAL_BANS} 2>/dev/null | head -n ${MAX_EXTERNAL_BANS + 1} | sed 's/^/AG:CSD /'
elif [ -n "$ag_cs" ] && [ "$ag_cs" != "host" ]; then
  docker exec "\${ag_cs#docker:}" cscli decisions list -o raw --limit ${MAX_EXTERNAL_BANS} 2>/dev/null | head -n ${MAX_EXTERNAL_BANS + 1} | sed 's/^/AG:CSD /'
fi
# Who may log in with which key, who may use sudo and the sudo rules, so
# changes stand out. Other people's keys and the rules need root.
echo "AG:SUDO $(for g in sudo wheel admin; do l=$(getent group "$g" 2>/dev/null) && printf '%s:%s ' "$g" "$(printf '%s' "$l" | cut -d: -f4)"; done)"
ag_me=$(id -un 2>/dev/null)
if [ -n "$ag_root" ]; then echo "AG:KEYSCAN *"; else echo "AG:KEYSCAN $ag_me"; fi
{ getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null; } | awk -F: '{ print $1 ":" $3 ":" $6 }' | head -n 2000 | while IFS=: read -r u uid home; do
  [ "$uid" = 0 ] && echo "AG:UID0 $u"
  [ -n "$ag_root" ] || [ "$u" = "$ag_me" ] || continue
  case "$home" in /|"") continue ;; esac
  for k in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ -f "$k" ] || continue
    if [ ! -r "$k" ]; then echo "AG:KEYSNOREAD $u"; continue; fi
    grep -vE '^[[:space:]]*(#|$)' "$k" 2>/dev/null | head -n 50 | while IFS= read -r line; do
      h=$(printf '%s' "$line" | cksum | cut -d' ' -f1)
      c=$(printf '%s\\n' "$line" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { print $(i + 2); exit } }' | tr -cd 'A-Za-z0-9@._+-' | cut -c1-48)
      echo "AG:KEY $u $h $c"
    done
  done
done
if [ -n "$ag_root" ]; then
  echo "AG:SUDOERS $(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -vE '^[[:space:]]*(#[^i]|$)' | cksum | cut -d' ' -f1)"
fi
jrnl=""
if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then jrnl=1; fi
ag_j() { journalctl -q --no-pager -o short-unix --since "@$since" "$@" 2>&1; }
ag_off() {
  case "$1" in
${known || "    __none__) ;;"}
  esac
}
# ag_file <tag> <label> <file> [grep pattern]: reads a log file from where
# the last round stopped (or its last ${MAX_FILE_BYTES} bytes the first time,
# or from the start after it was rotated).
ag_file() {
  f=$3
  [ -f "$f" ] && [ -r "$f" ] || return 0
  st=$(stat -c '%i %s' "$f" 2>/dev/null) || return 0
  ino=\${st% *}
  size=\${st#* }
  off=$(ag_off "$f|$ino")
  if [ -z "$off" ]; then
    off=0
    [ "$size" -gt "$maxb" ] && off=$((size - maxb))
  elif [ "$off" -gt "$size" ]; then
    off=0
  fi
  end=$((off + maxb))
  [ "$end" -gt "$size" ] && end=$size
  echo "AG:FILE $ino $end $f"
  echo "AG:SRC $1 file $2"
  if [ -n "\${4:-}" ]; then
    tail -c +$((off + 1)) "$f" | head -c $((end - off)) | grep -aE "$4" | cut -c1-1000
  else
    tail -c +$((off + 1)) "$f" | head -c $((end - off)) | cut -c1-1000
  fi
}

# SSH
if [ -n "$jrnl" ]; then
  echo "AG:SRC ssh journal"
  ag_j _COMM=sshd _COMM=sshd-session _COMM=sshd-auth | tail -n ${MAX_LINES} | cut -c1-400
else
  found=""
  for f in /var/log/auth.log /var/log/secure /var/log/messages; do
    if [ -r "$f" ]; then
      ag_file ssh "$f" "$f" ' sshd(-session|-auth)?\\['
      found=1
      break
    fi
  done
  [ -n "$found" ] || echo "AG:WARN no-ssh-log"
fi

# Web server log files
if [ -n "$want_web" ]; then
  n=0
  for f in /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access_log /var/log/caddy/*.log; do
    [ -f "$f" ] && [ $n -lt 12 ] || continue
    ag_file web "$f" "$f" ${WEB_GREP}
    n=$((n + 1))
  done
fi

# Mail servers installed on the host
if [ -n "$want_mail" ] && { command -v postfix || command -v dovecot || command -v exim || command -v exim4; } >/dev/null 2>&1; then
  if [ -n "$jrnl" ]; then
    echo "AG:SRC mail journal"
    ag_j SYSLOG_FACILITY=2 | grep -aE ${MAIL_GREP} | tail -n ${SECTION_LINES} | cut -c1-600
  else
    for f in /var/log/mail.log /var/log/maillog; do
      if [ -r "$f" ]; then
        ag_file mail "$f" "$f" ${MAIL_GREP}
        break
      fi
    done
  fi
fi

# Web apps running as systemd services, and Proxmox VE
if [ -n "$want_apps" ] && [ -n "$jrnl" ]; then
  for u in vaultwarden gitea forgejo jellyfin pvedaemon; do
    if systemctl cat "$u.service" >/dev/null 2>&1; then
      echo "AG:SRC app journal $u"
      ag_j -u "$u.service" | grep -aE ${APP_GREP} | tail -n ${SECTION_LINES} | cut -c1-600
    fi
  done
fi

# SSH tarpits (endlessh): whoever connects there is a bot
if [ -n "$jrnl" ]; then
  for u in endlessh endlessh-go; do
    if systemctl cat "$u.service" >/dev/null 2>&1; then
      echo "AG:SRC trap journal $u"
      ag_j -u "$u.service" | grep -aE 'ACCEPT|CLOSE' | tail -n ${SECTION_LINES} | cut -c1-400
    fi
  done
fi

# Honeypots (Cowrie): the logins and commands attackers try there. A JSON
# log on the host wins over the same honeypot's container output.
ag_pot=""
for f in ${POT_FILES}; do
  [ -f "$f" ] || continue
  ag_pot=1
  ag_file pot cowrie "$f" ${POT_GREP}
done

# Docker containers of web servers, web apps, mail servers, tarpits and honeypots
if command -v docker >/dev/null 2>&1; then
  docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | head -n 60 | while read -r name image; do
    kind=""
    case "$(printf '%s' "$image" | tr 'A-Z' 'a-z')" in
${DOCKER_CASES}
    esac
    [ -n "$kind" ] || continue
    echo "AG:SRC $kind docker $name"
    case "$kind" in
      web) pattern=${WEB_GREP} ;;
      mail) pattern=${MAIL_GREP} ;;
      trap) pattern='ACCEPT|CLOSE' ;;
      pot) pattern='login attempt|CMD: ' ;;
      *) pattern=${APP_GREP} ;;
    esac
    docker logs --timestamps --since "$since" "$name" 2>&1 | grep -aE "$pattern" | tail -n ${SECTION_LINES} | cut -c1-1200
  done
fi

# Packets the firewall dropped and logged
if [ -n "$want_fw" ]; then
  if [ -n "$jrnl" ]; then
    fw=$(ag_j _TRANSPORT=kernel | grep -a 'SRC=' | grep -aiE 'BLOCK|DROP|REJECT|DENY' | tail -n ${SECTION_LINES} | cut -c1-500)
    if [ -n "$fw" ]; then
      echo "AG:SRC fw journal"
      printf '%s\\n' "$fw"
    fi
  else
    for f in /var/log/ufw.log /var/log/kern.log /var/log/messages; do
      if [ -r "$f" ]; then
        ag_file fw "$f" "$f" 'SRC=.*(BLOCK|DROP|REJECT|DENY)|(BLOCK|DROP|REJECT|DENY).*SRC='
        break
      fi
    done
  fi
fi

# Custom sources
${custom}
exit 0
`;
}

/** At most this many logs are followed at once on one host. */
export const MAX_FOLLOWERS = 30;
/** A live script ends itself after this long; the hub starts a new one. */
export const LIVE_MAX_SECONDS = 6 * 3600;

export interface LiveOptions {
  web: boolean;
  mail: boolean;
  apps: boolean;
  firewall: boolean;
  custom: Array<Pick<CustomSource, "type" | "target">>;
  /** Defaults to LIVE_MAX_SECONDS. */
  maxSeconds?: number;
}

/**
 * Follows the same logs as collectScript, live: each source is announced as
 * `AG:SRC <n> <tag> <via> [label]` and its new lines come as `<n>|<line>`
 * from then on. `AG:LIVE` says every follower runs. When Termix closes the
 * channel, stdin ends and every follower is stopped; nothing is left running
 * on the host. Only reads, like the collect script.
 */
export function liveScript(o: LiveOptions): string {
  const max = Math.max(
    60,
    Math.min(LIVE_MAX_SECONDS, Math.floor(o.maxSeconds ?? LIVE_MAX_SECONDS)),
  );
  const custom = o.custom
    .map((c, i) => {
      const t = shellQuote(c.target);
      if (c.type === "docker") {
        return `command -v docker >/dev/null 2>&1 && ag_follow custom docker ${i} '' 0 docker logs -f --tail 0 --timestamps ${t}`;
      }
      if (c.type === "journal") {
        return `[ -n "$jrnl" ] && ag_follow custom journal ${i} '' 0 ag_jf -u ${t}`;
      }
      return `[ -r ${t} ] && ag_follow custom file ${i} '' 0 ag_tail ${t}`;
    })
    .join("\n");

  return `# Every follower runs as a job with its own process group, so stopping
# it stops its whole pipeline and nothing else.
set -m
want_web=${o.web ? 1 : '""'}
want_mail=${o.mail ? 1 : '""'}
want_apps=${o.apps ? 1 : '""'}
want_fw=${o.firewall ? 1 : '""'}
echo "AG:NOW $(date +%s)"
echo "AG:TZ $(date +%z)"
jrnl=""
if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then jrnl=1; fi
ag_jf() { journalctl -f -n 0 -q --no-pager -o short-unix "$@" 2>&1; }
ag_tail() { tail -n 0 -F "$1" 2>/dev/null; }
n=0
# ag_follow <tag> <via> <label> <pattern> <upper> <command...>: announces a
# source and prints each new line of the command as "<n>|<line>", when it
# matches the pattern (on the line in capitals with upper=1). The filter is
# bash itself: it reads a pipe line by line, where mawk would wait for a full
# buffer and show nothing live.
ag_follow() {
  [ "$n" -lt ${MAX_FOLLOWERS} ] || return 0
  ag_n=$n ag_re=$4 ag_up=$5
  echo "AG:SRC $n $1 $2 $3"
  shift 5
  ( "$@" 2>&1 | while IFS= read -r l; do
      if [ "$ag_up" = 1 ]; then s=\${l^^}; else s=$l; fi
      if [ -z "$ag_re" ] || [[ $s =~ $ag_re ]]; then printf '%s|%s\\n' "$ag_n" "\${l:0:1000}"; fi
    done ) &
  n=$((n + 1))
}

# SSH
if [ -n "$jrnl" ]; then
  ag_follow ssh journal '' '' 0 ag_jf _COMM=sshd _COMM=sshd-session _COMM=sshd-auth
else
  for f in /var/log/auth.log /var/log/secure /var/log/messages; do
    if [ -r "$f" ]; then
      ag_follow ssh file "$f" ' sshd(-session|-auth)?\\[' 0 ag_tail "$f"
      break
    fi
  done
fi

# Web server log files
if [ -n "$want_web" ]; then
  w=0
  for f in /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access_log /var/log/caddy/*.log; do
    [ -f "$f" ] && [ -r "$f" ] && [ $w -lt 12 ] || continue
    ag_follow web file "$f" ${WEB_GREP} 0 ag_tail "$f"
    w=$((w + 1))
  done
fi

# Mail servers installed on the host
if [ -n "$want_mail" ] && { command -v postfix || command -v dovecot || command -v exim || command -v exim4; } >/dev/null 2>&1; then
  if [ -n "$jrnl" ]; then
    ag_follow mail journal '' ${MAIL_GREP} 0 ag_jf SYSLOG_FACILITY=2
  else
    for f in /var/log/mail.log /var/log/maillog; do
      if [ -r "$f" ]; then
        ag_follow mail file "$f" ${MAIL_GREP} 0 ag_tail "$f"
        break
      fi
    done
  fi
fi

# Web apps running as systemd services, and Proxmox VE
if [ -n "$want_apps" ] && [ -n "$jrnl" ]; then
  for u in vaultwarden gitea forgejo jellyfin pvedaemon; do
    if systemctl cat "$u.service" >/dev/null 2>&1; then
      ag_follow app journal "$u" ${APP_GREP} 0 ag_jf -u "$u.service"
    fi
  done
fi

# SSH tarpits (endlessh)
if [ -n "$jrnl" ]; then
  for u in endlessh endlessh-go; do
    if systemctl cat "$u.service" >/dev/null 2>&1; then
      ag_follow trap journal "$u" 'ACCEPT' 0 ag_jf -u "$u.service"
    fi
  done
fi

# Honeypots (Cowrie) on the host
ag_pot=""
for f in ${POT_FILES}; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  ag_pot=1
  ag_follow pot file cowrie ${POT_GREP} 0 ag_tail "$f"
done

# Docker containers of web servers, web apps, mail servers, tarpits and honeypots
if command -v docker >/dev/null 2>&1; then
  while read -r name image; do
    [ -n "$name" ] || continue
    kind=""
    case "$(printf '%s' "$image" | tr 'A-Z' 'a-z')" in
${DOCKER_CASES}
    esac
    [ -n "$kind" ] || continue
    case "$kind" in
      web) pattern=${WEB_GREP} ;;
      mail) pattern=${MAIL_GREP} ;;
      trap) pattern='ACCEPT' ;;
      pot) pattern='login attempt|CMD: ' ;;
      *) pattern=${APP_GREP} ;;
    esac
    ag_follow "$kind" docker "$name" "$pattern" 0 docker logs -f --tail 0 --timestamps "$name"
  done < <(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | head -n 60)
fi

# Packets the firewall dropped and logged
if [ -n "$want_fw" ]; then
  fw_re='SRC=.*(BLOCK|DROP|REJECT|DENY)|(BLOCK|DROP|REJECT|DENY).*SRC='
  if [ -n "$jrnl" ]; then
    ag_follow fw journal '' "$fw_re" 1 ag_jf _TRANSPORT=kernel
  else
    for f in /var/log/ufw.log /var/log/kern.log /var/log/messages; do
      if [ -r "$f" ]; then
        ag_follow fw file "$f" "$fw_re" 1 ag_tail "$f"
        break
      fi
    done
  fi
fi

# Custom sources
${custom}

[ "$n" -gt 0 ] || echo "AG:WARN no-sources"
ag_stop() { for p in $(jobs -p); do kill -TERM -- "-$p" 2>/dev/null; done; }
echo "AG:LIVE $n"
# Waits until Termix closes the channel (stdin ends), ${max} seconds at most,
# then stops every follower. One line: bash reads the script from the same
# stdin, so cat would swallow anything after it.
if command -v timeout >/dev/null 2>&1; then timeout ${max} cat >/dev/null; else cat >/dev/null; fi; ag_stop; exit 0
`;
}

/** Fails a ban or unban that would cut off the session Termix is using. */
function guardSnippet(ip: string): string {
  return `ip=${shellQuote(ip)}
${SSH_CONNECTION_SNIPPET}
set -- $ag_ssh
if [ "\${1:-}" = "$ip" ]; then
  echo "SCRIPT_ERR: Termix connects to this host from $ip, so blocking it would lock Termix out"
  exit 1
fi
case "$ip" in *:*) T=ip6tables ;; *) T=iptables ;; esac
ufw_on=""
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then ufw_on=1; fi`;
}

/**
 * Blocks every packet from an address: a ufw deny rule when ufw is active,
 * otherwise an iptables DROP rule in INPUT, plus one in DOCKER-USER so ports
 * Docker publishes (a reverse proxy) are covered too. Prints the methods used.
 */
export function banScript(ip: string): string {
  return `${guardSnippet(ip)}
done=""
if [ -n "$ufw_on" ]; then
  ufw prepend deny from "$ip" comment doorman >/dev/null 2>&1 \\
    || ufw insert 1 deny from "$ip" comment doorman >/dev/null 2>&1 \\
    || ufw deny from "$ip" comment doorman >/dev/null 2>&1 \\
    || { echo "SCRIPT_ERR: ufw refused the rule"; exit 1; }
  done="ufw"
fi
if command -v "$T" >/dev/null 2>&1; then
  if [ -z "$done" ]; then
    "$T" -C INPUT -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null \\
      || "$T" -I INPUT -s "$ip" -m comment --comment doorman -j DROP \\
      || { echo "SCRIPT_ERR: $T refused the rule"; exit 1; }
    done="iptables"
  fi
  if "$T" -n -L DOCKER-USER >/dev/null 2>&1; then
    "$T" -C DOCKER-USER -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null \\
      || "$T" -I DOCKER-USER -s "$ip" -m comment --comment doorman -j DROP \\
      && done="$done+docker"
  fi
fi
if [ -z "$done" ]; then
  echo "SCRIPT_ERR: This host has neither an active ufw nor iptables"
  exit 1
fi
echo "AG:BANNED $done"
`;
}

/** Removes every rule banScript may have added for an address. */
export function unbanScript(ip: string): string {
  return `${guardSnippet(ip)}
if [ -n "$ufw_on" ]; then
  ufw delete deny from "$ip" >/dev/null 2>&1 || true
fi
if command -v "$T" >/dev/null 2>&1; then
  for chain in INPUT DOCKER-USER; do
    n=0
    while [ $n -lt 20 ] && "$T" -C "$chain" -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null; do
      "$T" -D "$chain" -s "$ip" -m comment --comment doorman -j DROP || break
      n=$((n + 1))
    done
  done
fi
echo "AG:UNBANNED"
`;
}

/** At most this many blocks are checked on one host in one go. */
export const MAX_BAN_CHECK = 500;

/**
 * Checks every block Doorman set on a host and sets the missing ones
 * again, the same way banScript does: after a restart (iptables rules and
 * the Docker part are not saved by themselves) or a firewall reload. Prints
 * `AG:CHECK <ip> <result>` for each address: `ok`, the methods it set again
 * (like `iptables+docker`), `skip` for the address Termix connects from, or
 * `failed`. Changes nothing for blocks that are in place.
 */
export function banCheckScript(ips: string[]): string {
  const list = ips
    .filter((ip) => /^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(ip))
    .slice(0, MAX_BAN_CHECK)
    .map((ip) => shellQuote(ip))
    .join(" ");
  return `${SSH_CONNECTION_SNIPPET}
set -- $ag_ssh
termix_ip="\${1:-}"
ufw_on=""
ufw_rules=""
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw_on=1
  ufw_rules=$(ufw status 2>/dev/null)
fi
for ip in ${list || "''"}; do
  [ -n "$ip" ] || continue
  if [ "$ip" = "$termix_ip" ]; then echo "AG:CHECK $ip skip"; continue; fi
  case "$ip" in *:*) T=ip6tables ;; *) T=iptables ;; esac
  again=""
  failed=""
  if [ -n "$ufw_on" ]; then
    re=$(printf '%s' "$ip" | sed 's/[.]/\\\\./g')
    if ! printf '%s\\n' "$ufw_rules" | grep -qE "DENY( IN)?[[:space:]]+$re([[:space:]]|$)"; then
      if ufw prepend deny from "$ip" comment doorman >/dev/null 2>&1 \\
        || ufw insert 1 deny from "$ip" comment doorman >/dev/null 2>&1 \\
        || ufw deny from "$ip" comment doorman >/dev/null 2>&1; then
        again=ufw
      else
        failed=1
      fi
    fi
  elif command -v "$T" >/dev/null 2>&1; then
    if ! "$T" -C INPUT -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null; then
      if "$T" -I INPUT -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null; then again=iptables; else failed=1; fi
    fi
  else
    failed=1
  fi
  if command -v "$T" >/dev/null 2>&1 && "$T" -n -L DOCKER-USER >/dev/null 2>&1; then
    if ! "$T" -C DOCKER-USER -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null; then
      if "$T" -I DOCKER-USER -s "$ip" -m comment --comment doorman -j DROP 2>/dev/null; then
        again="\${again:+$again+}docker"
      else
        failed=1
      fi
    fi
  fi
  if [ -n "$failed" ]; then echo "AG:CHECK $ip failed"
  elif [ -n "$again" ]; then echo "AG:CHECK $ip $again"
  else echo "AG:CHECK $ip ok"
  fi
done
echo "AG:CHECKED"
`;
}

export type BanCheckResult = "ok" | "restored" | "skipped" | "failed";

/** Reads banCheckScript's answer, by address. Null when it did not finish. */
export function parseBanCheck(
  stdout: string,
): Map<string, { result: BanCheckResult; method: string | null }> | null {
  if (!/^AG:CHECKED/m.test(stdout)) return null;
  const out = new Map<
    string,
    { result: BanCheckResult; method: string | null }
  >();
  for (const m of stdout.matchAll(/^AG:CHECK (\S+) (\S+)$/gm)) {
    const [, ip, what] = m as unknown as [string, string, string];
    out.set(
      ip,
      what === "ok"
        ? { result: "ok", method: null }
        : what === "skip"
          ? { result: "skipped", method: null }
          : what === "failed"
            ? { result: "failed", method: null }
            : { result: "restored", method: what },
    );
  }
  return out;
}

/** The methods banScript reports, like "ufw+docker". */
export function parseBanned(stdout: string): string | null {
  const m = /^AG:BANNED (\S+)/m.exec(stdout);
  return m ? m[1]! : null;
}

/**
 * Lifts a ban fail2ban or CrowdSec holds: unbanip in the jail, or the
 * CrowdSec decisions for the address, on the host or in its container.
 */
export function unbanExternalScript(
  target:
    | { via: "fail2ban"; jail: string; ip: string }
    | { via: "crowdsec"; where: string; ip: string },
): string {
  if (!/^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(target.ip))
    throw new Error("Not an address");
  const ip = shellQuote(target.ip);
  if (target.via === "fail2ban") {
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(target.jail))
      throw new Error("Not a jail");
    return `fail2ban-client set ${shellQuote(target.jail)} unbanip ${ip} >/dev/null 2>&1 \\
  || { echo "SCRIPT_ERR: fail2ban did not lift the ban"; exit 1; }
echo "AG:UNBANNED"
`;
  }
  const flag = target.ip.includes("/") ? "--range" : "--ip";
  let cscli = "cscli";
  if (target.where !== "host") {
    const name = target.where.replace(/^docker:/, "");
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(name))
      throw new Error("Not a container");
    cscli = `docker exec ${shellQuote(name)} cscli`;
  }
  return `${cscli} decisions delete ${flag} ${ip} >/dev/null 2>&1 \\
  || { echo "SCRIPT_ERR: CrowdSec did not lift the ban"; exit 1; }
echo "AG:UNBANNED"
`;
}
