Doorman shows who tries to get into your servers. It reads failed logins and scans from each watched host's logs, finds the country of every address offline and colors the world by them, on a turning globe or a flat map. You can block an address with one click.

It works on any Linux server you reach over SSH, with or without Docker, with or without systemd. It finds what to read on the host by itself.

## Turn it on

1. Install Doorman from the Plugins tab.
2. Termix shows the **Doorman** setup step right away: pick the hosts to watch, what to read on them and, as an admin, the settings for the whole install. **Next** saves it and reads the logs for the first time.
3. Open **Doorman** from the sidebar.

Skipped the step? The tab opens with the same setup while no host is watched, and the settings button in its header brings it back any time. What you pick there applies to every chosen host at once and turns Doorman off on the hosts you leave out. Single hosts can be changed afterwards in the host editor, under **Doorman**. Running the setup again without changing anything leaves those per host settings alone.

The setup shows the hosts you may edit. The settings for the whole install (**Never block**, the alert threshold and how long attempts are kept) need the **Set up Doorman** permission, which admins have.

The first round reads the last 24 hours. After that the host is read every 5 minutes, or as often as **Read every (minutes)** says. **Read logs now** reads at once.

Reading logs works best as root. With a login user that may use sudo without a password, keep **Use sudo** on. A user that may not read the logs sees fewer attempts, and the Hosts list in the tab says so.

## What it reads

Each kind can be turned off per host in the host editor.

| Kind                 | From                                                                                                                                                                                                                                                                                          |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **SSH**              | sshd in the systemd journal, or `/var/log/auth.log`, `/var/log/secure` or `/var/log/messages`. Always on.                                                                                                                                                                                     |
| **Web servers**      | Requests that got a 4xx answer (scans for `/wp-login.php`, `/.env`...) in `/var/log/nginx/*access*.log`, `/var/log/apache2/*access*.log`, `/var/log/httpd/*access_log` and `/var/log/caddy/*.log`, and in the output of Docker containers running Traefik, nginx, Caddy, Apache or OpenResty. |
| **Mail servers**     | Failed logins on Postfix, Dovecot and Exim, from the journal, `/var/log/mail.log` or `/var/log/maillog`, or a mail server container (docker-mailserver, mailcow and the like).                                                                                                                |
| **Web apps**         | Failed logins on Vaultwarden, Gitea, Forgejo, Home Assistant, Jellyfin and Nextcloud, in Docker or as systemd services, and on the Proxmox VE web UI.                                                                                                                                         |
| **Firewall**         | Packets that ufw, firewalld or an iptables/nftables rule dropped and logged, with their port.                                                                                                                                                                                                 |
| **Tarpit**           | Bots caught in an SSH tarpit, [endlessh](https://github.com/skeeto/endlessh) or endlessh-go, as a systemd service or a Docker container: who came in and how long they stayed. Always on.                                                                                                     |
| **Honeypot**         | Logins and commands in a [Cowrie](https://github.com/cowrie/cowrie) honeypot: its JSON log under `/home/cowrie/cowrie`, `/opt/cowrie`, `/srv/cowrie`, `/var/log/cowrie` or `/data/cowrie` (T-Pot), or the output of a container whose image has `cowrie` in its name. Always on.              |
| **Your own sources** | Anything else, see below.                                                                                                                                                                                                                                                                     |

Docker containers are recognized by their image, so a Traefik proxy that Coolify, Dokploy or your own compose file started is found the same way.

Some of these only show up when the service writes a log:

- **Traefik** writes no access log unless it is told to. Add `--accesslog=true` to its command (in Coolify: Servers, Proxy, Configuration) and restart it.
- **ufw** logs dropped packets with `sudo ufw logging on`. A firewall in front of the server, like a cloud provider's, drops packets before the server sees them; those can't be counted.
- **Home Assistant** logs failed logins as warnings. If you raised its log level above warning, add `homeassistant.components.http.ban: warning` under `logger: logs:`.

Each reading also notes, for the Security part and the alerts:

- the accounts that can log in, the members of the `sudo`, `wheel` and `admin` groups, the accounts with user id 0, a short fingerprint and the comment of each key in the `authorized_keys` files, and a checksum of `/etc/sudoers` and `/etc/sudoers.d`. Keys of other accounts and the sudo rules need root or **Use sudo**; without, only the keys of the account Termix logs in as are read. The keys themselves never leave the host.
- whether fail2ban and CrowdSec run, and the addresses they banned (`fail2ban-client status`, `cscli decisions list`, on the host or in a CrowdSec container). Both need root.
- what answers from outside: the listening ports with `ss -tlnp` and `ss -ulnp` (or `/proc/net/tcp` without `ss`), whether ufw or firewalld is on, the ports Docker publishes (`docker ps`) and, as root, how many rules filter in Docker's `DOCKER-USER` chain. Without root `ss` names only the programs of the account Termix logs in as.
- who is logged in right now, with `who`.
- every 6 hours, or with **Check now**: the waiting package updates, from the package lists already on the host (`apt-get -s upgrade`, `dnf -C check-update` and `updateinfo`, `zypper --no-refresh`, `apk`, `pacman -Qu`). Nothing is downloaded or installed. It also notes whether updates install by themselves (unattended-upgrades, dnf-automatic) and whether the host waits for a restart.

### Log files

Log files are read from where the last round stopped, so a line is never counted twice, and at most 512 KB per file and round. After a rotation the new file is read from its start. A very busy log may skip lines; the Hosts list then says so.

## Your own sources

**Your own sources** in the host editor takes one source per line:

```
name | source | pattern
```

- **source** is `docker:<container name>`, `file:<absolute path>` or `journal:<systemd unit>`.
- **pattern** is a JavaScript regular expression with a named group `ip`, and optionally `user`.

Examples:

```
MyApp | docker:myapp | login failed for (?<user>\S+) from (?<ip>[0-9a-fA-F:.]+)
Legacy | file:/var/log/legacy/auth.log | denied access from (?<ip>\S+)
Portal | journal:portal.service | bad password for (?<user>\S+) .*client=(?<ip>\S+)
```

Every matching line counts as one attempt. Lines starting with `#` are ignored, and the Hosts list names the lines that could not be read. Up to 10 sources per host.

## Globe and map

Countries are colored by how many attempts came from them: the more attempts, the deeper the red. The scale in the bottom right corner shows the fewest and the most. Point at a country to see its name and count.

**Globe** and **Map** at the top switch between the turning globe and a flat world map. **Stop rotation** keeps the globe still; it stays that way in this browser. On the globe, drag to turn it; on the map, drag to move it. The wheel zooms both.

**Source** narrows everything, the globe included, to SSH, web, mail, web apps, the firewall or your own sources.

**Time lapse** (the film button) plays the time range on the globe or map, from the first attempt to now: each step is a minute of the last hour, 15 minutes of the last day, 2 hours of the last week or 8 hours of the last month, and the globe shows the last few steps. Pause, drag the slider to any point and play it at ½×, 1×, 2× or 4×. The loop button plays it over and over, for a screen on the wall; it stays on in this browser. Changing the time range, source or host ends it.

**Look** sets the globe's colors and how its arcs fly. **Termix theme** follows Termix, light or dark; **Matrix**, **Amber**, **Arctic** and **Inferno** are the globe's own dark color sets. The arcs fly as a **Comet** with a fading tail, a steady **Beam**, **Packets** of dots or bare **Sparks**. Both stay in this browser, and the presentation view uses them too.

**Hide scanners** leaves out known research and security scanners, which sweep the whole internet and are not after you: Censys, Shadowserver, BitSight, Modat, Driftnet, ONYPHE, Alpha Strike Labs and a few research projects, recognized offline by the network they scan from. The line under the totals says how many attempts came from them. While it is on, the globe, the totals, the lists, the time lapse and Live leave them out; it stays on in this browser. Scanners that rent cloud servers (Shodan, Stretchoid) can't be told apart by network; add their ranges under **More scanners** in the plugin settings. In the list, scanners carry a **Scanner** badge either way.

Below the timeline, the **heat map** adds the time range up by weekday and hour in your own time zone, so the busy hours stand out. **Network operators** lists the operators (AS) the most attempts came from, like a cloud provider whose machines scan the internet.

## Live mode

**Live** in the toolbar shows every attempt about a second after the host logged it, instead of every few minutes. While it is on and the tab is open, Doorman keeps one SSH connection to each watched host and follows the same logs the regular reading uses (`journalctl -f`, `tail -F`, `docker logs -f`). Each attempt flies in as an arc, and the ticker in the bottom left lists the latest ones with time, country, address, host and what was tried. The line at the top left counts the attempts of the last minute.

- Everyone who has the tab open in live mode shares the same connections. When the last of them closes the tab or turns Live off, the connections end within 15 seconds, and every process the live mode started on the host stops with them. A live connection also ends by itself after 6 hours and is opened again while someone still watches.
- Live follows at most 10 hosts at once, the first 10 by name. The others are still read every few minutes.
- While Live is on, the globe and map show only what is happening now: countries are colored, and arcs drawn, by the attempts Live saw in the last 5 minutes, nothing from the time range. A country goes dark again 5 minutes after its last attempt. The legend says **Live · last 5 minutes**. Turn Live off for the time range again.
- The lists and totals next to the globe stay with the time range and keep coming from the regular reading, so nothing is counted twice. Successful logins are left out of the ticker, since Termix's own connections would show up there.
- A connection that drops is opened again after a short pause. After six failures in a row the host shows the reason and waits until the tab opens live again.
- Containers started after Live was turned on are followed the next time it starts.
- Live needs the same rights as the regular reading: logs that need root need **Use sudo** with sudo that asks for no password.

The speaker button next to **Live** plays a soft ping per attempt, higher for web scans, lower for SSH, at most six a second. It stays on in this browser.

**Presentation** (the expand button in the header) turns Live on and shows only the globe and a larger ticker, for a second screen or a wall display. Esc or the same button leaves it. Press F11 for a full screen window.

## List

**List** next to Globe and Map shows the same time range without a map, as a table:

- **Attackers**: every address that tried your hosts, with its country and network operator, the number of attempts, what kind (SSH, web, mail, web apps, firewall), what it tried (user names, paths, ports), which hosts, when it was first and last seen, and whether it is blocked. Search by part of an address or a two letter country code, sort by attempts, last seen, first seen or number of hosts, or show blocked addresses only. 50 addresses per page.
- **Targeted**: addresses that tried logins on more than one service of your hosts, like SSH and the web server, or mail and a web app. Scanners that sweep the internet rarely do that, so these are more likely after you. Known scanners are left out. Attackers that did it carry a **Targeted** badge in **Attackers** and on their page.
- **Networks**: the /24 networks (/48 for IPv6) with two or more attacking addresses, with their operator and countries. **Block network** blocks the whole network.
- **Campaigns**: groups of four or more addresses that tried the very same set of user names, paths or ports, which usually means one botnet working through one list. Addresses that only tried `root` don't count, since nearly everyone does. **Block all** blocks every address of a campaign after one question.
- **Honeypot**: what attackers tried and typed in a Cowrie honeypot: the user names, passwords and pairs they guess most, the commands they run once "in", the last commands with their address, and the busiest addresses. Without a honeypot it explains how to set one up. Honeypot and tarpit visitors never trigger automatic blocks, so the trap keeps collecting.
- **Security**: a check of each host's SSH settings, read with `sshd -T` when the reading may run it, otherwise from `sshd_config`. It flags root logins with a password, password logins, keyboard-interactive logins, empty passwords, port 22, many tries per connection, X11 forwarding and a host where nothing blocks attackers (no fail2ban, no CrowdSec and no automatic blocking). Below that:
  - **Open to the internet**: every port that listens on all or a public address, riskiest first. Databases, caches, remote desktops and admin APIs (Redis, MongoDB, PostgreSQL, MySQL, Elasticsearch, the Docker API, RDP, VNC and more) are marked red or orange. Ports a container publishes say so, and when ufw or firewalld is on, Docker's ports that aren't web or mail are marked **past the firewall**: Docker writes its own rules ahead of ufw and firewalld, so such a port answers the internet even if the firewall blocks it. A rule in `DOCKER-USER` counts as handled. Ports only the host or the local network reaches are just counted.
  - **Updates**: how many updates wait and how many of them fix security holes, whether they install by themselves, whether the host waits for a restart, and how old the package lists are.
  - **Logged in right now**: who has a terminal open, from where and since when. Termix's own session is marked, and so is a session from a country no login came from before.
  - who may get in (keys per account, sudo members, root accounts), the last changes to that, the real accounts of the host that got wrong passwords, and the countries logins came from.
- **Countries**: block whole countries on a host, or let only some countries reach SSH. See [Countries](#countries).
- **Blocked**: every block on the hosts in view, with the host, how it was made (ufw, iptables, plus Docker), when, whether it was automatic and when it ends, and a button to lift it. Below that, what fail2ban and CrowdSec banned on the hosts, with the jail or scenario and when it ends, and **Unblock** to lift it there. Attackers that fail2ban or CrowdSec hold show a badge in **Attackers** too.

Click any address (in the list, the side panel, the logins, the records) to see everything about it: country, network operator, attempts per day, the services it tried, each host with its attempts, successful logins and blocks, what it tried, the commands it typed in a honeypot, its last attempts, and a note. **Look up** links open AbuseIPDB, GreyNoise, Shodan, Censys, VirusTotal and RIPEstat for the address in your browser; Doorman itself looks nothing up. People who may block addresses can tag it (Pentest, Customer, Known, Dangerous), write a note, and block or unblock it from there; people who may change the plugin settings can put it on the allow list with one click.

Click a column head to sort the table by it; click it again to turn the order round. Address heads sort by number (9.x before 45.x before 100.x, IPv4 before IPv6), counts and times start with the highest. **Attackers** also sorts by **Country** and by when an address was seen **First**, the **Blocked** list by when a block **Ends**. Each table keeps its sort in this browser.

**Check now** in **Security** reads the hosts in view right away, like **Read logs now**, and asks the package managers too, so the check, the ports, the updates, the accounts and the changes are fresh.

The time range, **Source** and **Host** at the top apply to the list too. **Block** works as in the side panel, and **Block for** next to it sets how long new blocks last.

**Export** saves what the list shows:

- **Attackers as CSV**: one address per line with country, AS number, operator, attempts, first and last seen, hosts, kinds, what it tried and where it is blocked. Cells a spreadsheet would run as a formula start with a quote, since attackers choose the user names they try.
- **Attacking addresses as a list**: one address per line, for ipset, a firewall or another server.
- **Blocks as a list**: every block on the hosts in view, addresses and networks.

On Termix older than 26.12 the file opens in a box to copy from instead of downloading.

## Countries

**Countries** in **List** sets one rule per host:

- **Block countries** drops every packet from the countries you pick, on every port, Docker ports included.
- **Only these countries on SSH** lets only the countries you pick reach the SSH port (the one the host's SSH server reports, or one you type). Everything else on the host stays as it is.

The countries' networks come from the IP to country table in the plugin (IPv4 in full, IPv6 down to /64). Nothing has to be installed by hand:

- With **nftables** (there by default on Debian 10 and later, Ubuntu 20.10 and later, RHEL, Rocky and Alma 8 and later, Fedora), Doorman puts them into its own table `inet doorman`: interval sets for the countries and the allowed addresses, and a chain at the input hook (plus forward when blocking, which covers Docker ports). Changing the rule replaces the table in one transaction, so there is no gap. It leaves ufw, firewalld and other rules alone.
- Without nftables but with **ipset** and iptables, it loads them into ipsets, with one DROP rule at the top of `INPUT` (and `DOCKER-USER` when blocking) for IPv4 and one for IPv6.
- With neither, **Apply** installs nftables first with the host's package manager (apt-get, dnf, yum, zypper, apk or pacman), after saying so in the question. Doorman does not turn on the `nftables` service or touch `/etc/nftables.conf`; it sets the rule again itself after a restart.

Each reading notes which of these the host has, so the Countries part can say before you apply. Setting the rule needs root or sudo without a password.

Never blocked: local networks (10/8, 172.16/12, 192.168/16, 100.64/10, loopback, link local, fc00::/7), the address Termix connects from (read again on the host each time), the address you set the rule from, the host's own addresses and **Never block** in the plugin settings. Doorman also refuses a rule on a host it has never read, since it would not know where Termix comes from. A large country holds many networks: Germany about 79,000, the United States about 205,000; at most 400,000 per address family.

Like blocks, the rule is checked every hour and after a restart of the host, and set again when it is gone. It also works from Automations as **Block countries** and **Remove the country rule**.

## Dashboard, host list and host menu

- The **Doorman** card for Termix's dashboard shows the last 24 hours: attempts, addresses, blocks, a small map and the top countries, with a button that opens the tab.
- The host list shows the attempts of the last 24 hours next to each watched host. The badge turns red when the last hour had at least 30 attempts and at least four times the day's usual hour; its tooltip has the numbers and the blocks.
- **Show attacks** in a watched host's menu opens the tab on that host.

## What counts

- **Wrong password**: an SSH password login for a user that exists, once per wrong password.
- **Unknown user**: an SSH login as a user that does not exist on the host.
- **Gave up**: an SSH client that offered a user name and left before logging in, typical on hosts that only take keys.
- **SSH scan**: a connection to SSH that never got as far as a user name.
- **Web scan**: a request that got a 4xx answer. favicon.ico, robots.txt and certificate checks are skipped.
- **Mail login**, **App login**: a failed login on a mail server or web app.
- **Port scan**: a packet the firewall dropped.

Successful SSH logins are listed on their own and never counted as attacks.

## Where hosts sit on the globe

Doorman looks up the public address the host was reached at. A host at home or behind NAT has none: set **Country of this host** in the host editor (like `DE`), or **Country of hosts without a public address** in the plugin settings for all of them.

## Block an address

People with the **Block addresses** permission (admins by default) see **Block** next to each address. It blocks the address on the host you picked at the top, or on every watched host when **All hosts** is picked, after asking first. **Block for** sets how long: an hour, a day, a week, a month or until you lift it. Doorman lifts a block by itself when its time is up, as the host's owner; if the host can't be reached it tries again 15 minutes later.

### Networks

A network like `45.155.205.0/24` can be blocked like an address, from **Networks** in the list, from Automations or with the API. It has to be at least a /16 (a /32 for IPv6), public, and it must not hold the address Termix connects from, your own address, the host's addresses or anything on the allow list. Doorman refuses network blocks on a host while it doesn't know which address Termix connects from.

### Automatic blocks

**Block automatically** (in the setup and the plugin settings, off by default) blocks an address after each reading once it made **Attempts before an automatic block** (20) within **Within minutes** (60) on a host. **Block root logins at once** also blocks every address that tries to log in as root, without waiting for the count; leave it off if anyone logs in as root with a password. Automatic blocks last **Automatic blocks last hours** (24, 0 for good), follow the same rules as blocks by hand, show **auto** in the Blocked list, and send a notification. At most 20 addresses per host and reading are blocked, and addresses a block already covers are skipped. Visits to a tarpit or a honeypot don't count towards the attempts: blocking those bots would only empty the trap.

On the host, Doorman adds a ufw deny rule when ufw is active, otherwise an iptables DROP rule. Hosts with Docker also get a rule in the `DOCKER-USER` chain, so ports Docker publishes (like a reverse proxy) are covered too.

### Blocks after a restart

ufw keeps its rules across a restart, but plain iptables rules and the `DOCKER-USER` part are gone afterwards unless the host saves them. Doorman takes care of that: every reading notes the host's boot id, and when it changed (the host restarted) Doorman checks each of its blocks on that host and sets the missing ones again, the same way it set them. It also checks once an hour, which catches a firewall reload or flush. Blocks that are in place are left alone.

The **Blocked** list in **List** shows the last check of each block: in place, missing and set again, or missing and not fixable (for example when sudo now asks for a password), with the reason. A notification says when blocks had to be set again, and when they could not be checked. Checking needs the same as blocking: a root login or sudo without a password.

It refuses to block:

- private and reserved addresses,
- the address Termix connects to the host from, which would lock Termix out,
- your own address and the host's own addresses,
- anything in **Never block** in the plugin settings.

Blocked addresses are listed at the bottom of the tab and in **List** under **Blocked**, where **Unblock** removes the rules again. Blocking also works from Automations as **Block an address**.

## Alerts

All alerts go through the Alerts plugin to the host's owner.

- **Alert on a login after failed attempts** (urgent): an address logs in over SSH after failing to log in five or more times in the 24 hours before. Either someone mistyped their own password, or the password was guessed. Once a day per address; addresses on **Never block** are left out. The logins list in the side panel marks such logins too.
- **Alert on changes to who may get in**: a new account that can log in, a new key in an `authorized_keys` file (with its comment), a new member of `sudo`, `wheel` or `admin`, a second account with user id 0 (urgent), or changed sudo rules. The first reading of a host only learns what is there. Accounts and keys that go away are listed in **Security** but send nothing.
- **Alert above attempts per hour** sends an alert when a host gets that many failed logins (SSH, mail and web apps) in one hour, at most every 6 hours per host. Scans and firewall drops don't count, since they come in floods. 0 turns it off.
- **Alert on targeted attacks**: one address tries more than one service of a host within a day (SSH and the web server, mail and a web app). Once a day per address, at most three per reading; known scanners and the allow list are left out.
- **Alert on newly open risky ports**: a database, cache, remote desktop or admin port starts to answer the internet, or Docker publishes a port past ufw or firewalld (urgent for the riskiest ones). The first reading of a host only learns what is open; a port warns once.
- **Alert on a login from a new country**: a successful SSH login from a country no login to that host came from before. The first reading of a host only learns where logins usually come from.
- **Alert when real accounts are attacked**: an account that exists on the host, other than root, gets five or more wrong passwords in one reading. Once a day per account.
- **Milestones**: a short note when the attempts counted on your hosts pass a round number (1,000, 10,000, 100,000 and so on).
- **Weekly report**: every Monday from 07:00 UTC, a summary of the last seven days for each owner of watched hosts: attempts against the week before, the top countries, the busiest host and the new blocks. The first report comes the Monday after installing.

### Quiet times

The bell in the header turns warnings off for a while, on one host or all of them: for an hour, 4 hours, a day or a week, with a reason like "Pentest by Acme". Readings, blocks, the lists and the weekly report go on; only the warnings and notices about the hosts stay quiet. The bell is crossed out while a quiet time covers what the tab shows, and the list in it ends one early. Setting one needs the right to block addresses.

## Records

The side panel shows how many attempts Doorman counted since it started on the hosts you see, how far it is to the next milestone, the busiest day in the time it keeps, and the attacker of the day. With an SSH tarpit, a second tile adds up the time bots wasted there, how many came, and who got stuck longest.

**The year** below it shows the last twelve months as a square per day, deeper red the busier the day was compared with the others. The days are counted as the hosts are read and kept apart from the attempts, so they go back further than **Keep attempts for (days)**; the first time, they start from the attempts Doorman still keeps. Point at a day for its count.

## Privacy

The IP to country and IP to network operator tables and the list of known scanners ship with the plugin, so no address is ever sent anywhere. The **Look up** links on an address's page only open in your browser when you click them. The plugin only reads logs on your hosts; it changes nothing on them unless you block an address, set a country rule or lift a fail2ban or CrowdSec ban. Attempts are kept for 30 days, or as long as **Keep attempts for (days)** says.
