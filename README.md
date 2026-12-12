<div align="center">

<h1>Doorman</h1>

<p>A Termix plugin that shows who knocks on your servers, live on a turning globe, and keeps the door shut.</p>

<p>Developed by <a href="https://github.com/panic-Patrick">NurPanic</a></p>

</div>

<br />

![Doorman as a globe: countries colored by attempts, arcs to the watched servers and the top lists](docs/images/globe.png)

![Doorman as a flat world map](docs/images/map.png)

![The list of attackers without a map: country, network operator, attempts, what they tried, hosts and blocks](docs/images/list.png)

![Time lapse on the globe, with the weekday by hour heat map next to it](docs/images/lapse.png)

![Campaigns: groups of addresses that tried the same user names or paths](docs/images/campaigns.png)

![Addresses that tried more than one service of the same hosts: likely after you, not just sweeping the internet](docs/images/targeted.png)

![The security check of each host: SSH settings, ports open to the internet and Docker ports past the firewall, waiting updates, who is logged in and what changed](docs/images/security.png)

![What attackers tried and typed in a Cowrie honeypot: user names, passwords, pairs and commands](docs/images/honeypot.png)

![Countries: block whole countries, or let only some reach SSH](docs/images/countries.png)

<p align="center">
  <img src="docs/images/address.png" width="620" alt="Everything about one address: its hosts, what it tried and typed in a honeypot, links to look it up, and a note" />
</p>

<p align="center">
  <img src="docs/images/dashboard.png" width="620" alt="The Doorman card on the Termix dashboard" />
</p>

![Live mode in the presentation view: arcs as attempts arrive and a ticker of the latest ones](docs/images/live.png)

![The globe in the Matrix colors with arcs as packets of dots](docs/images/themes.png)

<p align="center">
  <img src="docs/images/setup.png" width="520" alt="The setup step Termix shows right after installing: hosts to watch, what to read and the settings for the whole install" />
</p>

<sub>Screenshots with sample data.</sub>

<br />

## What it does

Doorman reads failed logins and scans from the logs of the hosts you turn it on for, every few minutes and
over SSH. It finds each address's country offline, colors the countries deeper the more attempts came from them
and draws an arc from there to your server, on a turning globe or a flat world map.

It works on any Linux server, with or without Docker or systemd, and finds what to read by itself:

- **SSH**: wrong passwords, unknown users, clients that give up and scanners, from the journal, `auth.log`,
  `secure` or `messages`
- **Web servers**: 4xx scans (`/wp-login.php`, `/.env`...) in nginx, Apache and Caddy logs, and in Traefik,
  nginx, Caddy, Apache and OpenResty containers
- **Mail servers**: failed logins on Postfix, Dovecot and Exim
- **Web apps**: failed logins on Vaultwarden, Gitea, Forgejo, Home Assistant, Jellyfin, Nextcloud and Proxmox VE
- **Firewall**: packets ufw, firewalld or iptables dropped and logged, by port
- **SSH tarpits**: bots caught in endlessh, and how long they stayed
- **Honeypots**: the user names, passwords and commands attackers try in a Cowrie honeypot, on the host or in
  Docker
- **Your own sources**: any container, log file or systemd unit, with a pattern

Setup is one step: right after installing, Termix asks which hosts to watch and what to read, and sets it for
all of them at once.

Turn on **Live** and each attempt shows up about a second after the host logged it: an arc flies in and a
ticker lists it, and the map shows only what came in during the last 5 minutes, with a soft ping per attempt if
you like. **Presentation** shows just the globe and the ticker, for a second screen or a wall display.

**List** shows every attacker without a map: country, network operator, attempts, what it tried, which hosts,
when, and whether it is blocked, searchable and sortable. Next to it:

- **Targeted**: addresses that went after more than one service of your hosts, like SSH and the web server
- **Networks** and **campaigns**: busy networks, and many addresses trying the very same user names or paths,
  blocked in one go
- **Honeypot**: the user names, passwords and commands attackers try in Cowrie
- **Security**, per host: the SSH settings, the ports that answer the internet (with Docker's ports that slip past
  ufw), waiting updates, who is logged in right now and who may get in
- **Countries** and **Blocked**: country rules, and all blocks with their method, how long they last and a button
  to lift them, next to what fail2ban and CrowdSec banned

Everything exports as CSV or as a plain blocklist for other firewalls. Click any address for everything about it,
with a note, tags like "Pentest" and links to look it up on AbuseIPDB, GreyNoise, Shodan and others.

**Hide scanners** leaves out known research scanners like Censys and Shadowserver, which knock on every server, so
what remains is aimed at you.

Next to the globe you get the attempts over time, a weekday by hour **heat map**, the top countries, network
operators, user names, paths, ports and addresses, and every successful SSH login, so an odd one stands out.
**Time lapse** plays the whole time range on the globe, at half to four times the speed and in a loop if you
like. **Records** count every attempt since the start, with the busiest day, the attacker of the day and
milestones, and **The year** shows twelve months as a square per day. **Look** paints the globe in Matrix, Amber,
Arctic or Inferno colors and lets the arcs fly as comets, beams, packets or sparks.

Termix's dashboard gets a Doorman card, the host list a badge with each host's attempts of the day (red
when they jump), and the host menu **Show attacks**.

Found an address you've had enough of? Press **Block**, for an hour, a day, a week, a month or for good. Attack
Globe drops every packet from it on that host with ufw (when it is active) or iptables, including ports Docker
publishes, and you can unblock it from the same tab. Whole networks can be blocked too, and **Block
automatically** does it for you once an address tries too often. After a restart of the host, Doorman
checks its blocks and sets missing ones again. It never blocks the address Termix connects from, your own
address, the host's own addresses or anything on the allow list.

**Countries** blocks whole countries on a host, or lets only some reach SSH ("SSH only from Germany"), with
nftables (or ipset) and the offline country table, nothing to install by hand. Termix, your own address and local
networks always stay allowed.

Alerts tell you when someone logs in right after failing to (a guessed password), when a new account, SSH key,
sudo member or root account shows up, when one address goes after several services of a host, when a database or
admin port starts to answer the internet, when a host gets flooded, when someone logs in from a country no login came
from before, and when an account that really exists on the host gets wrong passwords. Quiet times turn them off
for a maintenance or a pentest. Every Monday a short weekly report follows.

IP to country, network operator and scanner lookups happen offline: nothing leaves your server. The look up
links on an address's page only open in your browser when you click them. See [docs/index.md](docs/index.md) for the
details.

## Install

1. In Termix, open the Plugins tab and install **Doorman** (from the community registry, or from a
   `.tmxplug` file with plugin developer mode on).
2. Right after installing, Termix shows the Doorman setup step: pick the hosts, what to read on them and
   the settings for the whole install, all at once. **Next** saves it and reads the logs for the first time.
3. Open **Doorman** from the sidebar. The first round reads the last 24 hours.

Skipped the step? The tab opens with the same setup while no host is watched, and its header has a settings
button to run it again. Single hosts can still be changed in the host editor.

Reading logs works best as root: a root login, or a login user with passwordless sudo and **Use sudo** on.
Blocking always needs root.

## Capabilities

| Capability                       | Why                                                                    |
| -------------------------------- | ---------------------------------------------------------------------- |
| `hosts:read`                     | Find the hosts with Doorman turned on                                  |
| `ssh:connect`, `credentials:use` | Read logs on those hosts, and block addresses when asked               |
| `users:impersonate`              | Read each host in the background as its owner, with the owner's access |
| `db:own`, `kv:own`               | Keep attempts, blocks and where each log was read up to                |
| `files:own`                      | Read the IP tables that ship in the plugin's folder                    |
| `network:serve`, `ui:surface`    | The tab and its API                                                    |
| `notify:send`                    | Alerts, automatic blocks and the weekly report                         |
| `operations:provide`             | Actions for Automations, the CLI and the phone app                     |

The plugin makes no network calls of its own.

## Develop

```bash
npm install
npm test
npm run typecheck
npm run validate
npm run build
npm run pack          # doorman-<version>.tmxplug
npx termix-plugin dev --server http://localhost:30001 --key tmx_your_key
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the data files and [AGENTS.md](AGENTS.md) for how it is put together.

## Data and licenses

- IP to country data: [ip-location-db](https://github.com/sapics/ip-location-db) (geo-whois-asn-country),
  based on data from the [NRO](https://www.nro.net/), CC BY 4.0.
- IP to network operator data: [ip-location-db](https://github.com/sapics/ip-location-db) (iptoasn-asn),
  based on [IPtoASN](https://iptoasn.com/), PDDL 1.0.
- Map: [Natural Earth](https://www.naturalearthdata.com/) through
  [world-atlas](https://github.com/topojson/world-atlas), public domain.
- Bundled libraries: d3-geo, d3-array, topojson-client and lucide-react, ISC License.

See [NOTICE](NOTICE).

## Developer

Doorman is developed by **[NurPanic](https://github.com/panic-Patrick)**. Bugs and ideas are welcome as [issues](https://github.com/panic-Patrick/termix-plugin-doorman/issues).

## License

Copyright (C) 2026 [NurPanic](https://github.com/panic-Patrick)

Doorman is free software under the [GNU General Public License version 3](LICENSE) (GPL-3.0-only),
with additional terms under section 7 of the GPL. They are set out in [NOTICE](NOTICE):

- Whoever passes on Doorman or a version based on it keeps the credit to NurPanic: in the
  copyright notices of the source files, in the `author` field of `manifest.json`, in the credit and
  license notice the plugin shows in its interface, and in the README or main documentation, with a
  link to the original project at <https://github.com/panic-Patrick/termix-plugin-doorman>.
- A changed version is marked as changed, for example "based on Doorman", and does not pose as the
  original.
