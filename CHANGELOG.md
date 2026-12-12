# Changelog

## 1.0.0

### Added

- A turning globe or a flat world map, with countries colored deeper the more attempts came from them and arcs to your servers
- Live mode: every attempt about a second after the host logged it, with a ticker, a soft ping per attempt and a presentation view for a second screen
- A time lapse of the whole time range, with a slider, ½× to 4× and a loop
- Look: the Termix theme or the globe's own Matrix, Amber, Arctic and Inferno colors, and arcs as comets, beams, packets or sparks
- Next to the globe: the attempts over time, a weekday by hour heat map, top countries, network operators, user names, paths, ports and addresses, successful SSH logins, records, milestones and a year view with a square per day
- Reads SSH from the journal, auth.log, secure or messages
- Reads web scans in nginx, Apache and Caddy logs and in Traefik, nginx, Caddy, Apache and OpenResty containers
- Reads failed logins on Postfix, Dovecot and Exim, and on Vaultwarden, Gitea, Forgejo, Home Assistant, Jellyfin, Nextcloud and Proxmox VE
- Reads packets the firewall dropped and logged
- Reads endlessh tarpits, with the time bots wasted there, and Cowrie honeypots, with the user names, passwords and commands attackers try
- Reads your own sources: a container, a log file or a systemd unit, with a pattern
- Finds what to read by itself on any Linux server, on the host and in Docker; log files are read from where the last round stopped
- A list of every attacker without a map: country, network operator, attempts, what it tried, which hosts and whether it is blocked, searchable and sortable by every column
- Targeted, in the list: addresses that tried more than one service of your hosts
- Networks and campaigns: busy networks, and groups of addresses that try the same user names or paths, blocked in one go
- Honeypot: what attackers guess and type in Cowrie
- Security, per host: the SSH settings, the ports open to the internet with Docker ports past ufw or firewalld, waiting updates, who is logged in right now, who may get in and what changed, with Check now
- A page for every address with its history, the services it tried, the commands it typed, a note and tags, look up links and the allow list one click away
- Hide scanners: known research scanners like Censys and Shadowserver, recognized offline, left out everywhere at one click
- Exports as CSV and as plain blocklists
- Block an address or a network for a set time or for good, with ufw or iptables, Docker ports included
- Automatic blocking of addresses that try too often or try root; tarpit and honeypot visitors don't count
- Countries: block whole countries on a host, or let only some reach SSH, with nftables or ipset, installed after asking when neither is there
- Blocks and country rules are set again after a restart; Termix, your own address, the host and the allow list are never blocked
- fail2ban and CrowdSec bans in the list, lifted with one click
- Alerts on a login right after failed attempts, new accounts, SSH keys, sudo members and root accounts, targeted attacks, newly open risky ports, floods, logins from a new country and attacks on real accounts
- Quiet times, milestones and a weekly report
- Set up in one step right after installing, for all hosts at once
- A dashboard card, a badge with the day's attempts on each watched host and Show attacks in the host menu
- Actions for Automations, the CLI and the phone app
- IP to country, network operator and scanner lookups happen offline; the plugin makes no network calls of its own
