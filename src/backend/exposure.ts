/*!
 * Doorman, a Termix plugin. Copyright (C) 2026 NurPanic.
 * https://github.com/panic-Patrick/termix-plugin-doorman
 * SPDX-License-Identifier: GPL-3.0-only
 * Licensed under the GNU GPL version 3 with additional terms under section 7
 * (author attribution). See LICENSE and NOTICE. Keep this notice.
 */
import { isPublicIp, parseIp } from "./ip.js";
import type { CollectOutput, DockerPublish, ListenEntry } from "./parse.js";
import type { ExposedPort, HostExposure, PortReach } from "../shared/types.js";

type Level = NonNullable<ExposedPort["level"]>;

/**
 * Services that should not answer the whole internet, by port: databases,
 * caches, remote desktops, admin APIs. Web, mail and SSH ports are fine.
 */
export const PORT_RISKS: Record<string, { service: string; level: Level }> = {
  "tcp/21": { service: "FTP", level: "medium" },
  "tcp/23": { service: "Telnet", level: "high" },
  "tcp/111": { service: "rpcbind", level: "medium" },
  "udp/111": { service: "rpcbind", level: "medium" },
  "tcp/135": { service: "MS RPC", level: "high" },
  "tcp/139": { service: "NetBIOS", level: "high" },
  "udp/161": { service: "SNMP", level: "high" },
  "tcp/445": { service: "SMB", level: "high" },
  "tcp/873": { service: "rsync", level: "medium" },
  "tcp/1433": { service: "SQL Server", level: "high" },
  "tcp/1521": { service: "Oracle DB", level: "high" },
  "tcp/1883": { service: "MQTT", level: "medium" },
  "udp/1900": { service: "SSDP", level: "medium" },
  "tcp/2049": { service: "NFS", level: "high" },
  "tcp/2375": { service: "Docker API", level: "high" },
  "tcp/2376": { service: "Docker API (TLS)", level: "medium" },
  "tcp/2379": { service: "etcd", level: "high" },
  "tcp/2380": { service: "etcd", level: "high" },
  "tcp/3000": { service: "Grafana or dev server", level: "low" },
  "tcp/3306": { service: "MySQL/MariaDB", level: "high" },
  "tcp/3389": { service: "RDP", level: "high" },
  "tcp/4369": { service: "Erlang epmd", level: "medium" },
  "tcp/5000": { service: "Docker registry or dev server", level: "low" },
  "tcp/5432": { service: "PostgreSQL", level: "high" },
  "tcp/5601": { service: "Kibana", level: "medium" },
  "tcp/5672": { service: "RabbitMQ", level: "medium" },
  "tcp/5900": { service: "VNC", level: "high" },
  "tcp/5901": { service: "VNC", level: "high" },
  "tcp/5984": { service: "CouchDB", level: "high" },
  "tcp/6379": { service: "Redis", level: "high" },
  "tcp/6443": { service: "Kubernetes API", level: "medium" },
  "tcp/7001": { service: "WebLogic", level: "medium" },
  "tcp/8086": { service: "InfluxDB", level: "high" },
  "tcp/8200": { service: "Vault", level: "medium" },
  "tcp/8500": { service: "Consul", level: "high" },
  "tcp/9000": { service: "PHP-FPM, Portainer or MinIO", level: "medium" },
  "tcp/9042": { service: "Cassandra", level: "high" },
  "tcp/9090": { service: "Prometheus", level: "medium" },
  "tcp/9100": { service: "Node exporter", level: "medium" },
  "tcp/9200": { service: "Elasticsearch", level: "high" },
  "tcp/9300": { service: "Elasticsearch", level: "high" },
  "tcp/9443": { service: "Portainer", level: "medium" },
  "tcp/10250": { service: "Kubelet", level: "high" },
  "tcp/11211": { service: "Memcached", level: "high" },
  "udp/11211": { service: "Memcached", level: "high" },
  "tcp/15672": { service: "RabbitMQ admin", level: "medium" },
  "tcp/27017": { service: "MongoDB", level: "high" },
  "tcp/27018": { service: "MongoDB", level: "high" },
  "tcp/50070": { service: "Hadoop", level: "high" },
};

/** Ports that are meant to be open, named so the list reads well. */
const KNOWN: Record<string, string> = {
  "tcp/22": "SSH",
  "tcp/25": "SMTP",
  "tcp/53": "DNS",
  "udp/53": "DNS",
  "tcp/80": "HTTP",
  "tcp/110": "POP3",
  "tcp/143": "IMAP",
  "udp/123": "NTP",
  "tcp/443": "HTTPS",
  "udp/443": "HTTP/3",
  "tcp/465": "SMTPS",
  "tcp/587": "Submission",
  "tcp/993": "IMAPS",
  "tcp/995": "POP3S",
  "tcp/2222": "SSH",
  "udp/51820": "WireGuard",
  "udp/1194": "OpenVPN",
  "tcp/1194": "OpenVPN",
  "udp/41641": "Tailscale",
};

const LEVEL_ORDER: Record<string, number> = { high: 0, medium: 1, low: 2 };

/** How far an address an app is bound to can be reached. */
export function reachOf(address: string): PortReach {
  if (address === "*") return "all";
  const ip = parseIp(address);
  if (!ip) return "local";
  if (ip.family === 4 ? ip.text.startsWith("127.") : ip.text === "::1")
    return "local";
  return isPublicIp(ip) ? "public" : "private";
}

/** What a port usually is and how risky it is to leave it open. */
export function riskOf(
  proto: "tcp" | "udp",
  port: number,
): { service: string | null; level: ExposedPort["level"] } {
  const key = `${proto}/${port}`;
  const risk = PORT_RISKS[key];
  if (risk) return risk;
  return { service: KNOWN[key] ?? null, level: null };
}

/**
 * Builds what a host answers on from outside: the ports bound to every or a
 * public address, and those Docker publishes. Docker writes its own
 * firewall rules ahead of ufw and firewalld, so a published port answers
 * even when the firewall says no, unless DOCKER-USER filters it.
 */
export function buildExposure(
  out: Pick<
    CollectOutput,
    "portsVia" | "listen" | "dockerPorts" | "firewall" | "dockerUser"
  >,
  now: number,
): HostExposure | null {
  if (out.portsVia === null) return null;
  const firewall =
    out.firewall?.ufw === "active"
      ? "ufw"
      : out.firewall?.firewalld === "running"
        ? "firewalld"
        : null;
  const dockerFiltered = (out.dockerUser ?? 0) > 0;
  const published = new Map<string, DockerPublish>();
  for (const p of out.dockerPorts ?? [])
    published.set(`${p.proto}/${p.port}`, p);
  const ports: ExposedPort[] = [];
  let internal = 0;
  const seen = new Set<string>();
  const add = (
    l: ListenEntry,
    container: string | null,
    process: string | null,
  ) => {
    const reach = reachOf(l.address);
    if (reach === "local" || reach === "private") {
      if (!container) internal += 1;
      return;
    }
    const key = `${l.proto}/${l.port}`;
    if (seen.has(key)) return;
    seen.add(key);
    const { service, level } = riskOf(l.proto, l.port);
    ports.push({
      proto: l.proto,
      port: l.port,
      address: l.address,
      reach,
      process,
      service,
      level,
      container,
      // Web and mail ports are meant to be public: only the others count.
      bypass: !!container && !!firewall && !dockerFiltered && !KNOWN[key],
    });
  };
  for (const p of out.dockerPorts ?? [])
    add(
      { proto: p.proto, port: p.port, address: p.address, process: null },
      p.container,
      "docker-proxy",
    );
  for (const l of out.listen) {
    const pub = published.get(`${l.proto}/${l.port}`);
    // Docker's proxy listens for each published port: name the container.
    add(
      l,
      pub && reachOf(pub.address) !== "local" ? pub.container : null,
      l.process,
    );
  }
  ports.sort(
    (a, b) =>
      (LEVEL_ORDER[a.level ?? ""] ?? 3) - (LEVEL_ORDER[b.level ?? ""] ?? 3) ||
      Number(b.bypass) - Number(a.bypass) ||
      a.port - b.port,
  );
  return {
    ports: ports.slice(0, 120),
    internal,
    firewall,
    dockerUser: out.dockerUser,
    read: out.portsVia !== "none",
    at: now,
  };
}

/** A stable key for a risky open port, to notice new ones. */
export function riskyKeys(exposure: HostExposure | null): string[] {
  return (exposure?.ports ?? [])
    .filter((p) => p.level === "high" || p.level === "medium" || p.bypass)
    .map((p) => `${p.proto}/${p.port}${p.bypass ? "+docker" : ""}`);
}
