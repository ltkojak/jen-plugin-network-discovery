# Network Discovery — Jen Plugin

Scan your subnets and account for every device on them. Finds every live host on a subnet, records its MAC where the network allows it, and names what each one is — a Kea lease or reservation, the subnet's own gateway/DNS/Kea/Jen addresses, an IPAM Lite entry, a device Jen has seen before, or one you marked known — so only what's genuinely unaccounted for is *unknown*, and a Jen alert fires only for an unknown device the previous scan hadn't seen.

> **Sweeps IPv4 only.** The scan covers IPv4 subnets: an IPv6 prefix is far too large to scan, and nothing in this plugin ever tries (a source test refuses any walk of an IPv6 prefix, any IPv6 probe and any multicast address). For IPv6 there is a **passive view** (1.5.0, Jen 7.4.0, shown while IPv6 is on in Jen) under **Network → Discovery → IPv6 on the network**: the hosts kea-dhcp6 knows (its leases and reservations) beside the IPv6 neighbor table of the Jen host (`ip -6 neigh show`). It sends nothing. A device in the neighbor table that kea-dhcp6 does not know is marked *On the network, not from DHCP*, with its hardware address and, where Jen knows an IPv4 client of the same hardware address, a link to it. A link-local address (`fe80::/10`) is shown as such beside the device's known addresses and is never counted as a device of its own.

## Requirements

- [Jen](https://github.com/ltkojak/jen-kea) v7.3.0 or later (v1.3.x runs on 5.68.0+)
- `nmap` on the Jen host. Jen's Docker image already has it. On a systemd host Settings → Plugins offers a superadmin an **Install nmap** button (through Jen's root-run plugin service). On any other host that page shows the command and you run it yourself:
  ```bash
  sudo apt install nmap
  ```

## How a scan works

Jen runs as an unprivileged service user, so nmap can't send raw packets — `nmap -sn` degrades to TCP connect() probes (ports 22, 80, 443, 445, 3389, 8080, 8443, 9100) and reports no MAC addresses. The plugin compensates:

- **On a subnet the Jen host is directly attached to**, each probe makes the kernel ARP for the target first, and every host that exists answers ARP whether or not it answers TCP. Right after the sweep the plugin reads the kernel neighbour table (`ip -4 neigh`): every freshly-reachable entry in the subnet is a found host, with its MAC, even if nmap itself saw nothing.
- **On a routed subnet** there are no neighbour entries, so only hosts answering one of the probed ports are found, without MACs.

The MAC is what makes the cross-reference reliable: a known device whose lease IP changed since the last scan is still recognised by MAC instead of being flagged every time.

## What a host is

Each found host gets one status, first match wins: `lease` (an active Kea lease, by IP or MAC) → `reservation` (a Kea host reservation, this subnet's or a global one) → `infrastructure` (the gateway, DNS servers, the Kea server, the Jen host, network/broadcast — from Jen's subnet context) → `ipam` (an IPAM Lite static/planned entry, when that plugin is installed) → `device` (a device Jen has seen before with no lease right now) → `known` (marked "I know this one") → `unknown`. Only `unknown` alerts. Vendor and device type come from Jen's OUI table.

A scan that cannot read one of those sources stops (since 1.3.5): the job is an error that names the read that failed, nothing is stored and no alert is sent, and the last scan that completed stays the one the next scan is compared with. Every one of those reads, Jen's devices table and the Jen host's neighbor table included, is asked once before nmap runs (since 1.3.6), so a scan that cannot be judged does not scan the subnet at all. "IPAM Lite is not installed" and "the Jen host has no `ip` command" are empty answers, not failures. A scan needs IPAM Lite 1.4.0 or later when IPAM Lite is installed; with an older one, or with its table damaged, each scan ends as an error job that names IPAM Lite's entries, and nothing is alerted. Which known-hosts entry covers a host is one rule for the scan and for every page: an entry for its MAC, for its address, or for the pair.

## Features

- Per-subnet scan cards with **Scan Now** and **View Results** at the right of each card's header (since 1.3.7), the last scan's time and host count under them, the unknown count, and the reason if a scan failed. Until a subnet has been scanned the page opens with a **Getting started** card: the first step, what Discovery then does by itself, and where its alert is set
- Manual scan per subnet (background, auto-refreshing) and **scheduled scans** (superadmin; every 6/12/24 h or weekly, through Jen's periodic-job hook); a second scan of a subnet already mid-scan is refused; subnets larger than a /20 are refused with a reason and the nmap timeout scales with the subnet
- Results page: IP, hostname/label, vendor, MAC, status (filter by any), what changed since the previous scan, CSV export, its own **Scan Now** button, and one link back to the Discovery page above the title; per host: **Mark Known** (never alert again, with a note; administrators who can see every subnet), **create reservation** (prefilled), **add IPAM entry**
- Keeps the last 3 scans per subnet
- Fires its own "Rogue Device" alert (opt a channel into it under Settings → Alerts) — only for *unknown* hosts the previous scan hadn't seen, compared by MAC so an IP hop doesn't re-alert; the alert lists hostname, vendor and MAC. A new unknown also writes a `discovery.unknown` event to Jen's Timeline
- Discovered hosts show up in Jen's global search by MAC, IP, hostname, label or vendor, with when they were last seen
- **On the Investigation page** (Jen 5.68.0): a card under "What else Jen knows" with what the newest scan of each subnet found on a client's MAC or addresses - status, vendor, device type, the name seen; a host nothing accounts for is a "Needs a look" card
- Respects Jen subnet access control — restricted users only see and scan their assigned subnets; scanning needs an admin, and viewers are read-only. The known list applies to every subnet Jen scans, so marking or forgetting a host needs an administrator who can see every subnet (an admin scoped to some subnets sees the Known and Forget buttons removed and is refused if the request is made anyway; since 1.2.2)
- Every result row that names a client carries Jen's **Investigate** action (the MAC, or the address for a host with none)
- All times the schedule depends on are written and compared in UTC (`UTC_TIMESTAMP()`), whatever zone the database session is in
- **Recorded, not displayed**: `nd_known_hosts.added_by` (the account that marked a host known) is written for the audit trail and is not shown anywhere on the page; there is no migration to drop it

## Installation

Open Jen → **Settings → Plugins** and click **Install** next to Network Discovery. Jen downloads the release pinned in its plugin registry, verifies its checksum, and enables it; restart Jen when prompted.

To install by hand instead (a checkout without registry access), unzip `plugin.zip` from the release tag you want into `/var/lib/jen/plugins/network-discovery/`, then enable it from Settings → Plugins and restart Jen.

## Development

`python3 tools/verify.py --build` rebuilds `plugin.zip` deterministically from the tree and runs the same checks CI runs on every push and tag: the zip matches the tree byte-for-byte, no template carries an inline event handler, an inline `style=` attribute or an un-nonce'd `<script>` (Jen's CSP executes neither), `manifest.json`'s version matches the top `CHANGELOG.md` entry, and `plugin.py` compiles and passes ruff. The committed `plugin.zip` is the artifact Jen installs, so rebuild it in the same commit as any change.

## Version History

See [CHANGELOG.md](CHANGELOG.md).

## License

GPL v3 — Copyright 2026 Matthew Thibodeau
