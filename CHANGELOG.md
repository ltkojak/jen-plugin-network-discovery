# Network Discovery Plugin — Changelog

## [1.5.2] - 2026-12-28

A patch release, for the light theme. `requires_jen` (7.4.0) and `plugin_api` (3) are unchanged. No migration.

### Readable in the light theme

The link in the note about IPv6 on the overview measured 3.8:1 against its blue box; it is now the theme's ink for that box, underlined. The yellow warning text of the plugin's pages (the scan's warning line, the warning counts and the IPv6 view's) now uses the theme's warning ink.

## [1.5.1] - 2026-12-26

A documentation release: the code is that of 1.5.0 apart from comments and one log message. `requires_jen` (7.4.0) and `plugin_api` (3) are unchanged. No migration.

### Corrected: the two plugins cannot be updated in either order

The entry for 1.5.0 said that this plugin and IPAM Lite could be updated in either order. That holds for this version with an older IPAM Lite, not the other way about: a copy of this plugin from before 1.5.0 reads IPAM Lite 1.10.0's IPv6 entries as entries of the IPv4 subnet with the same number. Update this plugin before IPAM Lite 1.10.0, or at the same time. A copy installed from Settings, Plugins that is older than the one Jen ships no longer runs in its place from Jen 7.4.0-beta.5: the newer of the two is loaded.

### Fixed: "neighbor" is spelled one way

The README and one log message said "neighbour"; the pages have always said "neighbor".

## [1.5.0] - 2026-12-25

Network Discovery gains a passive view of IPv6. It needs Jen 7.4.0 (`requires_jen`), where a plugin can read kea-dhcp6's leases and reservations; `plugin_api` (3) is unchanged and there is no migration. With IPv6 off in Jen nothing changes: the page is byte for byte the page of 1.4.0 and the IPv6 page does not exist (404).

### Added: IPv6 on the network, a passive view

An IPv6 prefix cannot be swept: a single /64 holds more addresses than any scan could visit. So this is not a scan. The new page (**Network → Discovery → IPv6 on the network**, shown while IPv6 is on in Jen) puts two things Jen can already read side by side: what kea-dhcp6 knows (its current leases and its reservations, through Jen) and the IPv6 neighbor table of the Jen host (`ip -6 neigh show`, one command with a fixed argument list, run as the same unprivileged user that reads the IPv4 neighbor table; no new privilege). It sends nothing and stores nothing; it is computed when the page is opened.

A device in the neighbor table that kea-dhcp6 does not know is the finding: "On the network, not from DHCP", with its hardware address. Where Jen knows an IPv4 client of the same hardware address (a lease or a reservation), the row links to it and the device is not counted as unknown. A device kea-dhcp6 knows shows its lease or reservation, and whether the neighbor table has it too. A lease kea-dhcp6 holds only by DUID is joined to its neighbor entry by the address. A delegated prefix is shown with its length. Every row carries the Investigate link.

A link-local address (`fe80::/10`) is shown as such beside the device's known addresses, and is never counted as a device of its own when the same hardware address has a known address. A hardware address seen only at a link-local address is listed and marked so.

### The page is scoped by the IPv6 subnet, before anything is matched

An account restricted to some subnets sees the leases, reservations and neighbor entries of the IPv6 subnets it may see and nothing of the rest: a row is never built from a fact the account may not see. An address in no IPv6 subnet Jen knows, and a device seen only at a link-local address, is for accounts that see every subnet.

### When something could not be read

If Jen could not read what kea-dhcp6 holds, a device on the network is listed as "On the network" and is not called "not from DHCP", and the page says why. If the neighbor table could not be read, the page says so and lists what kea-dhcp6 knows. A failed read is never taken for "none".

### Never a sweep

A source test (`tests/test_q285_plugins_pure.py::TestDiscoveryNeverSweeps`, in Jen's tree) refuses, in this plugin, any network object of IPv6, any `.hosts()` walk of one, any `-6` handed to a command that is not `ip -6 neigh show`, any IPv6 socket and any multicast address.

### The read of IPAM Lite's entries names its family

From IPAM Lite 1.10.0 its table also holds entries of IPv6 subnets. An IPv6 subnet id and an IPv4 subnet id are two numberings, and a scan is of an IPv4 subnet: with IPAM Lite 1.10.0 installed, an entry for an address in IPv6 subnet 1 would have been read as an entry of IPv4 subnet 1, and a scanned host could have been classified by it. The read a scan is judged against now asks for IPv4 (`family=4`). An IPAM Lite before 1.10.0 has no such column (MySQL error 1054) and holds IPv4 only; there the read falls back to the one it always was, so this version works beside an older IPAM Lite. (Corrected in 1.5.1: that does not let the two be updated in either order. Update this plugin before IPAM Lite 1.10.0 or at the same time, because an earlier copy of this plugin reads IPAM's IPv6 entries as IPv4 ones.) Any other failure of the read is still a failed read, and a scan stops on it as before.

## [1.4.0] - 2026-12-05

Network Discovery reads Kea's leases and reservations through Jen (7.3.0) and no longer from Kea's MySQL tables. It works where Kea keeps them in PostgreSQL, in a lease file or in its configuration file, and not only where Kea uses MySQL. No scan, classification or alert logic changed. `plugin_api` (3) and every migration are unchanged.

### Changed: the scan asks Jen for the leases and the reservations

The scan checks every host it finds against Kea's current leases and reservations for the subnet. It used to read the `lease4` and `hosts` tables of Kea's MySQL database itself. It now asks Jen for the current leases of the subnet and for every IPv4 reservation, and keeps the same rows as before: a lease that has an address or a hardware address, and the reservations of this subnet and the global ones, where a hardware address counts only when the reservation is identified by one. What counts as a current lease is Jen's one definition, not a copy kept in the plugin.

On an install where Kea keeps its reservations in its configuration file, the scan now also sees those reservations. On a MySQL install the reservations kept in Kea's configuration file are seen as well as the ones in the table.

A read that fails is handled as it was: a page that reads Kea gets an empty answer, and a scan stops with "Kea's leases and reservations" named as what could not be read, rather than judging hosts against nothing.

### Changed: requires Jen 7.3.0

`requires_jen` is 7.3.0, the first Jen that answers these two questions for every place Kea can keep them. The manifest declares `kea_stores` as `sql` and `api`.

## [1.3.7] - 2026-11-22

The changes to Discovery's two pages and to its description that came out of the look over Jen's pages on 7.2.0-beta.5 (V30, V52, V54, and that report's additions 4 and 11). No scan, classification or alert logic changed. `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged.

### Changed: Scan Now and View Results are in each card's header, under one label (V30, addition 11)

The results page of a subnet that had never been scanned said *No scan data yet. Run a scan from the Discovery page.* while it carried a scan button of its own, named **Re-scan**, which is the wrong word before a first scan. The Discovery page it pointed to did have the button, at the bottom of each subnet's card under the numbers, named **Scan Now** before a first scan and **Re-scan** after one. On a host where nmap is missing no card draws the button, which is how the look-over came to report that the page has none.

The button is now **Scan Now** on both pages and at every time. On the Discovery page it sits at the right of each subnet card's header with **View Results** beside it, and under them the card says what the last scan was: *Last scan 2026-11-21 14:02 UTC: 37 hosts*, *Never scanned*, or that the scan failed. The card's body keeps the count of unknown hosts; the host count and the time are no longer printed a second time there. While a scan of that subnet is queued or running the header says so and has no Scan Now button, as before. The button is drawn for the accounts and in the states the scan route accepts, as before: an admin, with nmap present, on a subnet that is not too large to scan. View Results is drawn once a scan has finished or failed, also as before.

The results page's empty state names the button that is on it: *No scan data yet. Press Scan Now to run the first scan.* A viewer, who has no such button, reads *No scan data yet.*

### Added: the Discovery page says what to do first (addition 11)

Until one of the subnets on the page has been scanned, the page opens with a **Getting started** card of three steps: press Scan Now on a subnet; what Discovery then does by itself, which is to check every host it found against Kea's leases and reservations, the subnet's gateway, DNS, Kea and Jen addresses, IPAM Lite's entries, the devices Jen has seen and your known list, and to call what is left unknown; and that its "Rogue Device" alert, sent for an unknown device the previous scan had not seen, is set under Settings - Alerts, with a link for an admin. On a host without nmap, step 1 says that the button appears once nmap is installed; a viewer is told that scanning needs an admin.

The card goes away with the first scan job of any subnet on the page, whatever that job's state. It is decided from what the page had already read. If the scan jobs could not be read, the card is not shown: jobs that could not be asked for are not taken for no jobs.

The line under the page's title was *Scan subnets and account for every device on them — Kea, infrastructure, IPAM, the devices Jen has seen — before calling anything unknown.* It now reads *Scans a subnet, matches every host it finds against what Jen already knows, and reports the ones nothing accounts for as unknown.*

### Fixed: the description no longer promises that Settings can install nmap everywhere (V30)

The plugin's description ended *Needs nmap on the Jen host (Settings → Plugins can install it).* That is true on a systemd install only, where the Plugin Manager shows a superadmin an Install nmap button that hands the request to Jen's root-run plugin service. On any other host the Plugin Manager shows the command `sudo apt install nmap` and installs nothing, and Jen's Docker image has had nmap in it since Jen 5.65.10. The description now ends *Needs nmap on the Jen host: the Docker image has it, a systemd install can add it from Settings - Plugins, and anywhere else you install it yourself.* The notice on the Discovery page already said the right thing for each host and is unchanged.

### Changed: one way back from the results page, room for its table, labels and gaps (addition 4, V54, V52)

The results page had a **← Back** button in its row of buttons. It now has one link back, **← Network Discovery**, as its first element above the title, and the button is gone. The page tells Jen that it is a table page: Jen 7.2.0-beta.6 lets such a page grow to 1,800 px on a wide monitor, and an older Jen ignores the request.

Button labels are Title Case and name what they act on: **Export CSV** (was *CSV*), **Mark Known** (was *Known*), **Forget Host** (was *Forget*) and, on the Discovery page, **Save Schedule** (was *Save*). The export link is not drawn for a scan that found no host. On the Discovery page the rows of subnet cards were 32 px apart and the columns 16 px, because each card brought Jen's own 16 px bottom margin on top of the grid's gap; the gap is now 16 px both ways.

## [1.3.6] - 2026-11-21

One fix and one limit written down, both from the executing pass on Jen 7.2.0-beta.4 (BG3, BG5). `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged.

### Fixed: a scan that cannot be judged does not run nmap, for every read and not for four of the six (BG3)

1.3.5 said of the reads a scan is judged against: "They are asked once before nmap runs, so a scan that cannot be judged does not scan the subnet at all". That was true of four of them. The check before nmap asked for Jen's devices with no hosts in hand, and the devices table is asked one statement per MAC, so with no MAC it was not asked at all. The Jen host's neighbor table was read only after nmap had finished. With Jen's devices table unreadable, or with `ip neigh` failing or timing out, nmap swept the whole subnet, the job then ended as the error it should have started with, and the sweep was thrown away. A scheduled scan whose last job is an error is due again on the next tick, so that was a sweep of the subnet every 30 minutes for as long as the read kept failing. Nothing wrong was stored or sent in that time.

The check before nmap now asks all six: the four it asked, then one statement against the devices table, then the neighbor table. When one fails, nmap is not run and the job is the same error as before, with the same name for the read whether it failed before nmap or after it, for example *Could not read Jen's devices table - nothing was classified and no alert was sent. The next scan tries again.* The reads after nmap are unchanged, because a lease handed out or a neighbor learned while nmap ran has to be in the judging. A Jen host with no `ip` command at all is still an empty neighbor table and not a failure, before nmap as after it.

### Known limit: IPAM Lite older than 1.4.0 (BG5)

Not changed, and now written down. A scan needs IPAM Lite 1.4.0 or later when IPAM Lite is installed; with an older one, or with its table damaged, each scan ends as an error job that names IPAM Lite's entries, and nothing is alerted. Only a missing table (MySQL error 1146) is read as "IPAM Lite is not installed". A table without the `entry_status` column, or a view that cannot be read, is a read that failed, and a scan does not guess what such a table would have said. The IPAM Lite that Jen bundles always has the column.

### Tested

`tools/test_plugin.py` runs the real `_run_scan_job` with the devices table failing, with `ip` exiting non-zero and with `ip` timing out, and counts the nmap runs: none, where 1.3.5 ran one each time. With every read answering nmap runs once and the job completes; with no `ip` command the scan still runs. The error text for the devices table is compared between the check before nmap and the one after it.

## [1.3.5] - 2026-11-20

Four fixes from the audit of 1.3.4 (ND-1 to ND-4). `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged.

### Fixed: a scan that cannot read what it is judged against is an error, not a list of rogue devices (ND-1)

A found host is named by cross-reference: Kea's leases and reservations, the subnet's gateway and DNS servers from Kea's configuration, IPAM Lite's entries, Jen's devices, the known-hosts list, and the Jen host's neighbor table for the MAC. Every one of those reads answered a failure with "nothing there", and the scan went on. With the Kea database away for one statement, every leased host that Jen has no device record for was stored as `unknown` and a Rogue Device alert was sent for it. With Kea's API not answering, the gateway and the DNS servers were. With the known list unreadable, every host you had marked known alerted again. With `ip neigh` timing out once, every device was seen without its MAC, and the scan after it alerted a second time. The wrong statuses were also stored and became what the next scan was compared with.

A scan now stops when one of those reads fails. They are asked once before nmap runs, so a scan that cannot be judged does not scan the subnet at all, and again after it for the judging itself. The job is an error that says which read it was, for example *Could not read Kea's leases and reservations - nothing was classified and no alert was sent. The next scan tries again.* Nothing is stored, nothing is pruned, no alert and no Timeline event is sent, and the last scan that completed stays the one the next scan is compared with. Two answers are still "nothing there" and not a failure: IPAM Lite is not installed (its table does not exist), and the Jen host has no `ip` command at all.

One consequence to know: while Kea's API does not answer, scans of every subnet end in that error instead of producing results without a gateway.

### Fixed: the page and the scan agree on which hosts are known (ND-3)

A host marked known while the scan could not see its MAC (a routed subnet) is stored by its address. Once a scan did see its MAC, the scan still treated it as known, so it never alerted, while the results page, the card on the index page, the CSV and the Investigation card looked the host up by MAC alone and showed it as unknown, with a Known button instead of Forget. One function, `known_note`, is now the rule for both: an entry for the MAC, or for the address, or for the pair. Forget removes every entry that makes that row known, so an address-keyed entry can be forgotten from the row of a host that now has a MAC.

### Fixed: the Investigation card no longer shows another device's scan row (ND-4)

The card looked for scan rows with the client's MAC or on any of its addresses. A scan can be up to a week old: when it saw an old phone on 10.0.0.50 and a different client leases that address now, the card for the new client showed the phone's vendor and name, as a warning when the phone was unknown. A row found by address now counts only when the scan saw no MAC on it, or the client being investigated has none.

### Fixed: the scan-status poll carries Jen's poll marker, as in the copy Jen bundles (ND-2)

Jen's bundled copy of the index page marks its three-second status poll with `X-Jen-Poll`, so an open page with a scan running does not keep a session alive. That line was never carried into this repository, so an install from the registry lacked it. The two are the same file again.

## [1.3.4] - 2026-10-12

A viewer is no longer shown controls the plugin will refuse. `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged, and no route, query or stored value changes.

### Fixed: the scan buttons were printed to every account

`start_scan` is admin-or-above (Jen's `require_write`; a refused viewer is flashed "Viewers can look at Discovery but not scan or mark hosts." and sent back), but the results page printed its Re-scan button, and the Discovery overview printed Scan Now / Re-scan on every subnet card, to a read-only account, which then clicked it and was refused. An independent review of the rendered pages as a viewer account found it. The Known and Forget forms (`_can_change_known`), the schedule form (superadmin) and the Install nmap button (superadmin) were already hidden by their own rules and are unchanged.

Both routes now hand the template `can_write`, computed by the same `is_admin_or_above()` that `require_write` asks, and the template wraps every control that needs it. On the results page that is Re-scan, and also the Create Reservation link and the Add an IPAM Lite entry link on each row: the first opens a Jen page only an admin may use and the second opens IPAM's edit modal, which IPAM 1.7.3 no longer prints for a viewer, so a viewer was being offered two links that dead-end. On the overview it is the Scan Now / Re-scan form. A viewer keeps every read control: the cards and counts, View Results, the results table with its status filters, the CSV export and the Investigate link on every row that names a client. An admin's pages are unchanged.

### Tested

`tools/test_plugin.py` renders `results.html` and `index.html` through the real Jinja as a viewer, an admin, a subnet-scoped admin and a superadmin, and asserts every control above is absent for the viewer and present for the admin, that Re-scan follows `can_write` alone, that the Known and Forget forms still follow `_can_change_known`, that the schedule form stays superadmin-only, and that the CSV export, the filters and the Investigate links remain. It also calls the real `results` and `index` routes as each role and checks the variable they hand the page.

## [1.3.3] - 2026-10-12

Fix and tidy-up from a whole-tree review of Jen's bundled plugins. `requires_jen` stays 5.68.0 (the Investigate macro and every `jen.plugin_api` name this release imports are in 5.68.0 and earlier).

### Fixed: the scan schedule and the stale-job expiry no longer depend on the database session's time zone

Scan jobs stamped their times with `NOW()` (and the column default, `CURRENT_TIMESTAMP`), which are the database SESSION's zone, while the scheduler read the finish time back and compared it with Python's UTC clock, and the stale-job expiry compared a start time with `NOW()`. Jen pins every connection to UTC from 5.69.0-beta.3, so on a current Jen the two agreed. On an older Jen, or a connection in another zone, they were apart by the zone's offset: a scan finished at 10:00 UTC could be read back as 12:00 and look as if it had finished in the future, so a schedule that was due would wait, or a running job would be expired two hours early or two hours late. Every time the schedule depends on is now written and compared with `UTC_TIMESTAMP()`: the job's queue time (the INSERT names `started_at` instead of relying on the column default), the moment it starts running, the finish stamp (done, error and the expiry's own), and the age test in the expiry. Each result row's `discovered_at`, which the page prints as UTC, is written the same way. No migration: the column types are unchanged and rows already stored are read as they always were (a row written in a non-UTC session by an earlier version is still off by that offset until it ages out; scan jobs are pruned to the last three per subnet, so that is at most a few scans). The harness checks the SQL of the queue, the run start, the finish, the expiry and a result insert, and that `NOW()` appears nowhere in the plugin.

### Added: Investigate on every result row

A result row names a client (its MAC, or its address when the scan saw no MAC, as on a routed subnet), and every row that does is meant to offer Jen's Investigate action. The results page imports Jen's `_investigate.html` macro and uses its icon form beside the row's other icon buttons. The harness renders the template through Jinja and checks the link for a row with a MAC and a row without.

### Changed: the copied role helpers are Jen's

The private `_is_superadmin` read the account's role directly; it is now `plugin_api.is_superadmin` (the same test, plus the authenticated check). The private `_is_admin` and `_require_write` are gone: `start_scan` is decorated with `jen.plugin_api.require_write`, with this plugin's own sentence and a redirect to its own page, so a viewer sees exactly what they saw before, and the places that asked `_is_admin()` ask `is_admin_or_above()`. The old `_is_admin` also swallowed an import failure and fell back to reading the role itself; that fallback is gone. `mark_known` keeps an inline `is_admin_or_above()` check with the same sentence rather than the decorator: its refusal goes back to the subnet's own results page, and the decorator redirects to an endpoint that takes no arguments. Left as they are, because Jen's API has no equivalent or the behaviour differs: `_when` (a plugin-local time formatter) and the local CSV-guard fallback inside `_safe_row` (it only runs when Jen's `safe_row` cannot be imported). The plugin has no JSON route that flashed on a role refusal: its one JSON route is the scan-status poll (login only, no role).

### Documented: a column that is written and never read

`nd_known_hosts.added_by` (the account that marked a host known) is recorded for the audit trail and is not displayed anywhere. It is not dropped: removing a column from a released table would be a destructive migration for no benefit. The README says so.

## [1.3.2] - 2026-10-08

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it); nothing new is used from Jen.

### Fixed: a scan thread that could not be started no longer leaves the job "live"

A manual scan reserves its job row, adds the job to the set of live jobs and then starts the scan thread - and the start was not guarded. If the server could not start a thread, the job stayed in the live set for the life of the process: the stale-job expiry skips a live job, so the reserved row stayed `queued` and the subnet could not be scanned again until Jen restarted. A start that fails now takes the job out of the live set, marks its row `error` with the reason, and the page says the scan could not be started. (The same mistake was fixed in Jen's own periodic-job runner in 5.68.0-beta.21.)

## [1.3.1] - 2026-10-07

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it); the constant this release uses is exported by Jen 5.68.0-beta.18 and later.

### Fixed: what the scan treats as already in Kea

The scan's "in Kea" sets read leases at `state=0` and nothing more, so an address whose lease had already expired (Kea keeps the row until reclamation) was still counted as a lease and a host answering from it was classified as known instead of unknown. The query now uses Jen's one definition of a current lease, `ACTIVE_LEASE4` (state 0 AND not past its expiry), exported through `jen.plugin_api`; the harness proves the query asks for it.

## [1.3.0] - 2026-10-04

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it): this release registers an **investigation provider**.

### Added: what the last scan saw, on Jen's Investigation page

Jen's Investigation page (`/client`) now has a "What else Jen knows" section on its Overview, and this plugin
contributes one card to it: what the newest finished scan of each subnet found on the client's MAC or on any of its
addresses — the address, the status the scan gave it, the vendor and device type from the OUI table, the hostname or
label seen, and when. A host whose status is still *unknown* once the operator's known-hosts list is applied makes it a
"Needs a look" card, and its sentence also joins the Investigation page's one-line answer. A client no scan has seen adds
no card. (The scan records what it found, not which ports it probed, so no ports are shown.)

Known/unknown is re-derived from the list as it stands now, like every other reader of stored results, and the caller's
subnet scope is in the query, before its limit, so a restricted caller never receives a row from a subnet outside the set
Jen handed over. `requires_jen` moves to 5.68.0 because the hook does not exist before it.

## [1.2.4] - 2026-09-30

The results page's Create Reservation link sent `subnet=`, a parameter
name Jen's `add_reservation()` route never read — so the form opened
with whatever subnet happened to be first in the select, not the
subnet this scan result was actually found on (Jen 5.66.0-beta.8, Q110,
closes it Jen-side too: `subnet=` is now accepted as an alias, and the
route falls back to the address's own CIDR and the MAC's known subnet
when nothing is passed at all). Fixed at the source: the link now sends
`subnet_id=`, matching the route's canonical parameter, and every value
on it — the address, the subnet id, the MAC — is URL-encoded (the
hostname already was).

## [1.2.3] - 2026-09-27

Jen's Q100 sweep: onto Jen 5.65.10's shared helpers, and the last of the known-hosts fixes from the last
release.

### Fixed: marking a host known elsewhere left it unknown here until a rescan

The known-hosts list has no subnet (marking or forgetting a host has needed an administrator who can see
every subnet since 1.2.2, for exactly that reason), but each scan's own results row still carried whatever
`known`/`unknown` a past scan — or a past mark/forget, which only ever touched the one subnet's latest
completed job — had written into it. A laptop marked known from subnet A's results page kept reading
`unknown` (and alerting as a rogue device) on subnet B's results, on the index card, in a CSV export and in
search, until B happened to be rescanned. Every reader of scanned results now re-derives known/unknown from
the CURRENT known-hosts list at the moment it reads, not from what a scan (or a stale mark_known write)
recorded; marking or forgetting a host is visible everywhere the instant it is saved. `mark_known` itself
is simpler for it — it no longer reaches into a stored job's rows at all.

### Fixed: a click could queue a scan of a subnet already queued

`start_scan` and the scheduler each checked for a pending job and then inserted a new one as two separate
steps, with nothing holding the pair together; a click racing the scheduler's own check (or two clicks
close together) could both see nothing pending and both queue a scan, running the same subnet's scan
twice back to back. Both now go through one `_reserve_scan`, serialised in-process and backed by an INSERT
that only succeeds when no job is already queued or running for the subnet.

### Fixed: the scan-status poll flashed on a subnet the caller cannot see

The poll endpoint used the same `assert_subnet_access` a page route uses, which queues a flash message —
one that then surfaced on whatever page the caller next opened, for a route that answers JSON and is
never itself a page. It answers 404 now, with nothing queued.

### Changed

- The search provider puts the caller's own subnet scope in its SQL, before its own `LIMIT 20`, using
  Jen's shared `search_scope()`/`like_pattern()`; a restricted caller whose only match came after twenty
  matches in a subnet they cannot see used to get nothing.
- The known-hosts MAC check delegates to Jen's shared `normalize_mac()`.
- `tools/test_plugin.py` checks `apply_known`'s read-time re-derivation directly, that a second
  reservation of a pending subnet is refused, and that the status poll is a 404 rather than a flash for a
  subnet the caller cannot see.

## [1.2.2] - 2026-09-26

Requires Jen 5.57.0 or later, unchanged. This is the first deep audit of the plugin, and the recurring
pattern of this round, a route that authorises on one thing and then acts on another, is in it once: the
known-hosts list.

### Changed: the known-hosts list belongs to administrators who can see every subnet

Marking a host known writes a row to a list that has no subnet column: it applies to that MAC or address on
every subnet Discovery scans. The route decided access on the one subnet in the URL, so an administrator
scoped to subnet A could mark a host known and stop the rogue-device alert for subnet B, or forget one and
start it. The known list is now handled as what it is, an all-subnets object, the way IPAM's unmanaged
subnets are: only an administrator who can see every subnet may mark or forget a host. Everyone else no longer
sees the Known and Forget buttons and is refused if the request is made anyway. If you rely on a scoped
administrator marking hosts known, that has to be done by an unrestricted administrator from now on; nothing
already on the list changes.

### Fixed: a failed scan could cost the last good scan

The plugin keeps the newest three scans of a subnet and pruned by start time whatever their outcome. A run that
staged its prune and then failed (a hostname over the column's length was one way) committed the deletes together
with its "error" status, because recording the status commits the same connection; the last good scan could go,
and the next scan then had no baseline, so `new_unknowns` counted every unknown host as new and the subnet
alerted for all of them at once. Pruning now always keeps the newest completed scan, never touches a job that is
still queued or running, and a run that fails rolls back what it had staged before it records the error.

### Fixed: the results page listed every host as gone after a failed scan

The results page took the latest scan of any status. For a failed, queued or running one there are no rows, so
the table was empty and "what changed" listed every host of the previous scan as gone. It now shows the latest
completed scan and a banner naming the newer scan that failed or is in progress.

### Fixed: smaller findings from the same audit

- A queued scan was expired after thirty minutes even while its thread was still waiting for the scan lock, which
  is longer than three /20 scans ahead of it take; the duplicate check then queued a second scan of the same
  subnet. A queued job is now expired only when its thread is gone, so after a Jen restart a leftover still clears.
- The global search joined every kept scan, so a host that had moved or gone was still found, once per scan that
  saw it. It searches each subnet's latest completed scan only, and treats `%` and `_` in the query literally.
- The MAC accepted when marking a host known was any seventeen characters of `0-9a-f:`. It has to be a MAC now.
- A hostname longer than the column (255 characters, a long reverse-DNS name) failed the insert and errored the
  whole scan. It is cut to fit.
- The subnet id in the Discovery page's polling script is written with `|tojson`.

### Changed

- `tools/test_plugin.py` runs a scan against a fake database (truncation, the rollback before the error status),
  simulates the failure sequences against the pruning rule, checks the expiry with a live and a dead thread, renders
  the results page's data for a failed newest scan, and runs the known-hosts route for scoped, unrestricted and
  viewer accounts with good and bad MACs.
- `tools/verify.py` fails a template that has a POST form with no `csrf_token`, the check Jen's own tests make.

## [1.2.1] - 2026-09-26

Requires Jen 5.57.0 or later, unchanged. No behaviour change.

### Changed

- The two statistics tiles (the last scan's rogue count, and the results page's per-status counts) carried a style attribute each, because their colour depends on the value. The colour is now a class chosen by the same condition, so no template carries an inline `style=` attribute, and `tools/verify.py` now fails one that does (the round-4 UI rule, already enforced in the other bundled plugins).
- This plugin already logged database and scan failures and showed a generic message, so it needed no change for the error-text rule Jen now tests in every bundled plugin.

## [1.2.0] - 2026-09-23

### Sprite icons, a rowlist results table, a Timeline event per new unknown, and a search provider — built on Jen's plugin API v3

Every emoji in the two pages — including the seven `_STATUSES` labels —
is now a sprite icon via Jen's own `icon()` global, and the 60 inline
`style="…"` attributes are gone, moved into named classes in a
page-local `<style>` block, the same convention `jen-plugin-ipam`
1.6.0 uses. The results table is now a `rowlist` with `data-m` on
every cell.

Two changes to how a new unknown host is reported. It now also
`emit`s a `discovery.unknown` event — a kind core Jen has reserved for
this plugin since Q43 — so it shows up on the Timeline and in Client
Investigation, not only in an alert channel. And the alert itself
moves off Jen core's hard-coded `rogue_device` type onto one this
plugin registers for itself, `network-discovery_rogue_device` (still
labelled "Rogue Device", same icon, same message shape) — `rogue_device`
stays in Jen core as a legacy entry so an install whose channels
already opted into it keeps working, but this plugin no longer sends
under it.

Last: discovered hosts are now in Jen's global search by MAC, IP,
hostname, label or vendor, showing when they were last seen and
linking straight to that subnet's results.

Requires Jen 5.57.0 (plugin API v3) — the `emit`, `register_alert_type`
and search-provider hooks all shipped there.

## [1.1.2] - 2026-09-23

### Viewers were never actually read-only, and two clicks could queue the same subnet twice

Jen's viewer tier is read-only everywhere else, but Network Discovery's
`start_scan` and `mark_known` routes checked only subnet access, never
the role. A read-only viewer could launch an nmap sweep from the Jen
host, and — since the known-hosts list has no subnet column by design
(a MAC is a MAC, wherever it's seen) — could add or forget an entry
and silence or un-silence the `rogue_device` alert for a MAC on any
subnet, not just their own. Both routes now refuse a viewer up front,
before either one even looks at the subnet or the submitted form, with
a plain "Viewers can look at Discovery but not scan or mark hosts."
Known hosts stay global by design; the README says so.

Separately, a scan's `nd_scan_jobs` row only appeared once the scan
thread actually acquired the shared scan lock and started running —
not when it was requested. Two clicks on different subnets while one
scan held the lock could queue two duplicate scans of the second
subnet, since neither saw the other's job row yet. A scan is now
recorded as `queued` the moment it's requested (by a click or the
scheduler), before the lock is even reached, and moves to `running`
once it actually starts; the duplicate check and the scheduler both
treat a queued scan the same as a running one, and the index card
shows "Queued" while it waits its turn.

## [1.1.1] - 2026-09-15

### Imports only `jen.plugin_api`

Jen 5.34.0 introduces one import surface for plugins, `jen.plugin_api`
— a versioned re-export of what plugins have needed so far, so a rename
inside Jen can never silently break a plugin again. Network Discovery
now imports from it and nowhere else inside `jen` (`installed_plugins()`
replaces the internal `discover_plugins`, `subnet_map()` replaces
`extensions.SUBNET_MAP`), and its manifest declares `"plugin_api": 1`.
No functional change. **Requires Jen 5.34.0 or later** (a 5.34.0 beta
counts).

## [1.1.0] - 2026-09-13

### Every host gets a name for what it is — "rogue" meant "not in Kea"

Until now a found host was either "in Kea" (an active lease or a
reservation *for this subnet*) or "rogue". That flagged the gateway,
the DNS servers, the Kea server itself, the Jen host, every device
with a global reservation, every static host recorded in IPAM Lite,
and every device Jen had ever seen but which had no lease at that
moment. The maintainer's first scan reported the gateway as rogue.

Each host now gets one status, first match wins:

| status | means |
|---|---|
| `lease` | an active Kea lease, by IP or by MAC |
| `reservation` | a Kea host reservation — this subnet's **or a global one** (v1.0.x matched only `dhcp4_subnet_id = this subnet`) |
| `infrastructure` | the gateway, a DNS server, the Kea server, the Jen host, network/broadcast — from Jen's subnet context |
| `ipam` | an IPAM Lite static/planned entry for the IP or MAC, when that plugin is installed |
| `device` | a device Jen has seen before (the devices table, by MAC) with no lease right now — a static host |
| `known` | marked "I know this one" on the results page |
| `unknown` | nothing above — the only status that alerts |

Vendor and device type come from Jen's OUI table (and the devices
table where Jen already classified the MAC). The results page filters
by status, shows a label (the IPAM label, the device name, "Gateway"),
and offers per-host actions: **👍 Known** (with a note; never alerts
again — **Forget** reverses it), **📌** create a Kea reservation with
IP/MAC/hostname prefilled, **📋** add an IPAM Lite entry for the
address (when IPAM Lite v1.5.0+ is installed). The old `in_kea` /
`rogue` columns are kept and derived (rogue = unknown).

**Requires Jen 5.30.0** for the subnet context, the periodic-job hook
and the shared CSV guard.

### Install nmap from Jen

The manifest declares `os_packages: ["nmap"]`. On a systemd host the
"nmap not found" notice — here and on Settings → Plugins — is now an
**Install nmap** button that goes through Jen's root-run plugin
service (the same request/execute split as plugin installs; the root
side only ever installs packages on its own allowlist). Elsewhere the
`apt install` command stays.

### Alerts key on the MAC

"New unknowns" were compared by IP, so a DHCP client that hopped
addresses re-alerted on every scan. The comparison is by MAC when the
scan captured one (IP otherwise), and the alert lists hostname, vendor
and MAC per host instead of bare IPs.

### Scheduled scans

Per subnet, superadmin: scan every 6 / 12 / 24 hours or weekly (off by
default), through Jen's periodic-job hook — no thread of the plugin's
own. A scheduled run is a normal job: same results, same pruning, same
alert rule.

### Scope, time, and what went wrong

- A subnet larger than a /20 is refused with a reason instead of
  timing out; the nmap timeout scales with the subnet (a /24 gets
  ~90 s, a /20 the cap).
- A failed scan records *why* (`nd_scan_jobs.error`) and the page shows
  it — "nmap did not finish within 92s", "interrupted (Jen restarted
  mid-scan)" — instead of a bare ✗.
- The results page shows what changed since the previous scan
  (+appeared / −gone, keyed by MAC), and exports the scan as CSV (every
  cell formula-guarded).

### Housekeeping

- Migrations 3–9 (plain portable DDL): `status`, `label`, `vendor`,
  `device_type` on results; `error` on jobs; `nd_known_hosts`;
  `nd_settings`.
- `tools/test_plugin.py`: pure-function checks (classification
  precedence, MAC-keyed deltas, parsers, scope/timeout, scheduling) run
  in CI after `verify.py`.
- A running job is considered abandoned after 30 minutes (was 10 — a
  /20 legitimately takes longer now).

## [1.0.7] - 2026-09-13

### Housekeeping: no dynamically-built SQL in the prune

v1.0.2's prune deleted old jobs with a `WHERE id IN (%s,%s,…)` whose
placeholder list was built at runtime — parameterised and safe, but
string-built SQL is exactly what Jen's bandit gate (which scans the
bundled copy of this plugin) flags. It now deletes each old job with a
fixed, fully parameterised statement instead; there are at most a
handful per scan. No functional change.

## [1.0.6] - 2026-09-13

### Housekeeping: the IPv4-only README note, back from the bundled copy

Jen v5.0's IPv6 rollout added an "IPv4 only" scope note to this
plugin's README — but only in the copy bundled inside `jen-kea`; the
v1.0.3 README rewrite here didn't carry it, and Jen's own test suite
checks for it. Restored. No functional change.

## [1.0.5] - 2026-09-13

### Housekeeping: same lint rules as Jen

Jen bundles a byte-for-byte copy of this plugin under
`jen-kea/plugins/network-discovery/` and lints its whole tree in CI
with its own, stricter ruff configuration (`ruff check .` and `ruff
format --check .`). This repo's `ruff.toml` is now identical to Jen's,
ruff is pinned to the same version in CI, and `plugin.py` is
reformatted to match — so a resync into Jen can never fail Jen's lint.
Mechanical only: import ordering and formatting. No functional change.

## [1.0.4] - 2026-09-13

### Housekeeping: explicit migration versions

`db_migrations` now uses Jen's explicit `{version, description, sql}`
format instead of the flat positional list (both plugins are on it as
of today). Versions 1 and 2 are exactly the old positions 1 and 2, so
an existing install runs nothing new. No code or schema changes.

## [1.0.3] - 2026-09-13

### Scans now find every host on an attached subnet, with MACs

Jen runs as an unprivileged service user, so `nmap -sn` can't send raw
packets: it degrades to TCP connect() probes against ports 80 and 443
and never reports a MAC. In practice that meant a scan found only the
devices with a web server on them and matched them against Kea by IP
alone — so a device whose lease IP had changed was flagged rogue on
every scan, and most IoT/embedded devices weren't found at all.

The sweep now probes a wider set of ports (22, 80, 443, 445, 3389,
8080, 8443, 9100) and, more usefully, reads the kernel neighbour
table (`ip -4 neigh`) right after it. Every connect() attempt makes
the kernel ARP for its target first, and every host that exists
answers ARP whether or not it answers TCP — so on a subnet the Jen
host is directly attached to, the table holds a fresh REACHABLE entry,
with MAC, for every live host. Those are merged in: REACHABLE entries
inside the CIDR become found hosts even when nmap saw nothing, and any
non-failed entry supplies the MAC for a host nmap did see (a STALE
entry alone never adds a host — it can outlive the device by hours).
On a routed subnet there are no entries and behaviour is unchanged.
With MACs available, the Kea cross-reference works the way v1.0.1
intended.

### Removed: the arp-scan fallback

It could never have worked: `arp-scan --localnet <cidr>` is a usage
error (`--localnet` and a target are mutually exclusive), and arp-scan
needs raw sockets the service user doesn't have. When nmap was absent
it produced a "done" scan with zero hosts rather than an error. nmap
is now simply required, and the page says so.

### Alerts fire for *new* unknowns, not every unknown on every scan

The manifest has always said "alerts on new unknowns", but every scan
alerted on every rogue it found — a permanently unmanaged device paged
on each run. The alert now lists only rogue IPs the previous completed
scan of that subnet hadn't already flagged (a first scan reports all
of them), and passes `subnet_id` so a subnet-scoped alert channel
filters it like any other per-subnet alert.

### Fix: a scan interrupted by a Jen restart stayed "Scanning…" forever

The scan runs in a background thread; if Jen restarted mid-scan the
job stayed `running` with nothing left to finish it, the index page
showed "⏳ Scanning…" indefinitely, and the poller reloaded every three
seconds for good. A `running` job older than ten minutes is now marked
`error` on the next page load or scan request. A second scan of a
subnet that genuinely is mid-scan is refused with a message instead of
being queued silently behind the first.

### Smaller fixes

- A Kea reservation's `dhcp_identifier` was treated as a MAC whatever
  its type; only a type-0 (hw-address) identifier is one now, so a
  6-byte client-id can't accidentally match a scanned MAC.
- `results` and the scan-status endpoint no longer surface raw
  exception text; they log it and show a generic message.
- Dropped the in-tree `.enabled` marker — Jen has kept its enable
  marker outside the plugin directory since v5.13.0 — and rewrote the
  README's install instructions, which still described that marker
  and a path Jen no longer installs to.

## [1.0.2] - 2026-09-13

### Fix: every successful scan was recorded as an error

After a scan found hosts, the job pruned older results with a single
`DELETE … WHERE job_id IN (SELECT id FROM nd_scan_jobs … ORDER BY
started_at DESC LIMIT 100)`. MySQL and MariaDB both reject a `LIMIT`
inside an `IN` subquery ("This version … doesn't yet support 'LIMIT &
IN/ALL/ANY/SOME subquery'"), so the statement raised right after the
job row was created — the job was marked `error`, no results were
stored, and the page showed "✗ Error" for a scan that had actually
completed. The same code was in the bundled copy inside `jen-kea`, so
diffing against it (how v1.0.1's bugs were found) couldn't have caught
this one. The prune now picks the job ids in Python and deletes by
explicit list, and actually does what the old comment said: keep the
newest 3 jobs per subnet (including this one), dropping older jobs
and their results rather than results only.

The scan's error path also closed the DB connection and then closed it
again in `finally`; harmless on Jen's pooled connections, an exception
on the raw-connection fallback. Removed the extra close.

### Fix: Content-Security-Policy compatibility (no inline scripts)

Jen v5.22.0 dropped `'unsafe-inline'` from its script-src CSP — every
`<script>` needs a per-request nonce and inline `onclick=` attributes
are never executed. The three filter buttons on the results page were
`onclick=` handlers (so filtering silently did nothing), and both
`<script>` blocks (the results filter, the per-subnet scan-progress
poller on the index page) were un-nonce'd — the poller not running is
why an in-progress scan never refreshed on its own. The buttons now
carry `data-filter-mode` and one delegated click listener, and both
scripts carry `nonce="{{ csp_nonce }}"`. This matches the copy bundled
in `jen-kea` since v5.22.0, which also gained the "IPv4 subnets only"
note shown when Jen's IPv6 support is enabled — brought over here too.

### Housekeeping

- Blueprint gets an explicit `root_path` (as the bundled copy and IPAM
  Lite already do), so templates resolve wherever Jen loads the plugin
  from — including the root-owned `/opt/jen/plugins-installed/` tree
  a v5.27.0+ install lands in.
- Dropped unused imports (`json`, `datetime`, `request`,
  `current_user`).
- `manifest.json`'s `changelog_url` pointed at the copy of this file
  bundled inside `jen-kea`; it now points at this repo's own.
- New CI (`.github/workflows/verify.yml`, `tools/verify.py`): every
  push and tag checks that `plugin.zip` is byte-for-byte a rebuild of
  the tree, that no template has an inline handler or un-nonce'd
  script, that the manifest version matches this file's top entry,
  and that `plugin.py` compiles and passes ruff. `.gitattributes` pins
  LF so the zip is built identically on any platform; build it with
  `python3 tools/verify.py --build`.

## [1.0.1] - 2026-08-15

### Fixed: three real bugs found comparing this repo against the bundled reference copy in jen-kea

None of these were caught earlier because this separate repo had
silently drifted out of sync with fixes already made to the bundled
copy in `jen-kea/plugins/network-discovery/` — the same pattern found
and fixed for IPAM Lite. Found by pulling this repo fresh and diffing
it directly against the bundled copy, rather than assuming the two
had stayed in sync.

### Security fix
**`/api/scan-status/<subnet_id>` had no subnet-access check.** Every
other route in this plugin (`/scan/<subnet_id>`, `/results/<subnet_id>`)
correctly calls `assert_subnet_access(subnet_id)` — this one didn't,
meaning a subnet-restricted admin could poll scan status and host/
rogue-device counts for any subnet, not just their own. Fixed by
adding the same check, matching the sibling routes exactly. Verified
directly: created a real admin restricted to one subnet, confirmed a
real request for a different subnet's scan status now correctly
returns 403, and confirmed their own subnet still works.

### Correctness fix
**Rogue-device matching was IP-only.** A `kea_macs` set was declared
but never populated or used — a known device with a MAC address
already in Kea, but a renewed or different current IP, was wrongly
flagged "rogue" on every scan. Now matches on IP OR MAC when the scan
method captured one (arp-scan reports MAC; nmap's `-sn` output doesn't
reliably, so IP-only remains the correct fallback there). Verified
directly against the real function: a device with a matching MAC but
different IP now correctly resolves as known instead of rogue.

### Security fix (CSRF)
All three POST forms across `index.html` and `results.html` (the
re-scan and scan-now buttons) were missing their `csrf_token` field —
every submission through any of them got rejected with a 403 "session
security token is missing or expired," regardless of session validity.
Verified directly: a real POST with no token confirmed 403, then the
same session's token confirmed the fix resolves it.

### Verification
All three fixes verified against this repo's own real code running
inside a real Jen instance — real database migrations, real login,
real session, real CSRF middleware enabled — not against the bundled
copy, not against mocks. A general regex-based scan of every POST form
in both templates confirms none are missing a token going forward.

## [1.0.0] - 2026-06-08

### First full release

- Dashboard: per-subnet scan status cards showing last scan time, total hosts found, rogue count
- Manual scan trigger per subnet via "Scan Now" button
- Background scanning — scan runs in a thread, page returns immediately
- Poll-based live update — scanning card auto-refreshes every 3 seconds until done
- Results page: full host list with IP, hostname, MAC, Kea status (known/rogue), filter buttons
- Rogue device alert — fires a Jen notification (all configured channels) when rogue devices are found
- nmap support (preferred) with arp-scan fallback
- Respects Jen subnet access control — restricted users only scan their assigned subnets

### Requirements

- nmap on the Jen host: `sudo apt install nmap`

## [0.1.0] - 2026-06-05

- Stub plugin for framework testing
