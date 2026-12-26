#!/usr/bin/env python3
"""
tools/test_plugin.py — the plugin's own unit checks, run by CI after
tools/verify.py. Loads plugin.py with importlib against stub Flask /
flask_login modules so nothing here needs Jen, a database, nmap, or a
browser; every check exercises a PURE function of the plugin
(classification precedence, MAC-keyed deltas and new-unknowns, the
nmap / neighbour-table parsers, scope and timeout rules, scheduling).

Run: `python3 tools/test_plugin.py` (exit 1 on the first failing check).
"""

import functools
import importlib.util
import ipaddress
import json
import os
import pathlib
import sys
import types
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Aborted(Exception):
    """What the stub `flask.abort` raises (1.5.0: the IPv6 page is a 404 while IPv6 is off in Jen)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _abort(code):
    raise _Aborted(code)


def _stub_modules():
    flask = types.ModuleType("flask")

    class Blueprint:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            def deco(fn):
                return fn

            return deco

    flask.Blueprint = Blueprint
    for name in ("flash", "jsonify", "make_response", "redirect", "render_template", "url_for"):
        setattr(flask, name, lambda *a, **k: None)
    flask.request = None
    flask.abort = _abort
    sys.modules["flask"] = flask
    fl = types.ModuleType("flask_login")
    fl.current_user = types.SimpleNamespace(username="tester", role="superadmin")
    fl.login_required = lambda fn: fn
    sys.modules["flask_login"] = fl

    # plugin.py imports `require_write` / `is_admin_or_above` / `is_superadmin` from jen.plugin_api at the top (a
    # decorator has to exist when the route is defined). The names are put on whatever `jen.plugin_api` module is
    # current (the later checks swap in narrower stubs and then load_plugin() again), bound to THIS load's
    # flask_login. The gate is Jen's real one in shape (jen/services/plugin_helpers.py::require_write): an admin
    # passes, a JSON or /api/ request gets a 403 body, anything else a flash and a redirect; what it did is recorded
    # in GATE_CALLS so a check can see that a refusal flashed.
    api = sys.modules.get("jen.plugin_api")
    if api is None:
        api = types.ModuleType("jen.plugin_api")
        jen_pkg = sys.modules.get("jen") or types.ModuleType("jen")
        jen_pkg.plugin_api = api
        sys.modules["jen"] = jen_pkg
        sys.modules["jen.plugin_api"] = api

    def is_admin_or_above():
        return fl.current_user.role in ("superadmin", "admin")

    def is_superadmin():
        return fl.current_user.role == "superadmin"

    def require_write(message="Viewers can look at this but not change it.", redirect_endpoint="dashboard.dashboard"):
        def deco(fn):
            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                if is_admin_or_above():
                    return fn(*args, **kwargs)
                req = flask.request
                if req is not None and (req.is_json or req.path.startswith("/api/")):
                    GATE_CALLS.append(("json", message))
                    return ({"error": message}, 403)
                GATE_CALLS.append(("flash", message))
                return ("gate-redirect", redirect_endpoint)

            return wrapped

        return deco

    api.is_admin_or_above = is_admin_or_above
    api.is_superadmin = is_superadmin
    api.require_write = require_write


class _FakeApp:
    def register_blueprint(self, bp):
        pass


def _stub_jen_plugin_api():
    """A stub `jen.plugin_api` sufficient for register(app) to run end to end, enforcing the SAME two
    rules Jen's real one does: an alert type id must start with '<plugin_id>_', and a periodic job may
    not run more often than PERIODIC_MIN_MINUTES (5). Watchdog and DNS Sync shipped unable to load
    because a plugin's own register() broke one of them and nothing ever called it (Q89); this
    harness predates that lesson. Note register() here wraps register_periodic in a try/except, so a
    violation would be SWALLOWED and the scheduled scans silently absent — hence the check below
    that the call actually landed. Returns the registered calls."""
    calls = {"alert_types": [], "periodic": [], "search": [], "investigation": [], "subnets": {1, 2, 9}}

    def register_alert_type(plugin_id, type_id, **kwargs):
        prefix = f"{plugin_id}_"
        if not type_id.startswith(prefix):
            raise ValueError(f"type_id {type_id!r} must start with {prefix!r}")
        calls["alert_types"].append(type_id)

    def register_periodic(plugin_id, name, fn, every_minutes):
        if every_minutes < 5:
            raise ValueError("every_minutes must be at least 5")
        calls["periodic"].append((plugin_id, name, every_minutes))

    jen_pkg = types.ModuleType("jen")
    plugin_api = types.ModuleType("jen.plugin_api")
    plugin_api.register_alert_type = register_alert_type
    plugin_api.register_periodic = register_periodic
    plugin_api.register_search_provider = lambda *a, **k: calls["search"].append(a)
    plugin_api.register_investigation_provider = lambda *a, **k: calls["investigation"].append((a, k))
    plugin_api.assert_subnet_access = lambda subnet_id: True
    plugin_api.leases4 = list
    plugin_api.leases4_of_subnet = lambda subnet_id: []
    plugin_api.leases4_of_mac = lambda mac: []
    plugin_api.reservations4 = list
    # 1.5.0 - the IPv6 names the plugin imports lazily; IPv6 is off unless a check turns it on
    plugin_api.ipv6_enabled = lambda: False
    plugin_api.leases6 = list
    plugin_api.reservations6 = list
    plugin_api.subnet6_map = dict
    plugin_api.subnet6_for_ip = lambda address: None
    plugin_api.can_access_subnet6 = lambda subnet6_id: True
    plugin_api.can_access_subnet = lambda subnet_id: True
    plugin_api.leases4_of_macs = lambda macs: {}

    def normalize_mac(raw):
        import re as _re

        if not isinstance(raw, str) or not raw.strip():
            return None
        cleaned = _re.sub(r"[^0-9a-fA-F]", "", raw).lower()
        if len(cleaned) != 12:
            return None
        mac = ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))
        return mac if _re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac) else None

    def like_pattern(text):
        return "%" + str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

    def in_placeholders(values):
        n = len(list(values))
        return ",".join(["%s"] * n) if n else "NULL"

    def search_scope(accessible_ids, all_subnets, column):
        if all_subnets:
            return "1=1", []
        ids = sorted({int(i) for i in (accessible_ids or [])})
        if not ids:
            return None
        return f"{column} IN ({in_placeholders(ids)})", ids

    def subnet_or_404(subnet_id):
        return ({"name": "n"}, None) if subnet_id in calls["subnets"] else (None, ({"error": "not found"}, 404))

    plugin_api.normalize_mac = normalize_mac
    plugin_api.like_pattern = like_pattern
    plugin_api.in_placeholders = in_placeholders
    plugin_api.search_scope = search_scope
    plugin_api.subnet_or_404 = subnet_or_404
    jen_pkg.plugin_api = plugin_api
    sys.modules["jen"] = jen_pkg
    sys.modules["jen.plugin_api"] = plugin_api
    return calls


def load_plugin():
    _stub_modules()
    spec = importlib.util.spec_from_file_location("nd_plugin", os.path.join(ROOT, "plugin.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # 1.3.6 (BG3): a scan job reads the neighbor table before nmap. No check runs the `ip` of the machine the harness is
    # on: "no `ip` command" is the default here, and the checks that are about `ip` put their own stand-in back.
    mod._ip_binary = lambda: None
    # 1.5.0 - every copy starts with IPv6 off in Jen; the checks of the IPv6 page put the real function back
    mod._ipv6_on_real = mod._ipv6_on
    mod._ipv6_on = lambda: False
    return mod


failures = []
GATE_CALLS = []  # what the stub require_write refused, and how: ("flash", message) or ("json", message)


def check(cond, msg):
    if cond:
        print(f"ok    {msg}")
    else:
        failures.append(msg)
        print(f"FAIL  {msg}")


def main():
    p = load_plugin()
    # No Jen here: the OUI lookup returns blanks.
    p._vendor = lambda mac, hostname: ("", "", "")

    # ── classification precedence ────────────────────────────────────────────
    found = [
        {"ip": "10.0.0.1", "mac": "", "hostname": ""},  # gateway
        {"ip": "10.0.0.2", "mac": "aa:aa:aa:aa:aa:02", "hostname": ""},  # jen host
        {"ip": "10.0.0.20", "mac": "aa:aa:aa:aa:aa:20", "hostname": "laptop"},  # lease by ip
        {"ip": "10.0.0.21", "mac": "aa:aa:aa:aa:aa:21", "hostname": ""},  # lease by mac (ip hopped)
        {"ip": "10.0.0.30", "mac": "aa:aa:aa:aa:aa:30", "hostname": ""},  # global reservation by mac
        {"ip": "10.0.0.40", "mac": "", "hostname": "nas"},  # ipam by ip
        {"ip": "10.0.0.41", "mac": "aa:aa:aa:aa:aa:41", "hostname": ""},  # ipam by mac
        {"ip": "10.0.0.50", "mac": "aa:aa:aa:aa:aa:50", "hostname": ""},  # devices table, no lease
        {"ip": "10.0.0.60", "mac": "aa:aa:aa:aa:aa:60", "hostname": ""},  # marked known by mac
        {"ip": "10.0.0.61", "mac": "", "hostname": ""},  # marked known by ip
        {"ip": "10.0.0.99", "mac": "aa:aa:aa:aa:aa:99", "hostname": "mystery"},  # unknown
        {"ip": "10.0.0.98", "mac": "", "hostname": ""},  # unknown, no mac
    ]
    kea = ({"10.0.0.20"}, {"aa:aa:aa:aa:aa:21"}, set(), {"aa:aa:aa:aa:aa:30"})
    ctx = {
        "infrastructure": {
            "10.0.0.1": "gateway",
            "10.0.0.2": "jen-host",
            "10.0.0.0": "network",
            "10.0.0.255": "broadcast",
        }
    }
    ipam = ({"10.0.0.40": "NAS"}, {"aa:aa:aa:aa:aa:41": "Camera"})
    devices = {
        "aa:aa:aa:aa:aa:50": {
            "name": "Printer",
            "owner": "",
            "manufacturer": "HP",
            "device_type": "printer",
            "icon": "🖨",
        }
    }
    known = {("aa:aa:aa:aa:aa:60", ""): "lab switch", ("", "10.0.0.61"): "console server"}
    out = p.classify(found, kea, ctx, ipam, devices, known)
    by = {h["ip"]: h for h in out}
    exp = {
        "10.0.0.1": ("infrastructure", "Gateway"),
        "10.0.0.2": ("infrastructure", "Jen host"),
        "10.0.0.20": ("lease", ""),
        "10.0.0.21": ("lease", ""),
        "10.0.0.30": ("reservation", ""),
        "10.0.0.40": ("ipam", "NAS"),
        "10.0.0.41": ("ipam", "Camera"),
        "10.0.0.50": ("device", "Printer"),
        "10.0.0.60": ("known", "lab switch"),
        "10.0.0.61": ("known", "console server"),
        "10.0.0.99": ("unknown", ""),
        "10.0.0.98": ("unknown", ""),
    }
    for ip, (status, label) in exp.items():
        check(by[ip]["status"] == status and by[ip]["label"] == label, f"{ip} → {status} {label!r}")
    check(by["10.0.0.50"]["vendor"] == "HP" and by["10.0.0.50"]["icon"] == "🖨", "devices table supplies vendor/icon")
    check(by["10.0.0.20"]["in_kea"] and not by["10.0.0.20"]["rogue"], "in_kea/rogue derived for a lease")
    check(not by["10.0.0.99"]["in_kea"] and by["10.0.0.99"]["rogue"], "rogue means unknown")
    check(not by["10.0.0.60"]["rogue"], "a known host is not rogue")
    check(sum(1 for h in out if h["status"] == "unknown") == 2, "exactly the two mysteries are unknown")

    # precedence: a lease beats infrastructure and ipam even when both match
    both = p.classify([{"ip": "10.0.0.1", "mac": "aa:aa:aa:aa:aa:21", "hostname": ""}], kea, ctx, ipam, devices, known)
    check(both[0]["status"] == "lease", "lease wins over infrastructure")
    infra_vs_ipam = p.classify(
        [{"ip": "10.0.0.1", "mac": "aa:aa:aa:aa:aa:41", "hostname": ""}],
        (set(), set(), set(), set()),
        ctx,
        ipam,
        devices,
        known,
    )
    check(infra_vs_ipam[0]["status"] == "infrastructure", "infrastructure wins over ipam")
    dev_vs_known = p.classify(
        [{"ip": "10.0.0.7", "mac": "aa:aa:aa:aa:aa:50", "hostname": ""}],
        (set(), set(), set(), set()),
        ctx,
        ({}, {}),
        devices,
        {("aa:aa:aa:aa:aa:50", ""): "x"},
    )
    check(dev_vs_known[0]["status"] == "device", "device wins over known")

    # ── MAC-keyed deltas and new unknowns ────────────────────────────────────
    prev = [
        {"ip": "10.0.0.99", "mac": "aa:aa:aa:aa:aa:99", "status": "unknown"},
        {"ip": "10.0.0.98", "mac": "", "status": "unknown"},
        {"ip": "10.0.0.20", "mac": "aa:aa:aa:aa:aa:20", "status": "lease"},
    ]
    prev_keys = {p.host_key(r) for r in prev if r["status"] == "unknown"}
    cur = [
        {"ip": "10.0.0.77", "mac": "aa:aa:aa:aa:aa:99", "status": "unknown"},  # same MAC, hopped IP
        {"ip": "10.0.0.98", "mac": "", "status": "unknown"},  # same IP, no MAC
        {"ip": "10.0.0.66", "mac": "aa:aa:aa:aa:aa:66", "status": "unknown"},  # genuinely new
        {"ip": "10.0.0.20", "mac": "aa:aa:aa:aa:aa:20", "status": "lease"},
    ]
    fresh = p.new_unknowns(cur, prev_keys)
    check([h["ip"] for h in fresh] == ["10.0.0.66"], "an IP hop is not a new unknown; a new MAC is")
    check(len(p.new_unknowns(cur, None)) == 3, "with no previous scan every unknown is new")
    appeared, gone = p.delta(cur, prev)
    check([h["ip"] for h in appeared] == ["10.0.0.66"] and gone == [], "delta keyed by MAC: only the new host appeared")
    appeared, gone = p.delta(cur[1:], prev)
    check([h["ip"] for h in gone] == ["10.0.0.99"], "a MAC that vanished is gone even though its old IP is unlisted")

    # ── parsers (unchanged from v1.0.3, still guarded) ───────────────────────
    net = ipaddress.IPv4Network("10.0.0.0/24")
    hosts = p._parse_nmap_greppable(
        "# Nmap\nHost: 10.0.0.5 (printer.lan)\tStatus: Up\nHost: 10.0.0.6 ()\tStatus: Up\nHost: bad\n"
    )
    check(
        [(h["ip"], h["hostname"]) for h in hosts] == [("10.0.0.5", "printer.lan"), ("10.0.0.6", "")],
        "nmap greppable parse",
    )
    neigh = p._parse_neighbours(
        "10.0.0.6 dev eth0 lladdr aa:bb:cc:dd:ee:06 REACHABLE\n10.0.0.7 dev eth0 lladdr AA:BB:CC:DD:EE:07 STALE\n10.0.0.8 dev eth0 FAILED\n10.9.9.9 dev eth0 lladdr 00:00:00:00:00:09 REACHABLE\n",
        net,
    )
    check(
        neigh == {"10.0.0.6": ("aa:bb:cc:dd:ee:06", "REACHABLE"), "10.0.0.7": ("aa:bb:cc:dd:ee:07", "STALE")},
        "neighbour parse: dead/outside dropped, MAC lowercased",
    )
    merged = p._merge_neighbours(hosts, neigh)
    check(
        [(h["ip"], h["mac"]) for h in merged] == [("10.0.0.5", ""), ("10.0.0.6", "aa:bb:cc:dd:ee:06")],
        "STALE alone adds no host; REACHABLE supplies the MAC",
    )

    # ── scope and timeout ────────────────────────────────────────────────────
    check(
        p.scan_scope_error("10.0.0.0/24") is None and p.scan_scope_error("10.0.0.0/20") is None, "/24 and /20 in scope"
    )
    check("larger than a /20" in (p.scan_scope_error("10.0.0.0/16") or ""), "/16 refused with a reason")
    check("Invalid" in (p.scan_scope_error("nonsense") or ""), "bad CIDR refused")
    check(p.scan_timeout_for(ipaddress.IPv4Network("10.0.0.0/24")) == 92, "a /24 gets 92 s")
    check(p.scan_timeout_for(ipaddress.IPv4Network("10.0.0.0/20")) == 572, "a /20 gets 572 s")
    check(p.scan_timeout_for(ipaddress.IPv4Network("10.0.0.0/16")) == 900, "the cap holds")

    # ── scheduling ───────────────────────────────────────────────────────────
    now = datetime(2026, 9, 13, 12, 0, tzinfo=timezone.utc)
    schedules = {1: 6, 2: 24, 3: 6, 4: 6}
    last_done = {1: now - timedelta(hours=7), 2: now - timedelta(hours=1), 3: now - timedelta(hours=5)}
    due = p.due_subnets(schedules, last_done, running={4}, now=now)
    check(
        sorted(due) == [1],
        "due: overdue yes, recent no, not-yet no, running excluded, never-run (4) excluded only because running",
    )
    check(p.due_subnets({5: 12}, {}, set(), now) == [5], "a scheduled subnet that never ran is due")
    check(p.due_subnets({}, {}, set(), now) == [], "no schedules, nothing due")
    # v1.1.2 — _scheduled_tick() now puts a subnet's id in `running` whether
    # its latest job row is 'running' OR 'queued'; due_subnets() itself just
    # treats `running` as an opaque exclusion set, so a queued id excludes
    # the same way an actually-running one always did.
    check(p.due_subnets({6: 6}, {}, running={6}, now=now) == [], "a queued id in the running set is excluded from due")

    # ── csv guard fallback ───────────────────────────────────────────────────
    check(p._safe_row(["=1+1", "ok", None]) == ["'=1+1", "ok", ""], "CSV formula guard (local fallback)")

    # ── write gate (v1.1.2) — viewers can look at Discovery but not scan or mark hosts ─
    p.current_user.role = "viewer"
    check(p.is_admin_or_above() is False, "a viewer is not admin")
    check(p.is_superadmin() is False, "a viewer is not superadmin")
    # request is None in this harness; a route that reaches request.form raises AttributeError, so a clean refusal
    # proves the role check stopped it first.
    GATE_CALLS.clear()
    try:
        answer = p.start_scan(1)
        gated = True
    except Exception:
        answer, gated = None, False
    check(
        gated
        and answer == ("gate-redirect", "network_discovery.index")
        and GATE_CALLS == [("flash", p._VIEWER_MESSAGE)],
        "start_scan refuses a viewer before touching the request (plugin_api.require_write: flash + redirect)",
    )
    # mark_known's refusal goes back to the subnet's own results page, so it checks the role inline
    g = load_plugin()
    g.current_user.role = "viewer"
    said = []
    g.flash = lambda msg, cat="message": said.append(msg)
    g.redirect = lambda where: ("redirect", where)
    g.url_for = lambda endpoint, **kw: (endpoint, kw)
    try:
        answer = g.mark_known(1)
        gated = True
    except Exception:
        answer, gated = None, False
    check(
        gated
        and said == [g._VIEWER_MESSAGE]
        and answer == ("redirect", ("network_discovery.results", {"subnet_id": 1})),
        f"mark_known refuses a viewer before touching the request, back to the subnet's results page (got {answer}, {said})",
    )
    p.current_user.role = "superadmin"
    check(
        p.is_admin_or_above() is True and p.is_superadmin() is True, "superadmin role restored for the rest of the run"
    )

    _stub_jen_plugin_api()  # the routes below import assert_subnet_access from it

    # ── 1.2.2: pruning never deletes the newest completed scan ───────────────
    def _simulate(statuses):
        """Run scans with these outcomes in order (only a completed one prunes, as in the plugin);
        returns the jobs left, newest first, and whether a completed baseline existed at each finish."""
        jobs, baselines = [], []
        for jid, status in enumerate(statuses):
            others = list(jobs)
            baselines.append(any(j["status"] == "done" for j in others))
            gone = set(p.jobs_to_prune(others, p._KEEP_JOBS)) if status == "done" else set()
            jobs = [{"id": jid, "status": status}] + [j for j in others if j["id"] not in gone]
        return jobs, baselines

    left, baselines = _simulate(["done", "error", "error", "done", "done"])
    check(
        baselines[-1] and left[0]["status"] == "done",
        "prune: done, error, error, done, done keeps a baseline throughout",
    )
    check(
        p.jobs_to_prune([{"id": 6, "status": "error"}, {"id": 5, "status": "error"}, {"id": 4, "status": "done"}], 3)
        == [],
        "jobs_to_prune: the newest done job survives two newer failures",
    )
    check(
        p.jobs_to_prune(
            [
                {"id": 9, "status": "done"},
                {"id": 8, "status": "error"},
                {"id": 7, "status": "error"},
                {"id": 6, "status": "done"},
            ],
            3,
        )
        == [7, 6],
        "jobs_to_prune: everything older than the window and the newest done goes",
    )
    check(
        p.jobs_to_prune([{"id": 5, "status": "done"}, {"id": 4, "status": "done"}, {"id": 3, "status": "queued"}], 2)
        == [4],
        "jobs_to_prune: a queued job is never pruned (its thread will still write to it)",
    )
    check(p.jobs_to_prune([], 3) == [], "jobs_to_prune: nothing to prune")

    class FakeDB:
        """Records every statement; answers from `script` (a function of the last SQL and params)."""

        def __init__(self, answer=None, fail_on=None):
            self.log, self.answer, self.fail_on = [], answer or (lambda sql, params: None), fail_on
            self.sql, self.params, self.lastrowid = "", (), 1

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            self.sql, self.params = " ".join(sql.split()), params
            self.log.append((self.sql, params))
            if self.fail_on and self.fail_on in self.sql:
                raise RuntimeError("boom-marker")

        def fetchone(self):
            r = self.answer(self.sql, self.params)
            return r[0] if isinstance(r, list) and r else (None if isinstance(r, list) else r)

        def fetchall(self):
            r = self.answer(self.sql, self.params)
            return r if isinstance(r, list) else ([r] if r else [])

        def commit(self):
            self.log.append(("COMMIT", ()))

        def rollback(self):
            self.log.append(("ROLLBACK", ()))

        def close(self):
            pass

    # ── 1.2.2: a scan run end to end against a fake database ─────────────────
    ctx_full = {"gateways": [], "dns": [], "pools": [], "infrastructure": {}, "notes": ""}
    long_name = "h" * 300
    p._scan_subnet = lambda cidr: {"hosts": [{"ip": "10.0.0.5", "mac": "", "hostname": long_name}]}
    p._subnet_ctx = lambda sid, cidr, strict=False: ctx_full
    p._load_kea = lambda sid, strict=False: (set(), set(), set(), set())
    p._load_ipam = lambda sid, strict=False: ({}, {})
    p._load_devices = lambda macs, strict=False: {}
    p._load_known = lambda strict=False: {}
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._run_scan_job(1, "10.0.0.0/24", 7)
    inserts = [prm for sql, prm in fdb.log if sql.startswith("INSERT INTO nd_scan_results")]
    check(
        len(inserts) == 1 and len(inserts[0][3]) == 255,
        "scan: a 300-character hostname is truncated to the column's 255",
    )
    check(
        any("UPDATE nd_scan_jobs SET status=%s" in sql and prm[0] == "done" for sql, prm in fdb.log),
        "scan: a run whose insert succeeds is marked done",
    )
    fdb = FakeDB(fail_on="INSERT INTO nd_scan_results")
    p._get_db = lambda: fdb
    p._run_scan_job(1, "10.0.0.0/24", 8)
    verbs = [sql.split()[0] for sql, _p in fdb.log]
    marked = [
        i for i, (sql, prm) in enumerate(fdb.log) if "UPDATE nd_scan_jobs SET status=%s" in sql and prm[0] == "error"
    ]
    check(
        marked and "ROLLBACK" in verbs and verbs.index("ROLLBACK") < marked[0],
        "scan: a run that fails after staging its prune rolls back BEFORE it records the error (the prune is not committed)",
    )

    # ── 1.2.2: a queued job is not expired while its thread is alive ──────────
    class StaleCursor:
        def __init__(self):
            self.log = []

        def execute(self, sql, params=()):
            self.last = " ".join(sql.split())
            self.log.append((self.last, params))

        def fetchall(self):
            return (
                [{"id": 11}, {"id": 12}]
                if self.last.startswith("SELECT id FROM nd_scan_jobs WHERE status='queued'")
                else []
            )

    p._live_jobs.clear()
    p._live_jobs.add(11)
    sc = StaleCursor()
    p._expire_stale_running_jobs(sc)
    expired = [prm for sql, prm in sc.log if sql.startswith("UPDATE") and "WHERE id=%s AND status='queued'" in sql]
    check(
        expired == [(12,)],
        f"expiry: an old queued job whose thread is alive stays queued; a leftover expires (got {expired})",
    )
    check(
        any("status='running' AND started_at <" in sql for sql, _p in sc.log),
        "expiry: a running job past the window still expires by age",
    )
    p._live_jobs.clear()

    # ── 1.2.2: the results page shows the latest COMPLETED scan ──────────────
    def results_answer(sql, params):
        if "FROM nd_scan_results WHERE job_id=%s" in sql or "FROM nd_scan_results WHERE job_id" in sql:
            row = {
                "ip": "10.0.0.5",
                "mac": "aa:aa:aa:aa:aa:05",
                "hostname": "h",
                "in_kea": 1,
                "rogue": 0,
                "status": "lease",
                "label": "",
                "vendor": "",
                "device_type": "",
                "discovered_at": None,
            }
            return [dict(row)]
        if "AND id != %s AND status='done'" in sql:
            return {"id": 2}
        if "status='done'" in sql:
            return {
                "id": 3,
                "status": "done",
                "started_at": None,
                "finished_at": None,
                "hosts_found": 1,
                "rogue_count": 0,
                "error": None,
            }
        return {
            "id": 4,
            "status": "error",
            "started_at": None,
            "finished_at": None,
            "hosts_found": 0,
            "rogue_count": 0,
            "error": "timed out",
        }

    p._subnet_map = lambda: {1: {"name": "n", "cidr": "10.0.0.0/24"}}
    p.render_template = lambda name, **kw: kw
    p.url_for = lambda *a, **k: "/x"
    p.redirect = lambda where: ("redirect", where)
    p.flash = lambda *a, **k: None
    p._get_db = lambda: FakeDB(results_answer)
    page = p.results(1)
    check(
        page["job"]["id"] == 3 and page["newer_job"]["id"] == 4 and len(page["hosts"]) == 1,
        "results: the latest done scan is shown, with the newer failed one named for the banner",
    )
    check(
        page["gone"] == [] and page["appeared"] == [], "results: a failed newest scan does not list every host as gone"
    )

    def only_error(sql, params):
        if "FROM nd_scan_results" in sql or "status='done'" in sql:
            return []
        return {
            "id": 4,
            "status": "error",
            "started_at": None,
            "finished_at": None,
            "hosts_found": 0,
            "rogue_count": 0,
            "error": "x",
        }

    p._get_db = lambda: FakeDB(only_error)
    page = p.results(1)
    check(
        page["job"]["id"] == 4 and page["newer_job"] is None and page["hosts"] == [],
        "results: with no completed scan the failed one is shown as before",
    )

    # ── 1.2.2: the known-hosts list is an all-subnets object ─────────────────
    _stub_jen_plugin_api()
    for role, all_subnets, expect in (
        ("admin", False, False),
        ("admin", True, True),
        ("viewer", True, False),
        ("superadmin", True, True),
    ):
        p.current_user.role, p.current_user.all_subnets = role, all_subnets
        check(
            p._can_change_known() is expect, f"_can_change_known: a {role} with all_subnets={all_subnets} -> {expect}"
        )
    flashed = []
    p.flash = lambda msg, cat="message": flashed.append(msg)
    p.current_user.role, p.current_user.all_subnets = "admin", False
    p.request = types.SimpleNamespace(form={"ip": "10.0.0.99", "mac": "", "note": "x"})
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p.mark_known(1)
    check(fdb.log == [] and flashed, "mark_known: a subnet-scoped admin is refused and nothing is written")
    p.current_user.all_subnets = True
    flashed.clear()
    p.mark_known(1)
    check(
        any(sql.startswith("INSERT INTO nd_known_hosts") for sql, _p in fdb.log),
        "mark_known: an admin who sees every subnet can mark a host",
    )
    for bad in ("aaaaaaaaaaaaaaaaa", "aa:bb", "zz:zz:zz:zz:zz:zz", "aa:aa:aa:aa:aa:aa:aa"):
        fdb = FakeDB()
        p._get_db = lambda fdb=fdb: fdb
        p.request = types.SimpleNamespace(form={"ip": "", "mac": bad, "note": ""})
        p.mark_known(1)
        check(
            fdb.log == [], f"mark_known: {bad!r} is not a MAC (the old check accepted any 17 characters of [0-9a-f:])"
        )
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p.request = types.SimpleNamespace(form={"ip": "", "mac": "AA:BB:CC:DD:EE:FF", "note": ""})
    p.mark_known(1)
    check(
        any(sql.startswith("INSERT INTO nd_known_hosts") and prm[0] == "aa:bb:cc:dd:ee:ff" for sql, prm in fdb.log),
        "mark_known: an upper-case MAC is accepted and stored lower-case",
    )
    p.current_user.role, p.current_user.all_subnets = "superadmin", True

    # ── 1.2.2: search looks at the latest completed scan only ────────────────
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._discovery_search("a_b%", {1}, True)
    sql, prm = fdb.log[0]
    check("j2.status = 'done'" in sql and "LIMIT 1" in sql, "search: restricted to each subnet's latest completed scan")
    check(prm[0] == "%a\\_b\\%%", f"search: % and _ are literal (got {prm[0]!r})")

    # ── 1.2.3 (Q100): the search provider scopes in SQL, before its own LIMIT ──
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._discovery_search("printer", {1}, False)
    sql, prm = fdb.log[0]
    check(
        "j.subnet_id IN (%s)" in sql and prm[0] == 1,
        f"search: a restricted caller's own subnet scope is in the SQL, not applied afterward (got {sql!r}, {prm})",
    )
    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._discovery_search("printer", set(), False)
    check(fdb.log == [], "search: a caller who may see nothing runs no query at all")

    # ── 1.2.3 (Q100 a): known/unknown is derived at READ time, everywhere ────
    known_now = {("aa:aa:aa:aa:aa:01", ""): "printer"}
    stored_unknown = {"ip": "10.0.0.5", "mac": "aa:aa:aa:aa:aa:01", "status": "unknown", "rogue": True, "label": ""}
    stored_known_but_forgotten = {
        "ip": "10.0.0.6",
        "mac": "aa:aa:aa:aa:aa:02",
        "status": "known",
        "rogue": False,
        "label": "old note",
    }
    stored_lease = {"ip": "10.0.0.7", "mac": "", "status": "lease", "rogue": False, "label": ""}
    out = p.apply_known([dict(stored_unknown), dict(stored_known_but_forgotten), dict(stored_lease)], known_now)
    check(
        out[0]["status"] == "known" and out[0]["rogue"] is False and out[0]["label"] == "printer",
        "apply_known: a host marked known elsewhere reads known here too, without a rescan",
    )
    check(
        out[1]["status"] == "unknown" and out[1]["rogue"] is True,
        "apply_known: a host forgotten elsewhere reads unknown here too, without a rescan",
    )
    check(out[2]["status"] == "lease", "apply_known: a status the known list has no say over is untouched")
    check(
        p.apply_known([dict(stored_unknown)], {})[0]["status"] == "unknown",
        "apply_known: nothing known means every unknown/known row reads unknown",
    )
    # an IP-only host (no MAC) is looked up by IP, exactly as mark_known itself stores it
    ip_only = {"ip": "10.0.0.9", "mac": "", "status": "unknown", "rogue": True, "label": ""}
    check(
        p.apply_known([dict(ip_only)], {("", "10.0.0.9"): "kiosk"})[0]["status"] == "known",
        "apply_known: a MAC-less host is looked up by its IP",
    )

    # ── 1.2.3 (Q100 b): _reserve_scan is the ONE atomic path for both callers ──
    class _ReserveDB:
        """Simulates the database's own WHERE NOT EXISTS: the second reservation for a subnet that
        already has one pending inserts nothing (rowcount 0)."""

        def __init__(self):
            self.pending = set()
            self.log = []

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            self.log.append((" ".join(sql.split()), params))
            if sql.strip().startswith("INSERT INTO nd_scan_jobs"):
                sid = params[0]
                if sid in self.pending:
                    self.rowcount = 0
                else:
                    self.pending.add(sid)
                    self.rowcount = 1
                    self.lastrowid = 99

        def fetchall(self):
            return []

        def commit(self):
            pass

        def close(self):
            pass

    rdb = _ReserveDB()
    p._get_db = lambda: rdb
    first = p._reserve_scan(5)
    second = p._reserve_scan(5)
    check(
        first == 99 and second is None,
        f"_reserve_scan: a second reservation for a pending subnet gets None (got {first}, {second})",
    )
    check(p._reserve_scan(6) == 99, "_reserve_scan: a different subnet is unaffected")

    # ── 1.3.3: every time the cadence depends on is written and compared with UTC_TIMESTAMP(), never NOW() ──
    reserve_sql = " ".join(sql for sql, _p in rdb.log if sql.startswith("INSERT INTO nd_scan_jobs"))
    check(
        "started_at" in reserve_sql and "UTC_TIMESTAMP()" in reserve_sql,
        f"_reserve_scan: the queue time is written explicitly with UTC_TIMESTAMP(), not the column default (got {reserve_sql!r})",
    )
    sc = StaleCursor()
    p._live_jobs.clear()
    p._expire_stale_running_jobs(sc)
    stale_sql = " ".join(sql for sql, _p in sc.log)
    check(
        "UTC_TIMESTAMP() - INTERVAL" in stale_sql
        and "finished_at=UTC_TIMESTAMP()" in stale_sql
        and "NOW()" not in stale_sql,
        f"_expire_stale_running_jobs: the age test and the finish stamp both use UTC_TIMESTAMP() (got {stale_sql!r})",
    )
    p._scan_subnet = lambda cidr: {"hosts": [{"ip": "10.0.0.5", "mac": "", "hostname": "h"}]}
    p._subnet_ctx = lambda sid, cidr, strict=False: ctx_full
    p._load_kea = lambda sid, strict=False: (set(), set(), set(), set())
    p._load_ipam = lambda sid, strict=False: ({}, {})
    p._load_devices = lambda macs, strict=False: {}
    p._load_known = lambda strict=False: {}
    tdb = FakeDB()
    p._get_db = lambda: tdb
    p._run_scan_job(1, "10.0.0.0/24", 21)
    scan_sql = [sql for sql, _p in tdb.log]
    check(
        any(
            s.startswith("UPDATE nd_scan_jobs SET status='running'") and "started_at=UTC_TIMESTAMP()" in s
            for s in scan_sql
        )
        and any(
            s.startswith("UPDATE nd_scan_jobs SET status=%s") and "finished_at=UTC_TIMESTAMP()" in s for s in scan_sql
        )
        and any(s.startswith("INSERT INTO nd_scan_results") and "UTC_TIMESTAMP()" in s for s in scan_sql)
        and not any("NOW()" in s for s in scan_sql),
        "_run_scan_job: the run start, the finish stamp and every result's discovered_at are UTC_TIMESTAMP(); no NOW()",
    )
    with open(os.path.join(ROOT, "plugin.py"), encoding="utf-8") as src:
        check("NOW()" not in src.read(), "plugin.py: NOW() appears nowhere (what a current lease is, Jen decides)")

    # ── 1.3.3: a result row that names a client carries Jen's Investigate link (MAC, else the address) ──
    try:
        import jinja2
    except ImportError:  # the harness is stdlib-only; verify.py (which needs jinja2) parses the templates anyway
        jinja2 = None
    if jinja2 is not None:
        # A faithful copy of Jen's templates/_investigate.html macro (menu and icon kinds) and a bare base: enough to
        # render this page's own template through the real Jinja and read the links it prints.
        macro = (
            '{% macro investigate_link(who, kind="menu") -%}{%- if who -%}'
            '{%- if kind == "icon" -%}<a href="/client?q={{ who|urlencode }}" class="btn btn-sm btn-secondary" '
            'title="Investigate {{ who }}">{{ icon("search", "", "Investigate") }}</a>'
            '{%- else -%}<a href="/client?q={{ who|urlencode }}" class="action-menu-item">{{ icon("search") }} Investigate</a>'
            "{%- endif -%}{%- endif -%}{%- endmacro %}"
        )
        with open(os.path.join(ROOT, "templates", "network_discovery", "results.html"), encoding="utf-8") as src:
            results_src = src.read()
        env = jinja2.Environment(
            loader=jinja2.DictLoader(
                {
                    "base.html": "{% block title %}{% endblock %}{% block content %}{% endblock %}",
                    "_investigate.html": macro,
                    "results.html": results_src,
                }
            ),
            autoescape=True,
        )
        env.filters["utcfmt"] = lambda v: str(v)
        env.globals.update(
            icon=lambda *a, **k: "[icon]", csrf_token=lambda: "t", url_for=lambda *a, **k: "/x", csp_nonce="n"
        )
        page = env.get_template("results.html").render(
            subnet={"name": "lan", "cidr": "10.0.0.0/24"},
            subnet_id=1,
            job={"status": "done", "finished_at": None},
            newer_job=None,
            statuses=[],
            counts={},
            status_icons={},
            status_labels={},
            can_change_known=False,
            ipam_installed=False,
            appeared=[],
            gone=[],
            hosts=[
                {"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:05", "status": "unknown", "hostname": "", "label": ""},
                {"ip": "10.0.0.6", "mac": "", "status": "lease", "hostname": "", "label": ""},
            ],
        )
        check(
            "/client?q=aa%3Abb%3Acc%3Add%3Aee%3A05" in page,
            "template: a result row with a MAC carries the Investigate link for that MAC",
        )
        check(
            "/client?q=10.0.0.6" in page,
            "template: a result row with no MAC (a routed host) carries it for its address",
        )

    # ── 1.2.3 (Q100 c): the poll route uses subnet_or_404, not the flashing assert_subnet_access ──
    _stub_jen_plugin_api()
    p.jsonify = lambda payload: payload
    p._get_db = lambda: FakeDB(
        lambda sql, params: {
            "id": 1,
            "status": "done",
            "started_at": None,
            "finished_at": None,
            "hosts_found": 1,
            "rogue_count": 0,
            "error": None,
        }
    )
    ok_result = p.api_scan_status(1)
    check(
        ok_result.get("status") == "done" if isinstance(ok_result, dict) else False,
        f"api_scan_status: an accessible subnet still answers (got {ok_result})",
    )
    refused = p.api_scan_status(999)
    check(
        isinstance(refused, tuple) and refused[1] == 404,
        f"api_scan_status: an inaccessible/unknown subnet is a 404, not a flash (got {refused})",
    )

    # ── 1.2.4: the Create Reservation link carries subnet_id=, not subnet= ──
    # Jen's own add_reservation() route only ever reads subnet_id (subnet= is
    # accepted as an alias, but the canonical name is what every link should
    # send). render_template is stubbed above to return its own kwargs rather
    # than real HTML, so this reads the template SOURCE directly instead.
    with open(os.path.join(ROOT, "templates", "network_discovery", "results.html"), encoding="utf-8") as f:
        results_html = f.read()
    reservation_line = next(
        (line for line in results_html.splitlines() if "/reservations/add?" in line),
        "",
    )
    check(
        "subnet_id={{ subnet_id" in reservation_line,
        f"results.html: the Create Reservation link must carry subnet_id= (got: {reservation_line!r})",
    )
    check(
        "&subnet={{" not in reservation_line,
        f"results.html: the Create Reservation link must not still carry the wrong subnet= alias (got: {reservation_line!r})",
    )
    check(
        "h.ip|urlencode" in reservation_line and "subnet_id|urlencode" in reservation_line,
        f"results.html: the Create Reservation link's values must be urlencoded (got: {reservation_line!r})",
    )

    # ── register(): runs end to end against a stub that enforces Jen's rules ──
    calls = _stub_jen_plugin_api()
    try:
        p.register(_FakeApp())
        registered = True
    except Exception as e:
        registered = False
        print(f"      register() raised: {e}")
    check(registered, "register(): runs end to end without raising against a real-rule stub")
    check(
        calls["alert_types"] == [p._ROGUE_ALERT_TYPE],
        f"register(): the rogue-device alert type is registered under the plugin's own prefix (got {calls['alert_types']})",
    )
    check(
        calls["periodic"] == [("network-discovery", "scheduled-scans", p._SCHEDULE_TICK_MINUTES)],
        f"register(): the scheduled-scan tick actually registered — its failure is swallowed, so absence is silent (got {calls['periodic']})",
    )
    check(len(calls["search"]) == 1, "register(): one search provider")
    check(
        len(calls["investigation"]) == 1
        and calls["investigation"][0][0] == ("network-discovery",)
        and calls["investigation"][0][1]["fn"] is p._investigate,
        "register(): exactly one investigation provider, the plugin's own",
    )

    # ── 1.3.0: the investigation provider ────────────────────────────────────
    ns = types.SimpleNamespace
    subject = ns(
        mac="AA:BB:CC:DD:EE:01", ip="10.1.0.5", leases4=[{"ip": "10.1.0.5"}, {"ip": "10.1.0.6"}, {"ip": "x"}],
        reservations=[{"ip": "10.1.0.7"}],
    )  # fmt: skip
    check(
        p.subject_addresses(subject) == ["10.1.0.5", "10.1.0.6", "10.1.0.7"],
        "subject_addresses: the typed address, the leases and the reservations, validated and de-duplicated",
    )
    check(p.investigation_card([]) is None, "investigation_card: a client no scan has seen adds no card")
    import datetime as _dt

    seen = _dt.datetime(2026, 10, 1, 8, 30)
    row = {
        "ip": "10.1.0.5", "mac": "aa:bb:cc:dd:ee:01", "hostname": "desk", "status": "lease", "rogue": 0, "label": "",
        "vendor": "Dell", "device_type": "pc", "discovered_at": seen, "subnet_id": 1,
    }  # fmt: skip
    card = p.investigation_card([row])
    check(
        card["status"] == "ok" and "10.1.0.5 (lease), vendor Dell" in card["summary"],
        f"investigation_card: a known host is an ok card (got {card['summary']!r})",
    )
    check(
        {"label": "Name seen", "value": "desk"} in card["rows"]
        and {"label": "Found by the scan at", "value": "2026-10-01 08:30 UTC"} in card["rows"]
        and card["rows"][0]["href"] == "/network/discovery/results/1",
        "investigation_card: the name seen, when it was found, and a link to that subnet's results",
    )
    check(
        all("port" not in r["label"].lower() for r in card["rows"]),
        "investigation_card: no ports are claimed - the scan does not store them",
    )
    unknown = p.investigation_card([dict(row, status="unknown", rogue=1)])
    check(
        unknown["status"] == "warn" and "nothing Jen knows accounts for it" in unknown["summary"],
        f"investigation_card: a host still unknown is a warn card (got {unknown['summary']!r})",
    )
    many = p.investigation_card([dict(row, subnet_id=i) for i in range(1, 4)])
    check(
        "2 more results" in many["summary"],
        f"investigation_card: more results in other scans are counted (got {many['summary']!r})",
    )

    # the impure provider, end to end through the plugin's own query
    # (earlier checks replaced `_load_known` on this module; the provider's own reads are restored here)
    p._load_known = types.FunctionType(
        load_plugin()._load_known.__code__, p.__dict__, "_load_known", (False,)
    )  # the real one, on p's own globals
    queries = []

    def answer(sql, params):
        queries.append((sql, params))
        if "FROM nd_known_hosts" in sql:
            return []
        return [dict(row)]

    fdb = FakeDB(answer)
    p._get_db = lambda: fdb
    got = p._investigate(subject, {1}, False)
    sql, params = queries[0]
    check(
        got is not None and got["href"] == "/network/discovery" and got["status"] == "ok",
        f"_investigate: the card for a seeded client, linking to the plugin's own page (got {got})",
    )
    check(
        "j.subnet_id IN (%s)" in sql
        and "r.mac=%s" in sql
        and "r.ip IN (%s,%s,%s)" in sql
        and params == (1, "aa:bb:cc:dd:ee:01", "10.1.0.5", "10.1.0.6", "10.1.0.7"),
        f"_investigate: the caller's scope, the MAC and the addresses are bound parameters of the one query (got {params})",
    )
    check("j2.status = 'done'" in sql, "_investigate: only each subnet's newest finished scan is read")
    queries.clear()
    fdb = FakeDB(answer)
    p._get_db = lambda: fdb
    check(
        p._investigate(subject, set(), False) is None and queries == [],
        "_investigate: a caller who may see no subnet runs no query at all",
    )
    queries.clear()
    p._investigate(subject, None, True)
    check("1=1" in queries[0][0], "_investigate: an unrestricted caller's scope is 1=1")
    queries.clear()
    check(
        p._investigate(ns(mac="", ip="", leases4=[], reservations=[]), None, True) is None and queries == [],
        "_investigate: a subject with no MAC and no address runs no query",
    )
    p._get_db = lambda: FakeDB(lambda sql, params: [])
    check(p._investigate(subject, {1}, False) is None, "_investigate: an unknown client gets None")
    p._get_db = lambda: FakeDB(
        lambda sql, params: [] if "nd_known_hosts" in sql else [dict(row, status="unknown", rogue=1)]
    )
    check(
        p._investigate(subject, {1}, False)["status"] == "warn",
        "_investigate: an unknown host the known-hosts list does not cover stays a warn card",
    )
    p._get_db = lambda: FakeDB(
        lambda sql, params: (
            [{"mac": "aa:bb:cc:dd:ee:01", "ip": "", "note": "mine"}]
            if "nd_known_hosts" in sql
            else [dict(row, status="unknown", rogue=1)]
        )
    )
    check(
        p._investigate(subject, {1}, False)["status"] == "ok",
        "_investigate: a host the operator marked known is no longer a warning",
    )

    # ── 1.3.1 / 1.4.0: the scan asks Jen for the CURRENT leases and the reservations; it spells no SQL of Kea's ──
    q = load_plugin()
    _stub_jen_plugin_api()
    q._leases4_of_subnet = lambda subnet_id: [
        {"ip": "10.0.0.7", "hostname": "", "mac_hex": "AABBCCDDEE07", "subnet_id": 1}
    ]
    q._reservations4 = list
    lease_ips, lease_macs, _res_ips, _res_macs = q._load_kea(1)
    check(lease_ips == {"10.0.0.7"} and lease_macs == {"aa:bb:cc:dd:ee:07"}, "_load_kea: the rows are read as before")
    with open(os.path.join(ROOT, "plugin.py"), encoding="utf-8") as src:
        plugin_src = src.read()
    check(
        not any(w in plugin_src for w in ("lease4", "FROM hosts", "get_kea_db", "ACTIVE_LEASE4")),
        "plugin.py: the source contains none of lease4, FROM hosts, get_kea_db, ACTIVE_LEASE4",
    )

    # the rows are filtered as the SQL filtered them: one that must go and one that must stay, per condition
    calls_seen = []
    q._leases4_of_subnet = lambda subnet_id: (
        calls_seen.append(subnet_id)
        or [
            {"ip": "", "hostname": "", "mac_hex": "AABBCCDDEE01", "subnet_id": 1},  # no address: its MAC still counts
            {"ip": "10.0.0.8", "hostname": "", "mac_hex": "", "subnet_id": 1},  # no MAC: its address still counts
            {"ip": "10.0.0.9", "hostname": "", "mac_hex": "AABBCC", "subnet_id": 1},  # not twelve digits: dropped
            {"ip": "10.0.0.10", "hostname": "h", "mac_hex": "AABBCCDDEE0A", "subnet_id": 1},
        ]
    )
    q._reservations4 = lambda: [
        {
            "ip": "10.0.0.20",
            "hostname": "",
            "ident_hex": "AABBCCDDEE20",
            "ident_type": 0,
            "subnet_id": 1,
        },  # this subnet
        {"ip": "10.0.0.21", "hostname": "", "ident_hex": "AABBCCDDEE21", "ident_type": 0, "subnet_id": None},  # global
        {
            "ip": "10.9.0.22",
            "hostname": "",
            "ident_hex": "AABBCCDDEE22",
            "ident_type": 0,
            "subnet_id": 2,
        },  # another subnet
        {"ip": "", "hostname": "x", "ident_hex": "AABBCCDDEE23", "ident_type": 0, "subnet_id": 1},  # no address
        {
            "ip": "10.0.0.24",
            "hostname": "",
            "ident_hex": "01AABBCCDDEE24",
            "ident_type": 1,
            "subnet_id": 1,
        },  # a client id
        {"ip": "10.0.0.25", "hostname": "", "ident_hex": "AABBCC", "ident_type": 0, "subnet_id": 1},  # not a MAC
    ]
    lease_ips, lease_macs, res_ips, res_macs = q._load_kea(1)
    check(calls_seen == [1], f"_load_kea: the leases are asked for this subnet only (got {calls_seen})")
    check(
        lease_ips == {"10.0.0.8", "10.0.0.9", "10.0.0.10"} and lease_macs == {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:0a"},
        f"_load_kea: lease rows: the address when present, the MAC when it has twelve digits (got {lease_ips}, {lease_macs})",
    )
    check(
        res_ips == {"10.0.0.20", "10.0.0.21", "10.0.0.24", "10.0.0.25"}
        and res_macs == {"aa:bb:cc:dd:ee:20", "aa:bb:cc:dd:ee:21", "aa:bb:cc:dd:ee:23"},
        f"_load_kea: reservations of this subnet and global ones; a MAC only of type 0 with twelve digits (got {res_ips}, {res_macs})",
    )

    # ── 1.3.2: a scan thread that cannot be started leaves nothing live ──
    r = load_plugin()
    _stub_jen_plugin_api()
    rfdb = FakeDB(lambda sql, params: [])
    r._get_db = lambda: rfdb

    class NoThreads:
        def __init__(self, *a, **k):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    real_thread = r.threading.Thread
    r.threading.Thread = NoThreads
    try:
        r._live_jobs.clear()
        started = r._start_scan_thread(1, "10.0.0.0/24", 77)
    finally:
        r.threading.Thread = real_thread
    marked = [prm for sql, prm in rfdb.log if "UPDATE nd_scan_jobs SET status=%s" in sql]
    check(started is False, "_start_scan_thread: a start that raises returns False")
    check(77 not in r._live_jobs, "_start_scan_thread: a start that raises does not leave the job live")
    check(
        marked and marked[0][0] == "error" and "could not start the scan" in marked[0][3] and marked[0][4] == 77,
        f"_start_scan_thread: the reserved row is marked error with the reason (got {marked})",
    )

    class OkThread:
        def __init__(self, *a, **k):
            self.target = k.get("target")

        def start(self):
            pass

    r.threading.Thread = OkThread
    try:
        r._live_jobs.clear()
        ok = r._start_scan_thread(1, "10.0.0.0/24", 78)
    finally:
        r.threading.Thread = real_thread
    check(
        ok is True and 78 in r._live_jobs,
        "_start_scan_thread: a start that works returns True and the job stays live until its thread ends",
    )
    r._live_jobs.clear()

    # ── 1.3.4: a viewer is not shown a control the route refuses; the page is handed the rule the route enforces ──
    # start_scan is admin-or-above (require_write), mark_known is _can_change_known() (an admin who sees every subnet),
    # set_schedule and the nmap install are superadmin. The pages used to print Re-scan / Scan Now to every account.
    _stub_jen_plugin_api()
    p.render_template = lambda name, **kw: kw
    p.url_for = lambda *a, **k: "/x"
    p._subnet_map = lambda: {1: {"name": "n", "cidr": "10.0.0.0/24"}}
    p._accessible_subnets = lambda: {1: {"name": "n", "cidr": "10.0.0.0/24"}}
    p._schedules = dict
    p._load_known = lambda strict=False: {}
    p._get_db = lambda: FakeDB(only_error)
    seen = {}
    for who, role, all_subnets in (
        ("viewer", "viewer", True),
        ("scoped admin", "admin", False),
        ("admin", "admin", True),
        ("superadmin", "superadmin", True),
    ):
        p.current_user.role, p.current_user.all_subnets = role, all_subnets
        seen[who] = (p.results(1), p.index())
    p.current_user.role, p.current_user.all_subnets = "superadmin", True
    check(
        seen["viewer"][0]["can_write"] is False and seen["viewer"][1]["can_write"] is False,
        "results and index: a viewer is handed can_write=False",
    )
    check(
        all(
            seen[w][0]["can_write"] is True and seen[w][1]["can_write"] is True
            for w in ("scoped admin", "admin", "superadmin")
        ),
        "results and index: an admin, a scoped admin and a superadmin are handed can_write=True (start_scan is role-only)",
    )
    check(
        seen["viewer"][1]["is_superadmin"] is False
        and seen["admin"][1]["is_superadmin"] is False
        and seen["superadmin"][1]["is_superadmin"] is True,
        "index: the schedule form stays superadmin-only (set_schedule's own rule)",
    )
    check(
        seen["scoped admin"][0]["can_change_known"] is False and seen["admin"][0]["can_change_known"] is True,
        "results: the Known / Forget forms follow _can_change_known (an admin who sees every subnet), unchanged",
    )

    if jinja2 is not None:
        with open(os.path.join(ROOT, "templates", "network_discovery", "index.html"), encoding="utf-8") as src:
            index_src = src.read()
        env2 = jinja2.Environment(
            loader=jinja2.DictLoader(
                {
                    "base.html": "{% block title %}{% endblock %}{% block content %}{% endblock %}",
                    "_investigate.html": macro,
                    "results.html": results_src,
                    "index.html": index_src,
                }
            ),
            autoescape=True,
        )
        env2.filters["utcfmt"] = lambda v: str(v)
        env2.globals.update(
            icon=lambda *a, **k: "[icon]",
            csrf_token=lambda: "t",
            url_for=lambda endpoint, **k: "/" + endpoint,
            csp_nonce="n",
            ipv6_enabled=False,
        )
        hosts = [
            {"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:05", "status": "unknown", "hostname": "", "label": ""},
            {"ip": "10.0.0.6", "mac": "aa:bb:cc:dd:ee:06", "status": "known", "hostname": "", "label": ""},
            {"ip": "10.0.0.7", "mac": "aa:bb:cc:dd:ee:07", "status": "ipam", "hostname": "", "label": ""},
        ]

        def render_results(can_write, can_change_known):
            return env2.get_template("results.html").render(
                subnet={"name": "lan", "cidr": "10.0.0.0/24"},
                subnet_id=1,
                job={"status": "done", "finished_at": None},
                newer_job=None,
                statuses=["unknown", "known", "ipam"],
                counts={"unknown": 1, "known": 1, "ipam": 1},
                status_icons={"unknown": "x", "known": "x", "ipam": "x"},
                status_labels={"unknown": "Unknown", "known": "Known", "ipam": "IPAM"},
                can_change_known=can_change_known,
                can_write=can_write,
                ipam_installed=True,
                appeared=[],
                gone=[],
                hosts=hosts,
            )

        viewer_results = render_results(False, False)
        admin_results = render_results(True, True)
        for marker, what in (
            ("/network_discovery.start_scan", "the Scan Now form"),
            ("/reservations/add?", "the Create Reservation link"),
            ("/network/ipam/subnet/kea/1", "the IPAM entry link"),
            ("/network_discovery.mark_known", "the Known / Forget forms"),
        ):
            check(marker not in viewer_results, f"results.html as a viewer: {what} is absent")
            check(marker in admin_results, f"results.html as an admin: {what} is present")
        check(
            "/network_discovery.export_results" in viewer_results
            and "/client?q=aa%3Abb%3Acc%3Add%3Aee%3A05" in viewer_results
            and 'id="nd-filters"' in viewer_results,
            "results.html as a viewer: the CSV export, the filters and the Investigate links are all still there",
        )
        check(
            "/network_discovery.start_scan" not in render_results(False, True),
            "results.html: Scan Now follows can_write alone (can_change_known does not bring it back)",
        )

        def render_index(can_write, is_super):
            return env2.get_template("index.html").render(
                subnet_map={1: {"name": "lan", "cidr": "10.0.0.0/24"}},
                scan_summary={1: {"status": "done", "hosts_found": 3, "rogue_count": 1, "finished_at": None}},
                schedules={},
                schedule_choices=[0, 1, 24],
                scope_errors={},
                scanner_ok=True,
                can_install_nmap=False,
                is_superadmin=is_super,
                can_write=can_write,
                plugin_id="network-discovery",
            )

        check(
            "/network_discovery.start_scan" not in render_index(False, False)
            and "/network_discovery.set_schedule" not in render_index(False, False),
            "index.html as a viewer: no Scan Now form and no schedule form",
        )
        check(
            "/network_discovery.results" in render_index(False, False),
            "index.html as a viewer: View Results is still there",
        )
        check(
            "/network_discovery.start_scan" in render_index(True, False)
            and "/network_discovery.set_schedule" not in render_index(True, False),
            "index.html as an admin: Scan Now is there, the schedule form is not (superadmin only)",
        )
        check(
            "/network_discovery.start_scan" in render_index(True, True)
            and "/network_discovery.set_schedule" in render_index(True, True),
            "index.html as a superadmin: Scan Now and the schedule form are both there",
        )

    # ── 1.3.5 (ND-1): a read that FAILS is not "nothing there" for a scan ─────────────────────────────────────────────
    n = load_plugin()
    api = _stub_jen_plugin_api()
    del api  # the calls are not what these checks read

    class _Down:
        """A connection whose every statement fails the way a database that went away does."""

        def __init__(self, error=None):
            self.error = error or RuntimeError(2013, "Lost connection to MySQL server during query")

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            raise self.error

        def close(self):
            pass

    def _kea_read_fails(*a, **k):
        raise RuntimeError("Kea is not answering")

    n._get_db = _Down
    n._leases4_of_subnet = _kea_read_fails
    n._reservations4 = _kea_read_fails
    for name, call, empty in (
        ("_load_kea", lambda strict: n._load_kea(1, strict=strict), (set(), set(), set(), set())),
        ("_load_ipam", lambda strict: n._load_ipam(1, strict=strict), ({}, {})),
        ("_load_devices", lambda strict: n._load_devices(["aa:bb:cc:dd:ee:01"], strict=strict), {}),
        ("_load_known", lambda strict: n._load_known(strict=strict), {}),
    ):
        check(call(False) == empty, f"{name}: a reader still gets the empty answer from a read that failed")
        try:
            call(True)
            raised = None
        except n._CrossReferenceFailed as e:
            raised = str(e)
        check(bool(raised), f"{name}: a scan gets _CrossReferenceFailed naming what could not be read (got {raised!r})")
    n._get_db = lambda: _Down(RuntimeError(1146, "Table 'jen.ipam_static_entries' doesn't exist"))
    check(
        n._load_ipam(1, strict=True) == ({}, {}),
        "_load_ipam: IPAM Lite not installed (error 1146) is an empty answer for a scan too, not a failure",
    )

    plugin_api = sys.modules["jen.plugin_api"]
    seen_cfg = []
    plugin_api.subnet_context = lambda subnet_id, dhcp4_cfg=None: (
        seen_cfg.append(dhcp4_cfg)
        or {"infrastructure": {"10.0.0.1": "gateway"}, "gateways": ["10.0.0.1"], "dns": [], "pools": []}
    )
    plugin_api.dhcp4_config = lambda: None
    try:
        n._subnet_ctx(1, "10.0.0.0/24", strict=True)
        raised = None
    except n._CrossReferenceFailed as e:
        raised = str(e)
    check(
        bool(raised) and "Kea's configuration" in raised and seen_cfg == [],
        f"_subnet_ctx: Kea not answering is a failed read for a scan, before any context is built (got {raised!r})",
    )
    check(
        n._subnet_ctx(1, "10.0.0.0/24")["gateways"] == ["10.0.0.1"] and seen_cfg == [None],
        "_subnet_ctx: a reader is given whatever subnet_context answers, as before",
    )
    plugin_api.dhcp4_config = lambda: {"subnet4": []}
    seen_cfg.clear()
    check(
        n._subnet_ctx(1, "10.0.0.0/24", strict=True)["gateways"] == ["10.0.0.1"] and seen_cfg == [{"subnet4": []}],
        "_subnet_ctx: a scan hands subnet_context the very configuration it checked (no second read)",
    )
    del plugin_api.dhcp4_config
    seen_cfg.clear()
    check(
        n._subnet_ctx(1, "10.0.0.0/24", strict=True)["gateways"] == ["10.0.0.1"] and seen_cfg == [None],
        "_subnet_ctx: a Jen with no dhcp4_config to ask is taken at its word",
    )

    # the whole job: the leased host that used to be stored `unknown` and alerted is neither stored nor announced
    job_db = FakeDB()
    sent = []
    n._get_db = lambda: job_db
    n._leases4_of_subnet = _kea_read_fails
    n._reservations4 = _kea_read_fails
    scans = []
    n._scan_subnet = lambda cidr: (
        scans.append(cidr) or {"hosts": [{"ip": "10.0.0.5", "mac": "", "hostname": "leased-host"}]}
    )
    n._subnet_ctx = lambda sid, cidr, strict=False: {"gateways": [], "dns": [], "pools": [], "infrastructure": {}}
    n._alert_new_unknowns = lambda *a, **k: sent.append("alert")
    n._emit_new_unknowns = lambda *a, **k: sent.append("event")
    n._run_scan_job(1, "10.0.0.0/24", 31)
    marks = [prm for sql, prm in job_db.log if "UPDATE nd_scan_jobs SET status=%s" in sql]
    check(
        len(marks) == 1
        and marks[0][0] == "error"
        and marks[0][3].startswith("Could not read Kea's leases and reservations"),
        f"_run_scan_job: Kea's database away during a scan is an error job that says what could not be read (got {marks})",
    )
    check(
        not any(sql.startswith(("INSERT INTO nd_scan_results", "DELETE")) for sql, _p in job_db.log) and sent == [],
        f"_run_scan_job: nothing is stored, nothing is pruned and no alert or event is sent (got {sent})",
    )
    check(
        scans == [],
        f"_run_scan_job: the read is asked BEFORE nmap runs, so a scan that cannot be judged does not scan (got {scans})",
    )
    # Kea answers before the scan and is away after it: the scan ran, and its hosts are still not judged against nothing
    asked = {"n": 0}
    real_load_kea = n._load_kea

    def _kea_goes_away(sid, strict=False):
        asked["n"] += 1
        if asked["n"] == 1:
            return set(), set(), set(), set()
        return real_load_kea(sid, strict=strict)

    n._load_kea = _kea_goes_away
    job_db = FakeDB()
    n._get_db = lambda: job_db
    n._run_scan_job(1, "10.0.0.0/24", 32)
    marks = [prm for sql, prm in job_db.log if "UPDATE nd_scan_jobs SET status=%s" in sql]
    check(
        scans == ["10.0.0.0/24"]
        and len(marks) == 1
        and marks[0][0] == "error"
        and sent == []
        and not any(sql.startswith("INSERT INTO nd_scan_results") for sql, _p in job_db.log),
        f"_run_scan_job: Kea going away DURING the scan is the same error, with nothing stored or sent (got {marks}, {sent})",
    )
    n._load_kea = real_load_kea

    nt = load_plugin()
    nt._ip_binary = lambda: "/usr/sbin/ip"
    nt.subprocess = types.SimpleNamespace(
        run=lambda *a, **k: types.SimpleNamespace(returncode=1, stdout="", stderr="boom")
    )
    net = ipaddress.IPv4Network("10.0.0.0/24")
    check(nt._neighbour_table(net) == {}, "_neighbour_table: a reader still gets an empty table when `ip` fails")
    try:
        nt._neighbour_table(net, strict=True)
        raised = None
    except nt._CrossReferenceFailed as e:
        raised = str(e)
    check(
        raised == "the Jen host's neighbor table", f"_neighbour_table: a scan is told the read failed (got {raised!r})"
    )
    nt._ip_binary = lambda: None
    check(
        nt._neighbour_table(net, strict=True) == {}, "_neighbour_table: no `ip` at all is an empty table, not a failure"
    )

    # ── 1.3.5 (ND-3): ONE rule for which known-hosts entry covers a host, for the scan and for every reader ───────────
    by_ip = {("", "10.0.0.5"): "kiosk"}
    check(
        n.known_note(by_ip, "aa:bb:cc:dd:ee:05", "10.0.0.5") == "kiosk",
        "known_note: an address entry covers the host once it has a MAC",
    )
    check(
        n.known_note({("aa:bb:cc:dd:ee:05", ""): ""}, "AA:BB:CC:DD:EE:05", "10.0.0.9") == "",
        "known_note: a MAC entry with no note is '' (known), not None",
    )
    check(
        n.known_note(by_ip, "aa:bb:cc:dd:ee:05", "10.0.0.6") is None,
        "known_note: another address and another MAC is not covered",
    )
    check(
        n.known_note({("", ""): "x"}, "", "") is None, "known_note: a host with neither MAC nor address matches nothing"
    )
    host = {"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:05", "hostname": ""}
    n._vendor = lambda mac, hostname: ("", "", "")
    scanned = n.classify([host], (set(), set(), set(), set()), {"infrastructure": {}}, ({}, {}), {}, by_ip)[0]
    read_back = n.apply_known([dict(scanned)], by_ip)[0]
    check(
        scanned["status"] == "known" and read_back["status"] == "known" and read_back["rogue"] is False,
        f"classify and apply_known agree on an address-keyed entry for a host that now has a MAC (scan {scanned['status']}, page {read_back['status']})",
    )

    forget_db = FakeDB()
    n._get_db = lambda: forget_db
    n.current_user.role, n.current_user.all_subnets = "admin", True
    n.flash = lambda *a, **k: None
    n.redirect = lambda *a, **k: "back"
    n.url_for = lambda *a, **k: "/x"
    n.request = types.SimpleNamespace(form={"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:05", "action": "forget"})
    n.mark_known(1)
    deletes = [(sql, prm) for sql, prm in forget_db.log if sql.startswith("DELETE FROM nd_known_hosts")]
    check(
        len(deletes) == 1
        and "(mac=%s AND ip='') OR (mac='' AND ip=%s) OR (mac=%s AND ip=%s)" in deletes[0][0]
        and deletes[0][1] == ("aa:bb:cc:dd:ee:05", "10.0.0.5", "aa:bb:cc:dd:ee:05", "10.0.0.5"),
        f"mark_known: Forget removes every entry that makes the row known, the address-keyed one included (got {deletes})",
    )

    # ── 1.3.5 (ND-4): an address match is this client's row only when the scan saw no MAC on it ──────────────────────
    queries = []
    card_db = FakeDB(lambda sql, params: queries.append((sql, params)) or [])
    n._get_db = lambda: card_db
    n._scan_rows_for_client("bb:bb:bb:bb:bb:02", ["10.0.0.50"], {1}, False)
    sql, params = queries[-1]
    check(
        "(r.mac=%s OR (r.ip IN (%s) AND (r.mac='' OR r.mac IS NULL)))" in sql
        and params == (1, "bb:bb:bb:bb:bb:02", "10.0.0.50"),
        f"_scan_rows_for_client: with a MAC, a row on its address counts only when that row has no MAC (got {sql!r})",
    )
    n._scan_rows_for_client("", ["10.0.0.50"], {1}, False)
    sql, params = queries[-1]
    check(
        "((r.ip IN (%s)))" in sql and "r.mac=''" not in sql and params == (1, "10.0.0.50"),
        f"_scan_rows_for_client: a client with no MAC is still found by its address alone (got {sql!r})",
    )

    # ── 1.3.5 (ND-2): the scan-status poll says it is a poll, as in the copy Jen bundles ───────────────────────────────
    index_page = pathlib.Path(ROOT, "templates", "network_discovery", "index.html").read_text(encoding="utf-8")
    check(
        "{ headers: { 'X-Jen-Poll': '1' } }" in index_page,
        "index.html: the scan-status poll carries X-Jen-Poll, so an open page does not keep a session alive",
    )

    # ── 1.3.6 (BG3): the check before nmap asks the devices table and the neighbor table too ──────────────────────────
    # The real `_run_scan_job`, `_preflight`, `_devices_readable`, `_scan_subnet` and `_neighbour_table`. Stood in: the
    # database, and `subprocess.run` (it answers for nmap and for `ip`, and records which of the two was run).
    import subprocess as real_subprocess

    b = load_plugin()
    b._subnet_ctx = lambda sid, cidr, strict=False: {"gateways": [], "dns": [], "pools": [], "infrastructure": {}}
    b._load_kea = lambda sid, strict=False: (set(), set(), set(), set())
    b._load_ipam = lambda sid, strict=False: ({}, {})
    b._load_known = lambda strict=False: {}
    b._vendor = lambda mac, hostname: ("", "", "")
    b._alert_new_unknowns = lambda *a, **k: None
    b._emit_new_unknowns = lambda *a, **k: None
    b._nmap_available = lambda: True
    neigh_line = "10.0.0.5 dev eth0 lladdr aa:bb:cc:dd:ee:05 REACHABLE\n"

    def _bg3_job(job_id, ip_binary="/usr/sbin/ip", ip_answer=None, fail_on=None, cidr="10.0.0.0/24"):
        """Run one scan job; `(runs, marks, inserts, db)`: the programs run in order, the job marks, the rows stored."""
        runs = []

        def _run(argv, **kwargs):
            runs.append("nmap" if argv[0] == "nmap" else "ip")
            if argv[0] == "nmap":
                return types.SimpleNamespace(returncode=0, stdout="Host: 10.0.0.5 (printer)\tStatus: Up\n", stderr="")
            if ip_answer is not None:
                return ip_answer(argv)
            return types.SimpleNamespace(returncode=0, stdout=neigh_line, stderr="")

        b.subprocess = types.SimpleNamespace(run=_run, TimeoutExpired=real_subprocess.TimeoutExpired)
        b._ip_binary = lambda: ip_binary
        bdb = FakeDB(fail_on=fail_on)
        b._get_db = lambda: bdb
        b._run_scan_job(1, cidr, job_id)
        marks = [(prm[0], prm[3]) for sql, prm in bdb.log if "UPDATE nd_scan_jobs SET status=%s" in sql]
        inserts = [prm for sql, prm in bdb.log if sql.startswith("INSERT INTO nd_scan_results")]
        return runs, marks, inserts, bdb

    devices_error = b._NOT_CLASSIFIED.format(what="Jen's devices table")
    neighbor_error = b._NOT_CLASSIFIED.format(what="the Jen host's neighbor table")

    runs, marks, inserts, bdb = _bg3_job(41, fail_on="FROM devices")
    check(
        runs.count("nmap") == 0 and marks == [("error", devices_error)] and inserts == [],
        f"_run_scan_job: Jen's devices table unreadable is an error job and nmap is NOT run (got {runs}, {marks})",
    )
    check(
        [sql for sql, _p in bdb.log if "FROM devices" in sql] == ["SELECT mac FROM devices LIMIT 1"],
        "_devices_readable: the devices table is asked once before nmap, with one fixed statement",
    )
    early_devices = marks

    def _ip_exits_1(argv):
        return types.SimpleNamespace(returncode=1, stdout="", stderr="boom")

    runs, marks, inserts, bdb = _bg3_job(42, ip_answer=_ip_exits_1)
    check(
        runs == ["ip"] and marks == [("error", neighbor_error)] and inserts == [],
        f"_run_scan_job: `ip neigh` exiting non-zero is an error job and nmap is NOT run (got {runs}, {marks})",
    )

    def _ip_times_out(argv):
        raise real_subprocess.TimeoutExpired(argv, 10)

    runs, marks, inserts, bdb = _bg3_job(43, ip_answer=_ip_times_out)
    check(
        runs == ["ip"] and marks == [("error", neighbor_error)] and inserts == [],
        f"_run_scan_job: `ip neigh` timing out is an error job and nmap is NOT run (got {runs}, {marks})",
    )

    runs, marks, inserts, bdb = _bg3_job(44)
    check(
        runs == ["ip", "nmap", "ip"]
        and [m[0] for m in marks] == ["done"]
        and [(prm[1], prm[2]) for prm in inserts] == [("10.0.0.5", "aa:bb:cc:dd:ee:05")],
        f"_run_scan_job: with every read answering nmap runs once and the job completes as before (got {runs}, {marks})",
    )
    check(
        [sql for sql, _p in bdb.log if "FROM devices" in sql][0] == "SELECT mac FROM devices LIMIT 1"
        and len([sql for sql, _p in bdb.log if "FROM devices WHERE mac=%s" in sql]) == 1,
        "_run_scan_job: the devices table is asked before nmap and again, for the MAC found, after it",
    )

    runs, marks, inserts, bdb = _bg3_job(45, ip_binary=None)
    check(
        runs == ["nmap"]
        and [m[0] for m in marks] == ["done"]
        and [(prm[1], prm[2]) for prm in inserts] == [("10.0.0.5", "")],
        f"_run_scan_job: a Jen host with no `ip` command still scans, before nmap as after it (got {runs}, {marks})",
    )

    runs, marks, inserts, bdb = _bg3_job(46, fail_on="FROM devices WHERE mac=%s")
    check(
        runs.count("nmap") == 1 and marks == [("error", devices_error)] and marks == early_devices and inserts == [],
        f"_run_scan_job: the devices table failing AFTER nmap is the same error text as before nmap (got {marks})",
    )

    runs, marks, inserts, bdb = _bg3_job(47, cidr="not-a-subnet")
    check(
        runs == [] and marks == [("error", "Invalid subnet CIDR: not-a-subnet")],
        f"_preflight: a CIDR that does not parse is still `_scan_subnet`'s error to report (got {runs}, {marks})",
    )

    try:
        b._get_db = lambda: FakeDB(fail_on="FROM devices")
        b._devices_readable()
        raised = None
    except b._CrossReferenceFailed as e:
        raised = str(e)
    try:
        b._load_devices(["aa:bb:cc:dd:ee:05"], strict=True)
        raised_loader = None
    except b._CrossReferenceFailed as e:
        raised_loader = str(e)
    check(
        raised == "Jen's devices table" and raised == raised_loader,
        f"_devices_readable: a failure has the name `_load_devices` gives it (got {raised!r}, {raised_loader!r})",
    )

    # ── 1.3.7: the Discovery page's Getting started card (the real index route; only the database is stood in) ─────────
    w = load_plugin()
    _stub_jen_plugin_api()
    w.render_template = lambda name, **kw: kw
    w.url_for = lambda *a, **k: "/x"
    w._schedules = dict
    w._load_known = lambda strict=False: {}
    w._nmap_available = lambda: True
    two = {1: {"name": "lan", "cidr": "10.0.0.0/24"}, 2: {"name": "lab", "cidr": "10.0.1.0/24"}}
    w._accessible_subnets = lambda: dict(two)

    def _job(status, **more):
        row = {"id": 9, "status": status, "started_at": None, "finished_at": None, "hosts_found": 0, "rogue_count": 0}
        return dict(row, error=None, **more)

    def _jobs(by_subnet):
        """A database whose newest job per subnet is `by_subnet[subnet_id]` (none when the subnet is not in it)."""

        def answer(sql, params):
            if "FROM nd_scan_jobs j WHERE j.subnet_id=%s" in sql:
                return by_subnet.get(params[0])
            if "FROM nd_scan_results WHERE job_id=%s" in sql:
                return [
                    {"ip": "10.0.0.5", "mac": "", "status": "lease", "rogue": 0},
                    {"ip": "10.0.0.6", "mac": "", "status": "unknown", "rogue": 1},
                ]
            return []

        return FakeDB(answer)

    def discovery_page(by_subnet, subnets=None):
        w._accessible_subnets = lambda: dict(two if subnets is None else subnets)
        w._get_db = lambda: _jobs(by_subnet)
        return w.index()

    page = discovery_page({})
    check(
        page.get("first_run") is True,
        f"index: no subnet has a scan job, so it is a first run (got {page.get('first_run')})",
    )
    for status in ("done", "error", "running", "queued"):
        got = discovery_page({2: _job(status)}).get("first_run")
        check(got is False, f"index: one subnet with a {status} job and it is not a first run (got {got})")
    check(discovery_page({}, subnets={}).get("first_run") is False, "index: no subnet to scan, so no first-run card")

    def _db_away():
        raise RuntimeError(2013, "Lost connection to MySQL server during query")

    w._get_db = _db_away
    w._accessible_subnets = lambda: dict(two)
    page = w.index()
    check(
        page.get("first_run") is False and page["scan_summary"] == {},
        f"index: scan jobs that could not be read are not 'never scanned': no first-run card (got {page.get('first_run')})",
    )
    done = discovery_page({1: _job("done", finished_at="2026-11-21 14:02", hosts_found=7)})["scan_summary"][1]
    check(
        done["finished_at"] == "2026-11-21 14:02" and done["hosts_found"] == 2 and done["rogue_count"] == 1,
        f"index: the time and the host count the card's header prints are what the route already loads (got {done})",
    )

    # ── 1.3.7: the pages (V30 and the look-over's rows on plugin pages) ────────────────────────────────────────────────
    index_page = pathlib.Path(ROOT, "templates", "network_discovery", "index.html").read_text(encoding="utf-8")
    results_page = pathlib.Path(ROOT, "templates", "network_discovery", "results.html").read_text(encoding="utf-8")
    check(
        "Re-scan" not in index_page and "Re-scan" not in results_page,
        "both pages: the button has one label, Scan Now",
    )
    side = index_page[index_page.find('<div class="nd-side">') : index_page.find("{% if scope %}")]
    side = side if '<div class="nd-side">' in side else ""

    def in_order(text, *needles):
        """Every needle is in `text`, each first found after the one before it."""
        at = [text.find(n) for n in needles]
        return -1 not in at and at == sorted(at) and len(set(at)) == len(at)

    check(
        "url_for('network_discovery.start_scan', subnet_id=subnet_id)" in side
        and 'name="csrf_token"' in side
        and "{% if can_write and scanner_ok and not scope %}" in side
        and '{{ icon("search") }} Scan Now</button>' in side
        and index_page.count("network_discovery.start_scan") == 1,
        "index.html: each card's header holds the one Scan Now form, to the scan route, for an account that may scan",
    )
    check(
        "url_for('network_discovery.results', subnet_id=subnet_id)" in side
        and ">View Results</a>" in side
        and "Last scan {{ last.finished_at | utcfmt if last.finished_at else '—' }}: {{ last.hosts_found }} host"
        in side
        and index_page.count("network_discovery.results") == 1,
        "index.html: View Results is in the header too, with the last scan's time and host count under it",
    )
    check(
        in_order(side, "last.get('status') == 'running'", "{% else %}", "network_discovery.start_scan")
        and "Scanning…" in side
        and "Queued" in side,
        "index.html: while a scan is queued or running the card says so and draws no Scan Now",
    )
    check(
        ">Save Schedule</button>" in index_page and ".nd-cd5a1e .card{margin-bottom:0}" in index_page,
        "index.html: the schedule's button names what it saves, and the cards are 16px apart both ways",
    )
    check(
        "{% if first_run %}\n{# " in index_page
        and '<div class="card first-run">\n    <h3>Getting started</h3>\n    <ol>' in index_page
        and index_page.count("<li>") == 3
        and "<li>Press <strong>Scan Now</strong> on a subnet below." in index_page,
        "index.html: one first-run card, headed Getting started, whose first step is Scan Now on a subnet",
    )
    check(
        "Discovery then checks every host it found against Kea's leases and reservations, the subnet's gateway, DNS, Kea "
        "and Jen addresses, IPAM Lite's entries, the devices Jen has seen and your known list, and calls what is left "
        "unknown."
        in index_page
        and 'Its "Rogue Device" alert is sent for an unknown device the previous scan had not seen.' in index_page
        and '<a href="/settings/alerts">Settings - Alerts</a>' in index_page,
        "index.html: step 2 says what Discovery does by itself and step 3 where its alert is set",
    )
    plugin_text = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    check(
        'label="Rogue Device",' in plugin_text
        and all(f'"{s}"' in plugin_text for s in ("lease", "reservation", "infrastructure", "ipam", "device", "known")),
        "and the alert's name and the six things a host is checked against are the ones plugin.py has",
    )
    check(
        "<p>Scans a subnet, matches every host it finds against what Jen already knows, and reports the ones nothing "
        "accounts for as unknown.</p>"
        in index_page
        and "before calling anything unknown" not in index_page,
        "index.html: the line under the title is one plain sentence",
    )
    first_element = results_page[results_page.index("{% block content %}") :].split("\n")[1]
    check(
        first_element
        == """<a class="back-link" href="{{ url_for('network_discovery.index') }}">&larr; Network Discovery</a>"""
        and results_page.count("url_for('network_discovery.index')") == 1
        and "← Back" not in results_page,
        f"results.html: one way back, the first element of the page, named after the Discovery page (got {first_element!r})",
    )
    check(
        ".back-link { display: inline-block; margin-bottom: 8px; font-size: 13px; }" in results_page
        and "{% block content_class %}content--wide{% endblock %}" in results_page
        and "content_class" not in index_page,
        "results.html: the back link's style, and the results table may use a wide page",
    )
    check(
        "{% if can_write %}No scan data yet. Press Scan Now to run the first scan.{% else %}No scan data yet.{% endif %}"
        in results_page
        and "Run a scan from the Discovery page" not in results_page
        and '{{ icon("search") }} Scan Now</button>' in results_page,
        "results.html: the empty page names the button that is on it, and only to an account that has the button",
    )
    check(
        "{% if job and hosts %}<a href=\"{{ url_for('network_discovery.export_results', subnet_id=subnet_id) }}\""
        in results_page
        and "Export CSV</a>" in results_page
        and "Mark Known</button>" in results_page
        and "Forget Host</button>" in results_page,
        "results.html: no export link with nothing to export, and the buttons name what they act on",
    )
    manifest_text = pathlib.Path(ROOT, "manifest.json").read_text(encoding="utf-8")
    check(
        "Needs nmap on the Jen host: the Docker image has it, a systemd install can add it from Settings - Plugins, and "
        'anywhere else you install it yourself.",'
        in manifest_text
        and "can install it)" not in manifest_text,
        "manifest.json: the description says where nmap comes from on each kind of install, and promises no more",
    )

    if jinja2 is not None:
        env3 = jinja2.Environment(
            loader=jinja2.DictLoader(
                {
                    "base.html": "{% block title %}{% endblock %}{% block content %}{% endblock %}",
                    "_investigate.html": macro,
                    "results.html": results_page,
                    "index.html": index_page,
                }
            ),
            autoescape=True,
        )
        env3.filters["utcfmt"] = lambda v: str(v)
        env3.globals.update(
            icon=lambda *a, **k: "[icon]",
            csrf_token=lambda: "t",
            url_for=lambda endpoint, **k: "/" + endpoint,
            csp_nonce="n",
            ipv6_enabled=False,
        )

        def card(last, can_write=True, scanner_ok=True, scope=None, first_run=False):
            return env3.get_template("index.html").render(
                subnet_map={1: {"name": "lan", "cidr": "10.0.0.0/24"}},
                scan_summary={1: last},
                schedules={},
                schedule_choices=[0, 6, 24],
                scope_errors={1: scope} if scope else {},
                scanner_ok=scanner_ok,
                can_install_nmap=False,
                is_superadmin=False,
                can_write=can_write,
                first_run=first_run,
                plugin_id="network-discovery",
            )

        finished = {"status": "done", "hosts_found": 3, "rogue_count": 1, "finished_at": "2026-11-21 14:02"}
        page = card(finished)
        check(
            "Last scan 2026-11-21 14:02: 3 hosts</span>" in page
            and in_order(page, "Scan Now", "View Results", "Last scan", "Unknown</div>")
            and "Hosts found" not in page,
            "index.html, a finished scan: Scan Now, View Results and 'Last scan <time>: N hosts' in the header, said once",
        )
        check(
            "Last scan 2026-11-21 14:02: 1 host</span>" in card(dict(finished, hosts_found=1)),
            "index.html: one host is '1 host'",
        )
        never = card({})
        check(
            "/network_discovery.start_scan" in never
            and "View Results" not in never
            and "Never scanned" in never
            and "Last scan" not in never,
            "index.html, never scanned: Scan Now, no View Results link to an empty page, no last scan",
        )
        for status, words in (("running", "Scanning…"), ("queued", "Queued")):
            page = card({"status": status})
            check(
                "/network_discovery.start_scan" not in page and words in page and "View Results" not in page,
                f"index.html, a {status} scan: no Scan Now button, and the card says {words}",
            )
        failed = card({"status": "error", "error": "timed out"})
        check(
            "/network_discovery.start_scan" in failed and "View Results" in failed and "timed out" in failed,
            "index.html, a failed scan: Scan Now and View Results, and the reason",
        )
        check(
            "/network_discovery.start_scan" not in card({}, scanner_ok=False)
            and "/network_discovery.start_scan" not in card({}, scope="too large")
            and "/network_discovery.start_scan" not in card({}, can_write=False),
            "index.html: no Scan Now without nmap, on a subnet too large to scan, or for a viewer (the route refuses each)",
        )
        fresh = card({}, first_run=True)
        check(
            '<div class="card first-run">' in fresh
            and in_order(fresh, '<div class="card first-run">', '<div class="nd-cd5a1e">')
            and '<a href="/settings/alerts">Settings - Alerts</a>' in fresh
            and "first-run" not in card(finished),
            "index.html: the first-run card is above the subnet cards, and gone once a subnet has been scanned",
        )
        viewer_fresh = card({}, can_write=False, first_run=True)
        check(
            "Scanning needs an admin." in viewer_fresh and 'href="/settings/alerts"' not in viewer_fresh,
            "index.html as a viewer on a first run: the steps, and no link a viewer is refused",
        )
        check(
            "The button appears once nmap is installed on the Jen host; the notice above says how."
            in card({}, scanner_ok=False, first_run=True),
            "index.html on a first run without nmap: step 1 says why no card has the button",
        )

        def results_of(job, hosts, can_write):
            return env3.get_template("results.html").render(
                subnet={"name": "lan", "cidr": "10.0.0.0/24"},
                subnet_id=1,
                job=job,
                newer_job=None,
                statuses=["unknown"],
                counts={"unknown": len(hosts)},
                status_icons={"unknown": "x"},
                status_labels={"unknown": "Unknown"},
                can_change_known=can_write,
                can_write=can_write,
                ipam_installed=False,
                appeared=[],
                gone=[],
                hosts=hosts,
            )

        empty_admin, empty_viewer = results_of(None, [], True), results_of(None, [], False)
        check(
            "No scan data yet. Press Scan Now to run the first scan." in empty_admin
            and "[icon] Scan Now</button>" in empty_admin
            and "export_results" not in empty_admin,
            "results.html with no scan, as an admin: the sentence names the Scan Now button, which is on the page",
        )
        check(
            "No scan data yet." in empty_viewer and "Scan Now" not in empty_viewer,
            "results.html with no scan, as a viewer: the sentence alone, and no button",
        )
        one = [{"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:05", "status": "unknown", "hostname": "", "label": ""}]
        full = results_of({"status": "done", "finished_at": None}, one, True)
        check(
            full.count('class="back-link"') == 1
            and in_order(full, 'class="back-link"', "page-header")
            and "[icon] Export CSV</a>" in full
            and "[icon] Mark Known</button>" in full,
            "results.html with a host: the back link above the title, Export CSV and Mark Known",
        )
        check(
            "export_results" not in results_of({"status": "done", "finished_at": None}, [], True),
            "results.html for a scan that found no host: no export link",
        )

    # ── 1.5.0: IPv6 on the network, a passive view ───────────────────────────────────────────────────────────────────────
    v = load_plugin()
    _stub_jen_plugin_api()
    api6 = sys.modules["jen.plugin_api"]
    neigh6 = (
        "2001:0db8:0001:0000:0000:0000:0000:0010 dev eth0 lladdr AA:BB:CC:DD:EE:01 REACHABLE\n"
        "fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:fe router STALE\n"
        "fe80::10%eth0 dev eth0 lladdr aa:bb:cc:dd:ee:01 DELAY\n"
        "2001:db8:1::20 dev eth0 FAILED\n"
        "2001:db8:1::21 dev eth0 lladdr aa:bb:cc:dd:ee:21 FAILED\n"
        "2001:db8:1::22 dev eth0 lladdr aa:bb:cc:dd:ee:22 INCOMPLETE\n"
        "ff02::1 dev eth0 lladdr 33:33:00:00:00:01 NOARP\n"
        "10.1.0.5 dev eth0 lladdr aa:bb:cc:dd:ee:09 REACHABLE\n"
        "2001:db8:1::30 dev eth0 lladdr short STALE\n"
        "garbage\n"
    )
    parsed6 = v.parse_neighbors6(neigh6)
    check(
        parsed6
        == [
            {
                "address": "2001:db8:1::10",
                "dev": "eth0",
                "mac": "aa:bb:cc:dd:ee:01",
                "state": "REACHABLE",
                "router": False,
                "link_local": False,
            },
            {
                "address": "fe80::1",
                "dev": "eth0",
                "mac": "aa:bb:cc:dd:ee:fe",
                "state": "STALE",
                "router": True,
                "link_local": True,
            },
            {
                "address": "fe80::10",
                "dev": "eth0",
                "mac": "aa:bb:cc:dd:ee:01",
                "state": "DELAY",
                "router": False,
                "link_local": True,
            },
        ],
        f"parse_neighbors6: one entry for each device, compressed; FAILED, INCOMPLETE, a multicast entry, an IPv4 line and a bad hardware address are left out (got {parsed6})",
    )
    check(
        v.parse_neighbors6("") == [] and v.parse_neighbors6(None) == [], "parse_neighbors6: an empty table is no entry"
    )
    check(
        v._text6("2001:0DB8::0001%eth0") == "2001:db8::1"
        and v._text6("10.0.0.1") == ""
        and v._text6(None) == ""
        and v._prefix6("2001:0db8:ff00::", 56) == "2001:db8:ff00::/56"
        and v._prefix6("2001:DB8:EE00::/60", "") == "2001:db8:ee00::/60"
        and v._prefix6("nonsense", 56) == "",
        "_text6, _prefix6: an address and a delegated prefix in the compressed spelling, '' for anything else",
    )

    SUBNETS6 = {10: {"name": "lan6"}, 20: {"name": ""}, 30: {"name": "guest6"}}

    def _subnet6_of(address):
        for prefix, sid in (("2001:db8:1:", 10), ("2001:db8:2:", 20), ("2001:db8:3:", 30)):
            if address.startswith(prefix):
                return sid
        return None

    def _lease6(address, mac_hex="", duid_hex="", subnet_id=10, lease_type="IA_NA", prefix_len=128, hostname=""):
        return {
            "address": address,
            "mac_hex": mac_hex,
            "duid_hex": duid_hex,
            "subnet_id": subnet_id,
            "lease_type": lease_type,
            "prefix_len": prefix_len,
            "hostname": hostname,
        }

    def _res6(ident_hex, ident_type=0, addresses=(), prefixes=(), subnet_id=10, hostname=""):
        return {
            "ident_hex": ident_hex,
            "ident_type": ident_type,
            "addresses": addresses,
            "prefixes": prefixes,
            "subnet_id": subnet_id,
            "hostname": hostname,
        }

    def _n(address, mac, state="REACHABLE", router=False, dev="eth0"):
        return {
            "address": address,
            "dev": dev,
            "mac": mac,
            "state": state,
            "router": router,
            "link_local": address.startswith("fe80"),
        }

    def passive(leases=(), reservations=(), neighbors=(), ipv4=None, can6=lambda sid: True, **kw):
        return v.passive_rows(
            list(leases), list(reservations), list(neighbors), ipv4 or {}, _subnet6_of, can6, SUBNETS6, **kw
        )

    def brief(rows):
        return [(r["who"], r["status"], [a["text"] for a in r["addresses"]]) for r in rows]

    M1, M2, M3, M4 = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03", "aa:bb:cc:dd:ee:04"
    DUID = "000100012345678aaabbccddee05"
    DUID_TEXT = ":".join(DUID[i : i + 2] for i in range(0, len(DUID), 2))
    rows6 = passive(
        leases=[
            _lease6("2001:0db8:0001::0010", mac_hex="AABBCCDDEE01", duid_hex="0001AA", hostname="laptop"),
            _lease6("2001:db8:1::50", duid_hex=DUID, hostname="by-duid"),
            _lease6("2001:db8:ff00::", duid_hex=DUID, lease_type="IA_PD", prefix_len=56),
        ],
        reservations=[_res6("AABBCCDDEE02", addresses=("2001:db8:1::20",), hostname="printer")],
        neighbors=[
            _n("2001:db8:1::10", M1),
            _n("fe80::10", M1),
            _n("2001:db8:1::50", "aa:bb:cc:dd:ee:05"),
            _n("2001:db8:1::99", M3),
            _n("fe80::3", M3),
            _n("2001:db8:1::44", M4),
            _n("fe80::1", "aa:bb:cc:dd:ee:fe", router=True),
        ],
        ipv4={M4: [{"ip": "10.1.0.44", "subnet": "lan"}]},
    )
    check(
        brief(rows6)
        == [
            (M3, "unknown", ["2001:db8:1::99", "fe80::3"]),
            ("aa:bb:cc:dd:ee:fe", "unknown", ["fe80::1"]),
            (M4, "ipv4", ["2001:db8:1::44"]),
            (M2, "reservation", ["2001:db8:1::20"]),
            (M1, "lease", ["2001:db8:1::10", "fe80::10"]),
            ("aa:bb:cc:dd:ee:05", "lease", ["2001:db8:1::50", "2001:db8:ff00::/56"]),
        ],
        f"passive_rows: one row for each DEVICE, the finding first: a device in the neighbor table that kea-dhcp6 does not know (got {brief(rows6)})",
    )
    by_who = {r["who"]: r for r in rows6}
    check(
        by_who[M1]["addresses"]
        == [
            {"text": "2001:db8:1::10", "link_local": False, "sources": ["lease", "neighbor"]},
            {"text": "fe80::10", "link_local": True, "sources": ["neighbor"]},
        ]
        and by_who[M1]["hostname"] == "laptop"
        and by_who[M1]["on_link"] is True
        and by_who[M1]["link_local_only"] is False
        and by_who[M1]["subnets"] == ["lan6"],
        f"passive_rows: a lease kea-dhcp6 recorded a hardware address with is joined to that address's neighbor entries; its link-local address is beside it, never a device of its own (got {by_who[M1]})",
    )
    check(
        by_who["aa:bb:cc:dd:ee:05"]["duids"] == [DUID_TEXT]
        and by_who["aa:bb:cc:dd:ee:05"]["macs"] == ["aa:bb:cc:dd:ee:05"]
        and by_who["aa:bb:cc:dd:ee:05"]["on_link"] is True,
        "passive_rows: a lease kea-dhcp6 holds only by DUID is joined to its neighbor entry by the address, and a delegated prefix is shown with its length",
    )
    check(
        by_who[M2]["on_link"] is False
        and by_who[M2]["hostname"] == "printer"
        and by_who[M2]["link_local_only"] is False,
        "passive_rows: a reservation with no neighbor entry is listed as kea-dhcp6 knows it, not on the link",
    )
    check(
        by_who[M4]["ipv4"] == [{"ip": "10.1.0.44", "subnet": "lan"}] and by_who[M4]["status"] == "ipv4",
        "passive_rows: a device kea-dhcp6 does not know whose hardware address is an IPv4 client Jen knows links to it and is not unknown",
    )
    check(
        by_who["aa:bb:cc:dd:ee:fe"]["link_local_only"] is True
        and by_who["aa:bb:cc:dd:ee:fe"]["router"] is True
        and by_who[M3]["link_local_only"] is False,
        "passive_rows: a hardware address seen only at a link-local address is listed and marked so",
    )
    check(
        [r["status"] for r in passive(neighbors=[_n("2001:db8:1::99", M3)], kea_read=False)] == ["unjudged"]
        and [r["status"] for r in passive(neighbors=[_n("2001:db8:1::99", M3)], ipv4_read=False)] == ["unjudged"]
        and [
            r["status"]
            for r in passive(
                neighbors=[_n("2001:db8:1::99", M3)], ipv4={M3: [{"ip": "10.1.0.3", "subnet": ""}]}, ipv4_read=False
            )
        ]
        == ["ipv4"]
        and [r["status"] for r in passive(neighbors=[_n("2001:db8:1::99", M3)])] == ["unknown"],
        "passive_rows: with kea-dhcp6 unread, or the IPv4 side unread, a device on the network is not judged: a failed read is never 'not from DHCP'",
    )
    only_10 = lambda sid: sid == 10  # noqa: E731 - an account restricted to IPv6 subnet 10
    scoped6 = passive(
        leases=[
            _lease6("2001:db8:1::10", mac_hex="AABBCCDDEE01"),
            _lease6("2001:db8:3::10", mac_hex="AABBCCDDEE03", subnet_id=30, hostname="hidden"),
        ],
        reservations=[_res6("AABBCCDDEE04", addresses=("2001:db8:9::4",), subnet_id=None, hostname="global")],
        neighbors=[
            _n("2001:db8:1::10", M1),
            _n("fe80::10", M1),
            _n("2001:db8:1::33", M3),
            _n("2001:db8:3::10", M3),
            _n("2001:db8:9::9", M2),
            _n("fe80::2", M2),
            _n("fe80::4", M4),
        ],
        can6=only_10,
    )
    check(
        brief(scoped6) == [(M3, "unknown", ["2001:db8:1::33"]), (M1, "lease", ["2001:db8:1::10", "fe80::10"])],
        f"passive_rows: scoped before anything is matched: a lease in a subnet the account may not see makes nothing known and is not listed; an address in no subnet and a device seen only at a link-local address are for accounts that see every subnet (got {brief(scoped6)})",
    )
    check(
        not any("hidden" in str(r) or "2001:db8:3::10" in str(r) or "global" in str(r) for r in scoped6),
        "passive_rows: nothing of a fact the account may not see is in any row",
    )
    asked_can6 = []
    passive(
        leases=[_lease6("2001:db8:3::10", subnet_id=30)],
        reservations=[_res6("AABBCCDDEE04", subnet_id=None)],
        neighbors=[_n("2001:db8:2::7", M2)],
        can6=lambda sid: asked_can6.append(sid) or False,
    )
    check(
        asked_can6[:3] == [30, None, 20] and passive(can6=lambda sid: False) == [],
        f"passive_rows: a lease and a reservation are judged on their own subnet, a neighbor entry on the subnet its address is in (got {asked_can6})",
    )

    # the page: 404 while IPv6 is off in Jen, and every failed read is a sentence
    world6 = {"on": False, "kea_error": None, "neigh": parsed6, "v4_error": None, "can6": lambda sid: True}
    asked6 = []

    def _read6(name, rows):
        def _read(*a):
            asked6.append(name)
            if world6["kea_error"] is not None:
                raise world6["kea_error"]
            return rows

        return _read

    def _read4(macs):
        asked6.append("leases4_of_macs")
        if world6["v4_error"] is not None:
            raise world6["v4_error"]
        return {"AABBCCDDEEFE": [{"ip": "10.1.0.1", "subnet_id": 1}, {"ip": "10.2.0.1", "subnet_id": 2}]}

    api6.ipv6_enabled = lambda: world6["on"]
    api6.leases6 = _read6("leases6", [_lease6("2001:db8:1::10", mac_hex="AABBCCDDEE01", hostname="laptop")])
    api6.reservations6 = _read6("reservations6", [])
    api6.subnet6_map = lambda: SUBNETS6
    api6.subnet6_for_ip = _subnet6_of
    api6.can_access_subnet6 = lambda sid: world6["can6"](sid)
    api6.can_access_subnet = lambda sid: sid in (1, None)
    api6.leases4_of_macs = _read4
    api6.reservations4 = lambda: [
        {"ident_hex": "aabbccddee01", "ident_type": 0, "ip": "10.1.0.10", "subnet_id": 1},
        {"ident_hex": "aabbccddee01", "ident_type": 1, "ip": "10.1.0.11", "subnet_id": 1},
    ]
    v._ipv6_on = v._ipv6_on_real
    v._subnet_map = lambda: {1: {"name": "lan"}, 2: {"name": "guest"}}
    v._neighbor_table6 = lambda: asked6.append("neigh6") or world6["neigh"]
    v.render_template = lambda name, **kw: dict(kw, template=name)
    try:
        v.passive6()
        aborted = None
    except _Aborted as e:
        aborted = e.code
    check(
        aborted == 404 and asked6 == [],
        f"passive6: while IPv6 is off in Jen the page does not exist (404) and nothing is read (got {aborted}, {asked6})",
    )
    world6["on"] = True
    page6 = v.passive6()
    check(
        page6["template"] == "network_discovery/passive6.html"
        and page6["notes"] == []
        and brief(page6["rows"])
        == [("aa:bb:cc:dd:ee:fe", "ipv4", ["fe80::1"]), (M1, "lease", ["2001:db8:1::10", "fe80::10"])]
        and page6["unknown_count"] == 0
        and page6["on_link_count"] == 2
        and page6["status_labels"] is v.PASSIVE_STATUS_LABELS,
        f"passive6: with IPv6 on the page is what kea-dhcp6 knows beside the neighbor table, and a device that is an IPv4 client is not counted unknown (got {brief(page6['rows'])})",
    )
    check(
        page6["rows"][0]["ipv4"] == [{"ip": "10.1.0.1", "subnet": "lan"}],
        f"_ipv4_known: an IPv4 lease is linked only where the caller may see its IPv4 subnet (got {page6['rows'][0]['ipv4']})",
    )
    known4, read4 = v._ipv4_known({M1, ""})
    check(
        known4 == {M1: [{"ip": "10.1.0.10", "subnet": "lan"}]} and read4 is True and v._ipv4_known(set()) == ({}, True),
        f"_ipv4_known: an IPv4 reservation by hardware address is an IPv4 client Jen knows; one by another identifier is not (got {known4})",
    )
    world6["kea_error"] = RuntimeError("kea-dhcp6 away marker-q285")
    page6 = v.passive6()
    check(
        page6["notes"] == [v.PASSIVE_KEA_UNREAD]
        and [r["status"] for r in page6["rows"]] == ["unjudged", "unjudged"]
        and page6["unknown_count"] == 0
        and "marker-q285" not in str(page6),
        f"passive6: kea-dhcp6 unread: a device on the network is 'On the network', never 'not from DHCP', and the page says why (got {page6['notes']})",
    )
    world6["kea_error"] = None
    world6["neigh"] = None
    page6 = v.passive6()
    check(
        page6["notes"] == [v.PASSIVE_NEIGH_UNREAD] and brief(page6["rows"]) == [(M1, "lease", ["2001:db8:1::10"])],
        "passive6: the neighbor table unread: the page says so and lists what kea-dhcp6 knows",
    )
    world6["neigh"] = parsed6
    world6["v4_error"] = RuntimeError("kea-dhcp4 away")
    page6 = v.passive6()
    check(
        page6["notes"] == [v.PASSIVE_V4_UNREAD] and [r["status"] for r in page6["rows"]] == ["unjudged", "lease"],
        "passive6: the IPv4 side unread: a device kea-dhcp6 does not know is not judged, and the page says so",
    )
    world6["v4_error"] = None

    # the read of the host: one command with a fixed argument list, no shell; a failure is None, never an empty table
    ran6 = []

    def _run6(command, **kwargs):
        ran6.append((list(command), kwargs.get("shell")))
        return types.SimpleNamespace(returncode=0, stdout=neigh6)

    h = load_plugin()
    h._ip_binary = lambda: "/sbin/ip"
    h.subprocess = types.SimpleNamespace(run=_run6, TimeoutExpired=Exception)
    check(
        h._neighbor_table6() == parsed6 and ran6 == [(["/sbin/ip", "-6", "neigh", "show"], None)],
        f"_neighbor_table6: `ip -6 neigh show`, list arguments, no shell (got {ran6})",
    )
    h.subprocess = types.SimpleNamespace(
        run=lambda *a, **k: types.SimpleNamespace(returncode=1, stdout=""), TimeoutExpired=Exception
    )
    failed_read = h._neighbor_table6()
    h._ip_binary = lambda: None
    check(
        failed_read is None and h._neighbor_table6() is None,
        "_neighbor_table6: a failed command, or no `ip` command, is None (could not be read)",
    )
    source6 = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    check(
        "IPv6Network" not in source6
        and "AF_INET6" not in source6
        and "ff02" not in source6.lower()
        and source6.count('"-6"') == 1,
        "plugin source: never a sweep: no IPv6 network object, no IPv6 socket, no multicast address, and the one `-6` is `ip -6 neigh show`",
    )

    # 1.5.0: the read of IPAM Lite's entries a scan is judged against asks for IPv4, and falls back on error 1054
    class _DbErr(Exception):
        pass

    class _DbErrno(Exception):
        errno = 1054

    check(
        v._is_unknown_column(_DbErr(1054, "Unknown column 'family' in 'where clause'"))
        and v._is_unknown_column(_DbErrno())
        and not v._is_unknown_column(_DbErr(1146, "x"))
        and not v._is_unknown_column(Exception()),
        "_is_unknown_column: 1054 by args[0] or by errno, nothing else",
    )

    class IpamDB(FakeDB):
        """IPAM Lite's table: a statement that names `family` is refused with `refuse` (an IPAM Lite before 1.10.0), every other answers."""

        def __init__(self, rows, refuse=None, then=None):
            super().__init__(answer=lambda sql, params: rows)
            self.refuse, self.then = refuse, then

        def execute(self, sql, params=()):
            super().execute(sql, params)
            if "family" in self.sql and self.refuse is not None:
                raise self.refuse
            if "family" not in self.sql and self.then is not None:
                raise self.then

        def close(self):
            pass

    ipam_rows = [
        {"ip": "10.0.0.5", "mac": "AA:BB:CC:DD:EE:05", "label": "nas", "entry_status": "static"},
        {"ip": "10.0.0.6", "mac": None, "label": "", "entry_status": "planned"},
    ]
    want_ipam = ({"10.0.0.5": "nas", "10.0.0.6": ""}, {"aa:bb:cc:dd:ee:05": "nas"})
    new_ipam = IpamDB(ipam_rows)
    v._get_db = lambda: new_ipam
    check(
        v._load_ipam(7, strict=True) == want_ipam
        and len(new_ipam.log) == 1
        and "WHERE subnet_kind='kea' AND subnet_id=%s AND family=4 AND entry_status IN ('static','planned')"
        in new_ipam.log[0][0]
        and new_ipam.log[0][1] == (7,),
        f"_load_ipam: with IPAM Lite 1.10.0 the one read asks for family=4 (got {new_ipam.log})",
    )
    for label, exc in (("args[0]", _DbErr(1054, "Unknown column 'family'")), ("errno", _DbErrno("unknown column"))):
        old_ipam = IpamDB(ipam_rows, refuse=exc)
        v._get_db = lambda old_ipam=old_ipam: old_ipam
        check(
            v._load_ipam(7, strict=True) == want_ipam
            and len(old_ipam.log) == 2
            and "family" not in old_ipam.log[1][0]
            and old_ipam.log[1][0] == old_ipam.log[0][0].replace(" AND family=4", "")
            and old_ipam.log[1][1] == (7,),
            f"_load_ipam: error 1054 ({label}) is an IPAM Lite before 1.10.0: the read it always was, once (got {[s for s, _p in old_ipam.log]})",
        )
    for label, db in (
        ("an error that is not 1054", IpamDB(ipam_rows, refuse=_DbErr(2013, "Lost connection"))),
        (
            "the read without family failing",
            IpamDB(ipam_rows, refuse=_DbErr(1054, "Unknown column"), then=_DbErr(2013, "Lost connection")),
        ),
    ):
        v._get_db = lambda db=db: db
        try:
            v._load_ipam(7, strict=True)
            raised6 = None
        except v._CrossReferenceFailed as e:
            raised6 = str(e)
        check(
            bool(raised6) and len(db.log) == (1 if db.then is None else 2) and v._load_ipam(7) == ({}, {}),
            f"_load_ipam: {label} is a failed read for a scan, never an empty answer (got {raised6!r})",
        )
    not_installed = IpamDB(ipam_rows, refuse=_DbErr(1146, "Table 'jen.ipam_static_entries' doesn't exist"))
    v._get_db = lambda: not_installed
    check(
        v._load_ipam(7, strict=True) == ({}, {}) and len(not_installed.log) == 1,
        "_load_ipam: IPAM Lite not installed (error 1146) is still an empty answer, and is not retried",
    )

    # the templates and the manifest
    if jinja2 is not None:
        env6 = jinja2.Environment(
            loader=jinja2.DictLoader(
                {
                    "base.html": "{% block title %}{% endblock %}{% block content %}{% endblock %}",
                    "_investigate.html": "{% macro investigate_link(who, style) %}[investigate {{ who }}]{% endmacro %}",
                    "passive6.html": pathlib.Path(ROOT, "templates", "network_discovery", "passive6.html").read_text(
                        encoding="utf-8"
                    ),
                    "index.html": pathlib.Path(ROOT, "templates", "network_discovery", "index.html").read_text(
                        encoding="utf-8"
                    ),
                }
            ),
            autoescape=True,
            undefined=jinja2.StrictUndefined,
        )
        env6.filters["utcfmt"] = lambda value: str(value)
        env6.globals.update(
            icon=lambda *a, **k: "", csrf_token=lambda: "t", url_for=lambda endpoint, **k: "/" + endpoint, csp_nonce="n"
        )

        def page_of(rows, notes=()):
            return env6.get_template("passive6.html").render(
                rows=rows,
                notes=list(notes),
                unknown_count=sum(1 for r in rows if r["status"] == "unknown"),
                on_link_count=sum(1 for r in rows if r["on_link"]),
                status_labels=v.PASSIVE_STATUS_LABELS,
                status_icons=v.PASSIVE_STATUS_ICONS,
            )

        html6 = page_of(rows6)
        check(
            html6.count("<tr data-status=") == 6
            and html6.count('<tr data-status="unknown">') == 2
            and 'data-nd6-unknown="2"' in html6
            and html6.count("[investigate ") == 6
            and "On the network, not from DHCP" in html6
            and "2001:db8:ff00::/56" in html6
            and "link-local address only" in html6
            and "not in the neighbor table" in html6
            and "10.1.0.44" in html6
            and "data-nd6-empty" not in html6,
            "passive6.html: a row for each device with its status, the Investigate link, the delegated prefix with its length and the IPv4 client it links to",
        )
        empty6 = page_of([], notes=[v.PASSIVE_KEA_UNREAD, "a <b>note</b>"])
        check(
            "data-nd6-empty" in empty6
            and empty6.count("data-nd6-note") == 2
            and "a &lt;b&gt;note&lt;/b&gt;" in empty6
            and 'data-nd6-unknown="0"' in empty6,
            "passive6.html: with nothing to show it says so, and each note is printed once, escaped",
        )
        index_src = pathlib.Path(ROOT, "templates", "network_discovery", "index.html").read_text(encoding="utf-8")
        check(
            index_src.count('data-nd-note="ipv6"') == 1
            and index_src.count("url_for('network_discovery.passive6')") == 1
            and '{% if ipv6_enabled %}\n<div class="alert alert-info" data-nd-note="ipv6">' in index_src,
            "index.html: the one link to the IPv6 page is in the note drawn only while IPv6 is on in Jen",
        )
    manifest6 = json.loads(pathlib.Path(ROOT, "manifest.json").read_text(encoding="utf-8"))
    check(
        manifest6["version"] == "1.5.1" and manifest6["requires_jen"] == "7.4.0" and manifest6["plugin_api"] == 3,
        f"manifest: 1.5.1 needs Jen 7.4.0 (it imports the IPv6 names); plugin_api is unchanged (got {manifest6['version']}, {manifest6['requires_jen']})",
    )

    if failures:
        print(f"\n{len(failures)} check(s) failed")
        return 1
    print("\nall plugin checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
