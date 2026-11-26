# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
known_good_restore.py — bring a server back to the state its stack last SERVED with, fast (operator 2026-10-21: "after my
restart my TossiANAF should bring back my stack to working condition ... ptp, hugepages, vfs, dpdk binding ... any
networking wiped for core and RAN ... and it should not take time"; "it should hold our state, and should know what
things it depends on").

Each perception cycle this server's executor compares:
  * Kubernetes: the node's cluster service is running (stuck starting = restarted, see below);
  * every host dependency of every workload that is meant to run here, against the record taken while the stack served
    with the configuration in force now (TossiANAF_core.stackdeps: NICs and their addresses, host routes, forwarding, VFs,
    PCI drivers, hugepages, the PTP daemons and their files — whatever THAT workload's spec and config name, on any
    split, any server; a workload scaled to 0 is stopped on purpose and left alone).
A difference is a measured fault with one fix, restore-known-good, which puts back exactly the recorded values (never
values from anywhere else) in boot order and checks again. Two more, measured after a restart (live 2026-10-21):
  * Kubernetes stuck starting: rke2 kept answering "no current running pod found" for control-plane pods that ran
    (its API server answered ready) — a restart of the cluster service clears it, at once instead of after minutes;
  * a stack pod that crashed BEFORE Kubernetes was ready (no DNS / service rules yet) waits out its crash back-off for
    minutes after nothing is wrong any more — it is restarted once.
For the console, recovery() lays out the restart as steps with their times since boot (operator 2026-10-21: "my
dashboard should show these things when it is doing this").
"""
from __future__ import annotations

import json
import os
import shlex
import time
import urllib.request
from TossiANAF_core.names import NS, TAG

STATUS_API_URL = os.getenv("STATUS_API_URL", f"http://master-agent.{NS}:8090").rstrip("/")
_CLUSTER = ("rke2-server", "rke2-agent", "k3s", "k3s-agent", "snap.microk8s.daemon-kubelite")
_CACHE: dict = {}
STUCK_S = int(os.getenv("TOSSIANAF_CLUSTER_STUCK_S", "240"))
# the measured stuck signature (rke2: its static-pod check says "no current running pod" while the API server answers
# ready) needs no long timer: this long into 'activating' is enough
STUCK_SIG_S = int(os.getenv("TOSSIANAF_CLUSTER_STUCK_SIG_S", "60"))
CRASH_N = int(os.getenv("TOSSIANAF_CLUSTER_CRASH_N", "5"))          # restarts without coming up = a crash loop
CLOCK_TOL_S = float(os.getenv("TOSSIANAF_CLOCK_TOL_S", "10"))       # this server's clock vs TossiANAF's own
RECOVERY_WINDOW_S = int(os.getenv("TOSSIANAF_RECOVERY_WINDOW_S", "1800"))      # a boot this recent is shown as a restart
SERVED_BEFORE_S = 900                         # served this shortly before a restart: the recovery waits to serve again
POD_SETTLE_S = 30                       # DNS and service rules follow the cluster service by a few seconds
_ACTED: dict = {}                       # (boot, kind, key) -> (ts, what): what TossiANAF itself did after this boot
_FIRST_OK: dict = {}                    # (boot, step) -> first time seen done (steps without a timestamp of their own)

_LIVE = r'''
echo "@@CLK $(date +%s.%N) $(cut -d' ' -f1 /proc/uptime) $(cat /sys/class/rtc/rtc0/since_epoch 2>/dev/null || echo -)"
echo "@@BOOT $(awk '/^btime/{print $2}' /proc/stat) $(date +%s)"
for svc in __CLUSTER__; do e=$(systemctl is-enabled $svc.service 2>/dev/null); [ -n "$e" ] && [ "$e" != not-found ] || continue
  a=$(systemctl is-active $svc.service 2>/dev/null)
  echo "@@CL $svc $e $a $(systemctl show -p StateChangeTimestampMonotonic -p NRestarts -p ActiveEnterTimestampMonotonic $svc.service 2>/dev/null | tr '\n' ' ')"
  [ "$a" = activating ] && echo "@@CLX $svc $(journalctl -q -u $svc.service --since -60s -o cat 2>/dev/null | grep -c 'no current running pod found') $(timeout 6 __KUBECTL__ get --raw /readyz 2>/dev/null | head -c 12)"
  if [ "$a" != active ]; then inv=$(systemctl show -p InvocationID --value $svc.service 2>/dev/null)
    [ -n "$inv" ] && echo "@@CLF $svc $(journalctl -q _SYSTEMD_INVOCATION_ID=$inv -o cat 2>/dev/null | grep -iE 'fatal|level=error|error:' | tail -1 | tr -s ' \t' ' ' | cut -c1-300)"; fi
done
for u in $(ls /etc/systemd/system 2>/dev/null | grep -E '^__TAG__-.*[.]service$') $(for s in __CLUSTER__; do echo $s.service; done); do
  m=$(systemctl show -p ActiveEnterTimestampMonotonic --value $u 2>/dev/null); [ -n "$m" ] && [ "$m" != 0 ] && echo "@@U $u $(systemctl is-active $u 2>/dev/null) $m"
done
for n in /sys/class/net/*; do d=$(basename $n); [ -d $n/bridge ] && continue; echo "@@NIC $d $(cat $n/operstate) $(cat $n/mtu) $(ip -o -4 addr show dev $d scope global 2>/dev/null | awk '{print $4}' | tr "\n" ",")"; done
for p in $(pgrep -x ptp4l) $(pgrep -x phc2sys); do echo "@@PTP $(cat /proc/$p/comm) $(tr '\0' ' ' < /proc/$p/cmdline)"; done
'''


def record(server: str, ttl: float = 60) -> dict | None:
    """The newest known-good state of `server` (from the master), cached briefly; None when there is none."""
    hit = _CACHE.get(server)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    v = None
    try:
        with urllib.request.urlopen(f"{STATUS_API_URL}/api/v1/agents/known-good/{server}", timeout=5) as r:
            v = (json.load(r) or {}).get("state")
    except Exception:  # noqa: BLE001 — no record reachable: nothing is compared, nothing restored
        v = None
    _CACHE[server] = (time.time(), v)
    return v


def _kubectl() -> str:
    from TossiANAF_core.change.adapters import helm as _helm
    return _helm.KUBECTL


def _live(run) -> dict | None:
    """What runs on the host now; None when the host did not answer (unreachable: nothing is compared — live
    2026-10-21 every recorded NIC was reported 'does not exist' while the server rebooted)."""
    out = {"cluster": [], "nics": {}, "ptp": [], "units": {}, "boot": 0.0, "now": time.time(), "clock": None}
    script = _LIVE.replace("__CLUSTER__", " ".join(_CLUSTER)).replace("__TAG__", TAG).replace("__KUBECTL__", _kubectl())
    t0 = time.time()
    raw = run(f"bash -c {shlex.quote(script)}") or ""
    out["read"] = (t0, time.time())                       # TossiANAF's own clock around the read
    if "@@NIC " not in raw:
        return None
    uptime = None
    for ln in raw.splitlines():
        p = ln.split()
        if ln.startswith("@@CLK ") and len(p) >= 3:
            try:
                uptime = float(p[2])
                out["clock"] = {"now": float(p[1]), "uptime": uptime,
                                "rtc": float(p[3]) if len(p) > 3 and p[3].isdigit() else None}
            except ValueError:
                pass
        elif ln.startswith("@@BOOT ") and len(p) >= 3 and p[1].isdigit() and p[2].isdigit():
            out["boot"], out["now"] = float(p[1]), float(p[2])
        elif ln.startswith("@@CLF ") and len(p) >= 2:
            c = next((c for c in out["cluster"] if c["svc"] == p[1]), None)
            if c is not None and len(p) > 2:
                c["exit_line"] = ln.split(" ", 2)[2].strip()
        elif ln.startswith("@@CLX ") and len(p) >= 3:
            c = next((c for c in out["cluster"] if c["svc"] == p[1]), None)
            if c is not None:
                c["not_synced"] = int(p[2]) if p[2].isdigit() else 0
                c["api_ready"] = len(p) > 3 and p[3] == "ok"
        elif ln.startswith("@@U ") and len(p) >= 4 and p[3].isdigit():
            out["units"][p[1]] = {"active": p[2], "at_s": int(p[3]) / 1e6}            # seconds after boot
        elif ln.startswith("@@CL ") and len(p) >= 4:
            # how long in this state and how often restarted, on the monotonic clock: a clock step (live 2026-10-22:
            # the system clock went to 1970) or a restart loop (each restart is a new state change) moves neither
            kv = dict(x.split("=", 1) for x in p[4:] if "=" in x)
            mono = lambda k: int(kv[k]) / 1e6 if str(kv.get(k, "")).isdigit() else 0.0          # noqa: E731
            since = mono("StateChangeTimestampMonotonic")
            out["cluster"].append({"svc": p[1], "enabled": p[2], "active": p[3],
                                   "for_s": int(uptime - since) if uptime is not None and since else 0,
                                   "restarts": int(kv["NRestarts"]) if str(kv.get("NRestarts", "")).isdigit() else 0,
                                   "ever_active": mono("ActiveEnterTimestampMonotonic") > 0})
        elif ln.startswith("@@NIC ") and len(p) >= 4:
            out["nics"][p[1]] = {"state": p[2], "mtu": p[3], "addrs": [a for a in (p[4] if len(p) > 4 else "").split(",") if a]}
        elif ln.startswith("@@PTP ") and len(p) >= 3:
            args = p[2:]
            flag = "-i" if p[1] == "ptp4l" else "-s"
            out["ptp"].append({"daemon": p[1], "iface": next((args[i + 1] for i, a in enumerate(args[:-1]) if a == flag), "")})
    return out


_LAST: dict = {}                        # the last comparison: its live view and items (recovery() reads it)


def _cluster_item(c: dict) -> dict:
    """'activating' is normal for a minute or two at boot. It is stuck when rke2's own static-pod check keeps saying
    "no current running pod found" while the API server answers ready (live 2026-10-21: the boot-time clock step landed
    on rke2's start, it waited 7 min until restarted), or on any cluster after STUCK_S."""
    act, for_s = c["active"], c.get("for_s", 0)
    if act != "active" and c.get("restarts", 0) >= CRASH_N:
        # it starts, exits and is started again: a restart by TossiANAF is what systemd already does every few seconds —
        # what stops it is in its own last words (live 2026-10-22: rke2 exited 800 times with "server time isn't set
        # properly: 1970-01-01", and the old wall-clock timer said "activating for 1s" every cycle)
        line = c.get("exit_line") or ""
        return {"kind": "cluster", "key": c["svc"], "ok": False, "restart": False, "fixable": False,
                "active": act, "for_s": for_s, "restarts": c["restarts"], "exit_line": line,
                "evidence": (f"{c['svc']} cannot start" + (f" — its last run ended: \"{line}\"" if line else "")
                             + f"; it exits and is started again ({c['restarts']} restarts"
                             + (", never up since boot)" if not c.get("ever_active") else ")")
                             + "; Kubernetes on this server is down")}
    sig = act == "activating" and c.get("api_ready") and c.get("not_synced", 0) >= 2 and for_s > STUCK_SIG_S
    stuck = act == "activating" and (sig or for_s > STUCK_S)
    ev = f"{c['svc']} is {act} for {for_s}s (enabled: {c['enabled']})"
    if sig:
        ev += (f" — stuck: the API server answers ready, yet {c['svc']} logged 'no current running pod found' "
               f"{c['not_synced']}x in the last 60 s (its start-up check never passes); a restart clears it")
    elif stuck:
        ev += f" — stuck: still not ready after {STUCK_S}s"
    return {"kind": "cluster", "key": c["svc"], "ok": act == "active" or (act == "activating" and not stuck),
            "restart": stuck, "evidence": ev, "active": act, "for_s": for_s}


def _clock_item(live: dict) -> dict | None:
    """This server's system clock against TossiANAF's own (the time around the read; TOSSIANAF_CLOCK_TOL_S of slack), with
    its hardware clock (RTC) and what sets it (a phc2sys copying a PTP clock) as evidence. A wrong clock breaks what
    checks time on the server — certificates, Kubernetes, logs (live 2026-10-22: rke2 refused to start on 1970)."""
    ck, rd = live.get("clock"), live.get("read")
    if not ck or not rd:
        return None
    from TossiANAF_core.stackdeps import _ago, _utc
    t0, t1 = rd
    skew = ck["now"] - t0 if ck["now"] < t0 else (ck["now"] - t1 if ck["now"] > t1 else 0.0)
    ok = abs(skew) <= CLOCK_TOL_S
    setters = sorted({f"{p['daemon']} on {p['iface'] or 'auto'}" for p in live.get("ptp") or [] if p["daemon"] == "phc2sys"})
    rtc = ck.get("rtc")
    ev = (f"the system clock reads {_utc(ck['now'])} — {_ago(skew)} {'behind' if skew < 0 else 'ahead of'} TossiANAF's "
          f"clock ({_utc(t1)})" if not ok else f"the system clock is within {CLOCK_TOL_S:.0f} s of TossiANAF's clock")
    if not ok:
        if rtc and abs(rtc - t1) <= max(CLOCK_TOL_S, 60):
            ev += f"; its own hardware clock (RTC) has the right time ({_utc(rtc)}): the system clock was set away from it"
        ev += (f"; it is set by {', '.join(setters)} (from the PTP clock)" if setters else
               "; nothing here sets it from PTP (no phc2sys runs)")
    return {"kind": "clock", "key": "system", "ok": ok, "fixable": False, "evidence": ev, "skew_s": skew,
            "set_by": setters}


def _cluster_ready_at(live: dict) -> float | None:
    """Epoch when this boot's cluster service became active (None while it is not)."""
    c = next((c for c in live["cluster"] if c["active"] == "active"), None)
    u = (live.get("units") or {}).get(f"{c['svc']}.service") if c else None
    if not c:
        return None
    if u and live.get("boot"):
        return live["boot"] + u["at_s"]
    return live["now"] - c.get("for_s", 0)


def _pod_items(live: dict, pods: list[dict] | None) -> list[dict]:
    """Stack pods waiting in crash back-off for a crash that happened before Kubernetes was ready: restarted once."""
    ready_at = _cluster_ready_at(live)
    if not pods or ready_at is None or live["now"] < ready_at + POD_SETTLE_S:
        return []
    out = []
    for p in pods:
        last = p.get("last_finished")
        if p.get("waiting") == "CrashLoopBackOff" and last and last < ready_at + POD_SETTLE_S:
            out.append({"kind": "pod", "key": f"{p['ns']}/{p['name']}", "ok": False,
                        "evidence": (f"{p['ns']}/{p['name']} waits in crash back-off ({p.get('restarts', 0)} restarts); "
                                     f"its last crash ({_hm(last)}) came before Kubernetes was ready ({_hm(ready_at)}) "
                                     f"— nothing it needed was up yet, so it is restarted now instead of waiting")})
    return out


def _hm(t: float | None) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(t)) if t else "?"


def drift(run, pods=None, deps=None) -> list[dict]:
    """[{kind, key, ok, evidence}] for everything that can be checked now ([] when the host did not answer): the
    cluster service, after a restart the stack's pods, and `deps()` -> the dependency items of the workloads meant to
    run here (stackdeps.survey). `pods`: () -> the stack's pods now (None: unreadable)."""
    live = _live(run)
    if live is None:
        _LAST.clear()
        return []
    out = []
    ck = _clock_item(live)
    if ck:
        out.append(ck)
    want_cl = [c for c in live["cluster"] if c["enabled"] == "enabled" or c["active"] == "active"]
    for c in want_cl[:1]:
        out.append(_cluster_item(c))
    stack_pods = None
    ready_at = _cluster_ready_at(live)
    # the stack's pods are read only after a (re)start of this server or of its cluster: that is when they matter
    if pods is not None and ready_at is not None and live["now"] - ready_at < RECOVERY_WINDOW_S:
        try:
            stack_pods = pods()
        except Exception:  # noqa: BLE001 — unreadable pods: nothing about them is claimed
            stack_pods = None
        out += _pod_items(live, stack_pods)
    if deps is not None:
        try:
            out += [d for d in deps() or [] if d.get("kind") in DEP_KINDS]
        except Exception:  # noqa: BLE001 — a dependency survey that fails claims nothing
            pass
    _LAST.update(live=live, items=out, pods=stack_pods, at=time.time())
    return out


DEP_KINDS = ("nic", "route", "sysctl", "vfs", "pci", "hugepages", "timing")


def restore(run, apply_deps, dry: bool = False, pods=None, deps=None) -> tuple[bool, str]:
    """Put back what differs, in boot order: the cluster service, every recorded host dependency (`apply_deps(items,
    dry) -> (ok, [what was done], [(kind, key, command)])`, stackdeps.restore), pods in a back-off they no longer
    need. Then check again."""
    found = drift(run, pods, deps)
    items = [d for d in found if not d["ok"] and d.get("fixable", True)]
    if not items:
        held = [d for d in found if d["ok"] is False]
        if held:
            # something IS wrong, just nothing this restore may put back: never a success (live 2026-10-22: a stuck
            # ptp4l on three answered "no-op: this server matches" twice, both counted as a fix applied, and
            # diagnosis never tried anything else)
            return False, ("nothing to put back — what fails here is not a recorded value this restore can restore: "
                           + "; ".join(f"{d['kind']} {d['key']}: {d['evidence'][:160]}" for d in held[:4]))
        return True, "no-op: this server matches the state its stack served with"
    q = shlex.quote
    done = []
    boot = (_LAST.get("live") or {}).get("boot")
    for d in [d for d in items if d["kind"] == "cluster"]:
        if dry:
            done.append(f"[dry-run] would {'restart' if d.get('restart') else 'start'} {d['key']}")
            continue
        verb = "restart" if d.get("restart") else "start"
        cmd = f"systemctl {verb} --no-block {q(d['key'])}.service"
        run(cmd)
        done.append(f"{verb}ed {d['key']}" if verb == "start" else f"restarted {d['key']} (stuck activating)")
        _ACTED[(boot, "cluster", d["key"])] = (time.time(), cmd)
    dep_items = [d for d in items if d["kind"] in DEP_KINDS]
    if dep_items:
        _, msgs, acted = apply_deps(dep_items, dry)
        done += msgs
        for kind, key, cmd in acted:
            _ACTED[(boot, kind, key)] = (time.time(), cmd)
    for d in [d for d in items if d["kind"] == "pod"]:
        if dry:
            done.append(f"[dry-run] would restart pod {d['key']}")
            continue
        ns, name = d["key"].split("/", 1)
        cmd = f"{_kubectl()} -n {q(ns)} delete pod {q(name)} --wait=false"
        run(cmd)
        done.append(f"restarted pod {d['key']} (out of a crash back-off it no longer needs)")
        _ACTED[(boot, "pod", d["key"])] = (time.time(), cmd)
    if dry:
        return True, "; ".join(done)
    time.sleep(3)
    # the cluster, the clock and pods take longer: re-checked next cycle
    left = [d for d in drift(run, None, deps) if not d["ok"] and d.get("fixable", True)
            and d["kind"] in ("nic", "route", "sysctl", "vfs", "pci", "hugepages")]
    return (not left), "; ".join(done) + (f" — still different: {[d['evidence'] for d in left]}" if left else "")


def _dep_title(d: dict) -> str:
    dep = d.get("dep") or {}
    if d["kind"] == "vfs":
        return f"VFs on {d['key']} as recorded"
    if d["kind"] == "pci":
        return f"PCI {d['key']} bound to {dep.get('driver') or 'its driver'}"
    if d["kind"] == "hugepages":
        return f"Hugepages ({d['key']}) reserved"
    if d["kind"] == "timing" and dep.get("daemon") == "phc2sys":
        return "System clock locked to PTP (phc2sys)"
    if d["kind"] == "timing":
        return f"PTP locked ({dep.get('daemon') or 'ptp4l'} on {dep.get('iface') or '?'})"
    return d["key"]


def recovery(serving: dict | None = None) -> dict | None:
    """This server's restart as steps — each with its time after boot and what brought it back (a boot unit TossiANAF wrote,
    or an TossiANAF action) — while the boot is recent. From the last comparison; None outside the window."""
    live, items = _LAST.get("live"), _LAST.get("items") or []
    if not live or not live.get("boot") or live["now"] - live["boot"] > RECOVERY_WINDOW_S:
        return None
    boot, now, units = live["boot"], live["now"], live.get("units") or {}
    steps: list[dict] = []

    def add(key, title, ok, at=None, how="", waiting=""):
        if ok and at is None:
            at = _FIRST_OK.setdefault((boot, key), now)      # no timestamp of its own: when first seen done
        steps.append({"key": key, "title": title, "ok": bool(ok), "at": at if ok else None,
                      "after_boot_s": int(round(at - boot)) if ok and at else None,
                      "how": how if ok else "", "waiting": "" if ok else waiting})

    def unit_at(u):
        x = units.get(u)
        return boot + x["at_s"] if x and x.get("active") == "active" else None

    add("boot", "Server booted", True, boot, "the host started")
    for d in sorted((d for d in items if d["kind"] in ("vfs", "pci", "hugepages", "timing")),
                    key=lambda d: (("vfs", "pci", "hugepages", "timing").index(d["kind"]),
                                   (d.get("dep") or {}).get("daemon") == "phc2sys")):
        a = _ACTED.get((boot, d["kind"], d["key"]))
        unit = d.get("unit") or ""
        if d["ok"] and a:
            add(f"{d['kind']}:{d['key']}", _dep_title(d), True, a[0], f"restored by TossiANAF: {a[1]}")
        elif d["ok"] and unit_at(unit):
            add(f"{d['kind']}:{d['key']}", _dep_title(d), True, unit_at(unit),
                f"boot unit {unit}" + (" (written by TossiANAF from the dependency record)" if unit.startswith(f"{TAG}-")
                                       else ""))
        else:
            add(f"{d['kind']}:{d['key']}", _dep_title(d), d["ok"], None, "as recorded", d["evidence"])
    clock = any(d["kind"] == "timing" for d in items)
    ck = next((d for d in items if d["kind"] == "clock"), None)
    if ck:
        if not ck["ok"]:
            _FIRST_OK.setdefault((boot, "clock-wrong"), now)
        # right since boot unless seen wrong this boot (then: when it was first seen right)
        add("clock", "System clock right", ck["ok"], None if (boot, "clock-wrong") in _FIRST_OK else boot,
            f"set from PTP by {', '.join(ck['set_by'])}" if ck.get("set_by") else "the host's own time", ck["evidence"])
    c = next((d for d in items if d["kind"] == "cluster"), None)
    if c:
        unit = f"{c['key']}.service"
        a = _ACTED.get((boot, "cluster", c["key"]))
        done = c.get("active") == "active"
        how = (f"restarted by TossiANAF at {_hm(a[0])} — {a[1]}" if a else
               "started at boot" + (", after the PTP lock (ordered by TossiANAF)" if clock else ""))
        add("cluster", "Kubernetes ready", done, unit_at(unit), how,
            c["evidence"] if not c["ok"] else f"{c['key']} starting for {c.get('for_s', 0)}s")
    nets = [d for d in items if d["kind"] in ("nic", "route", "sysctl")]
    if nets:
        acted = [(kd, k) for (b, kd, k) in _ACTED if b == boot and kd in ("nic", "route", "sysctl")]
        bad = [d for d in nets if not d["ok"]]
        # what the host configures itself comes up with it; what TossiANAF put back, when it did
        add("nics", "Network as recorded (interfaces, addresses, routes)", not bad,
            max(_ACTED[(boot, kd, k)][0] for kd, k in acted) if acted else boot,
            f"put back by TossiANAF: {[k for _, k in acted]}" if acted else f"{len(nets)} item(s) as recorded",
            "; ".join(f"{d['key']}: {d['evidence']}" for d in bad)[:300])
    pods = _LAST.get("pods")
    kicked = [k for (b, kd, k) in _ACTED if b == boot and kd == "pod"]
    if pods is None:
        add("pods", "Stack pods running", False, None, "", "waiting for Kubernetes")
    else:
        notready = [p for p in pods if not p.get("ready")]
        at = max((p.get("ready_at") or 0 for p in pods), default=0) or None
        add("pods", "Stack pods running", not notready, at,
            (f"{len(pods)} pod(s) ready" + (f"; restarted by TossiANAF out of a crash back-off: {kicked}" if kicked else "")),
            "; ".join(f"{p['name']}: {p.get('waiting') or p.get('phase') or 'not ready'}" for p in notready)[:300])
    if serving is not None:
        ok = bool(serving.get("serving"))
        if ok or float(serving.get("last_served") or 0) >= boot - SERVED_BEFORE_S:
            add("service", "Service delivered (UE data both ways)", ok, serving.get("since") if ok else None,
                str(serving.get("evidence") or ""), str(serving.get("evidence") or "no UE served yet"))
        else:
            # no UE had data before the restart: there is no service to bring back, and the restart is not held open
            # waiting for one (live 2026-10-31: three's stack was back in 8.5 min; the phone had no data session before
            # the reboot, and the recovery read 'waiting' for 15 min on 'Service delivered')
            add("service", "No service to bring back", True, boot,
                f"no UE had data in the {SERVED_BEFORE_S // 60} min before the restart")
    done = all(s["ok"] for s in steps)
    return {"booted_at": boot, "steps": steps, "done": done,
            "done_at": max(s["at"] for s in steps) if done else None, "checked": now}
