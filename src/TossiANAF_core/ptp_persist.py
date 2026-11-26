# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ptp_persist.py — PTP the operator runs by hand (a tmux session, ./ptp4l from a linuxptp build) comes back at boot the
same way (operator 2026-10-21: "if my server got restarted, our ptp ... running in tmux got stopped; make TossiANAF run
those again, very fast").

From the LIVE processes (their binary, arguments, working directory): one systemd unit per daemon,
<tag>-ptp4l-<if>.service and <tag>-phc2sys-<if>.service (names.TAG), ordered after the PF's VF unit, Restart=always. They are
ENABLED for the next boot only — never started now (a second ptp4l on the same port would fight the running one).
A daemon systemd already manages is left alone.
"""
from __future__ import annotations

import shlex
from TossiANAF_core.names import TAG

_LIVE = r'''
for p in $(pgrep -x ptp4l) $(pgrep -x phc2sys); do
  u=$(grep -oE '[^/]+\.service' /proc/$p/cgroup | tail -1); echo "@@P $(cat /proc/$p/comm) $(readlink /proc/$p/exe) $(readlink /proc/$p/cwd) ${u:-none} $(tr '\0' '\001' < /proc/$p/cmdline)"
done
'''


def live(run) -> list[dict]:
    out = []
    for ln in (run(f"bash -c {shlex.quote(_LIVE)}") or "").splitlines():
        if not ln.startswith("@@P "):
            continue
        p = ln[4:].split(" ", 4)
        if len(p) < 5:
            continue
        args = [a for a in p[4].split("\x01") if a]
        flag = "-i" if p[0] == "ptp4l" else "-s"          # ptp4l's -s is slave-only; phc2sys's -s is its source
        iface = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == flag), "")
        out.append({"daemon": p[0], "exe": p[1], "cwd": p[2], "systemd": p[3] not in ("", "0", "none"),
                    "unit": p[3] if p[3].endswith(".service") else "", "args": args[1:], "iface": iface})
    return out


# Steps whenever the clock is off by more than this many seconds, not only at the first update (linuxptp's
# step_threshold 0.0 = never again, only slewing). At power-up a grandmaster may serve 1970 until it has GPS; ptp4l
# takes that at its first update, the grandmaster then jumps to the real time and the clock stays 56 years behind:
# slewing it back takes decades (live 2026-10-22, 11-02 and 11-17 on three: rke2 down for hours, its certificates "not
# yet valid"). Locked, the offset is nanoseconds, so no step ever happens then and the radio timing is untouched.
STEP_S = "1.0"


def boot_args(daemon: str, args: list[str]) -> list[str]:
    """The operator's own arguments, plus the step threshold when they set none (ptp4l: --step_threshold, phc2sys: -S;
    both beat the config file). The operator's config file is never edited."""
    a = list(args)
    if any(x == "--step_threshold" or x.startswith("--step_threshold=") for x in a):
        return a
    if daemon == "ptp4l":
        return a + ["--step_threshold", STEP_S]
    if daemon == "phc2sys" and "-S" not in a:
        return a + ["-S", STEP_S]
    return a


def unit_text(d: dict) -> tuple[str, str]:
    name = f"{TAG}-{d['daemon']}-{d['iface']}.service"
    after = (f"{TAG}-vfs-{d['iface']}.service" if d["daemon"] == "ptp4l" else f"{TAG}-ptp4l-{d['iface']}.service")
    cmd = " ".join(shlex.quote(a) for a in [d["exe"], *boot_args(d["daemon"], d["args"])])
    # ptp4l is 'started' only once it is LOCKED (port SLAVE) or 60 s passed: what is ordered after it (Kubernetes,
    # hence the DU) starts on a synced clock
    # ptp4l: started once its port is SLAVE; phc2sys: started once it has stepped and locked the system clock (s2) —
    # live 2026-10-21 the clock step landed on rke2's start and its static-pod check never passed
    # the wait ends early when there is nothing to wait for: no carrier on the port, or (phc2sys) ptp4l never locked —
    # Kubernetes (the whole RAN) is never held up longer than it must (operator 2026-10-21: "latency is a factor")
    dep = f" {TAG}-ptp4l-{d['iface']}.service" if d["daemon"] == "phc2sys" else ""
    post = f"ExecStartPost={WAIT} {name} 60 {d['iface']}{dep}\n"
    # phc2sys starts only once the NIC's clock has a real time (after 2020): the system clock keeps its own (the RTC's)
    # meanwhile and never goes back to 1970; systemd tries again every few seconds (Restart=always). Kubernetes is
    # ordered after it, not bound to it: it starts on the RTC's time
    pre = (f"ExecStartPre={SANE} {d['iface']} 25 {shlex.quote(d['exe'].rsplit('/', 1)[0] + '/phc_ctl')}\n"
           if d["daemon"] == "phc2sys" else "")
    return name, (f"# {TAG}: recreated from the running {d['daemon']} (operator's own command)\n[Unit]\n"
                  f"Description=TossiANAF: {d['daemon']} on {d['iface']} (as the operator ran it)\n"
                  f"After=network.target {after}\nWants={after}\n\n[Service]\nWorkingDirectory={d['cwd']}\n"
                  f"{pre}ExecStart={cmd}\n{post}TimeoutStartSec=150\nRestart=always\nRestartSec=2\n\n[Install]\n"
                  f"WantedBy=multi-user.target\n")


WAIT = f"/usr/local/sbin/{TAG}-ptp-wait-lock"
_WAIT_SCRIPT = """#!/bin/bash
# TossiANAF: wait until unit $1 is locked (ptp4l: its port SLAVE; phc2sys: the clock stepped and locked, s2), at most $2 s.
# Only THIS start of the unit counts (a line from before a reboot never does). Stops early: no carrier on port $3 for
# 10 s, or unit $4 (the ptp4l phc2sys follows) is not locked.
u=$1; n=${2:-60}; ifc=$3; dep=$4
LOCK=' to SLAVE on |phc offset +-?[0-9]+ s2 '
lines() { local inv; inv=$(systemctl show -p InvocationID --value "$1" 2>/dev/null)
  if [ -n "$inv" ]; then journalctl -q _SYSTEMD_INVOCATION_ID="$inv" -o cat 2>/dev/null; else journalctl -q -b -u "$1" -o cat 2>/dev/null; fi; }
[ -n "$dep" ] && ! lines "$dep" | grep -qE "$LOCK" && exit 0
for i in $(seq 1 "$n"); do
  lines "$u" | grep -qE "$LOCK" && exit 0
  [ -n "$ifc" ] && [ "$i" -ge 10 ] && [ "$(cat /sys/class/net/$ifc/carrier 2>/dev/null)" != 1 ] && exit 0
  sleep 1
done
exit 0
"""


SANE = f"/usr/local/sbin/{TAG}-ptp-sane-phc"
_SANE_SCRIPT = """#!/bin/bash
# TossiANAF: before phc2sys copies the PTP clock of NIC $1 to the system clock: wait (at most $2 s) until that clock has a
# real time (after 2020; a grandmaster without GPS yet serves 1970), else exit 1 and systemd tries again ($3: phc_ctl).
# No phc_ctl beside the daemons: nothing to check, phc2sys starts as before.
ifc=$1; n=${2:-25}; ctl=$3
[ -x "$ctl" ] || exit 0
for i in $(seq 1 "$n"); do
  t=$("$ctl" "$ifc" get 2>/dev/null | grep -oE 'clock time is [0-9]+' | grep -oE '[0-9]+$')
  [ -n "$t" ] && [ "$t" -ge 1577836800 ] && exit 0
  sleep 1
done
echo "the PTP clock of $ifc has no real time yet (${t:-unreadable}): phc2sys waits for the grandmaster"
exit 1
"""


def install_scripts(run) -> None:
    """The helpers TossiANAF's PTP units call: the lock wait and the real-time guard (kept as this version has them)."""
    q = shlex.quote
    for text, path in ((_WAIT_SCRIPT, WAIT), (_SANE_SCRIPT, SANE)):
        run(f"cmp -s <(printf '%s' {q(text)}) {path} || {{ printf '%s' {q(text)} > {path} && chmod 755 {path}; }}")


def persist(run) -> list[str]:
    done = []
    install_scripts(run)
    for d in live(run):
        if d["systemd"] and not d.get("unit", "").startswith(f"{TAG}-"):
            done.append(f"{d['daemon']} on {d['iface']}: run by {d.get('unit') or 'systemd'} — left alone")
            continue                                  # TossiANAF's own units are kept current (never restarted now)
        done.append(write_unit(d, run))
    return done or ["no ptp4l / phc2sys running — nothing to persist"]


def write_unit(d: dict, run) -> str:
    """One daemon's boot unit, written and enabled (never started now). `d`: {daemon, exe, cwd, args, iface} — a live
    process or a dependency record."""
    if not d.get("iface") or not str(d.get("exe") or "").startswith("/"):
        return f"{d.get('daemon')}: interface or binary unknown — not persisted"
    name, text = unit_text(d)
    q = shlex.quote
    path = f"/etc/systemd/system/{name}"
    out = run(f"cmp -s <(printf '%s' {q(text)}) {q(path)} && echo @@SAME || {{ printf '%s' {q(text)} > {q(path)} "
              f"&& systemctl daemon-reload && systemctl enable {q(name)} >/dev/null 2>&1 && echo @@OK; }}")
    return f"{name}: {'unchanged' if '@@SAME' in (out or '') else 'enabled for boot' if '@@OK' in (out or '') else 'FAILED ' + (out or '')[-120:]}"


_CLUSTER = ("rke2-server", "rke2-agent", "k3s", "k3s-agent", "snap.microk8s.daemon-kubelite")


def cluster_at_boot(run, after_ptp: list[str], after_units: list[str] | None = None) -> list[str]:
    """The node's Kubernetes service starts at boot (the stack's pods come back by themselves); when the stack depends
    on a PTP clock it starts only after that clock has locked (<= 60 s), so the workloads start on a synced clock.
    `after_units`: the units that run phc2sys (from the dependency records); `after_ptp`: interfaces of TossiANAF's own
    units (older callers). Never started or stopped now."""
    q = shlex.quote
    out = []
    units_after = sorted(set(after_units or []) | {f"{TAG}-phc2sys-{pf}.service" for pf in after_ptp})
    for svc in _CLUSTER:
        st = run(f"systemctl is-enabled {svc}.service 2>/dev/null; echo '|'; systemctl is-active {svc}.service 2>/dev/null") or ""
        en, _, act = (x.strip() for x in st.partition("|"))
        if act != "active" or en in ("", "not-found"):
            continue                                       # not this node's running Kubernetes
        dropin = f"/etc/systemd/system/{svc}.service.d/20-{TAG}-after-ptp.conf"
        if units_after:
            units = " ".join(units_after)
            text = (f"# {TAG}: the stack depends on a PTP clock - Kubernetes starts once it is locked\n[Unit]\n"
                    f"After={units}\nWants={units}\n")
            r = run(f"mkdir -p /etc/systemd/system/{svc}.service.d && (cmp -s <(printf '%s' {q(text)}) {dropin} || "
                    f"printf '%s' {q(text)} > {dropin}) && systemctl daemon-reload && echo @@OK")
            out.append(f"{svc}: starts after PTP locks ({units})" if "@@OK" in (r or "") else f"{svc}: drop-in FAILED")
        else:
            run(f"[ -f {dropin} ] && rm -f {dropin} && systemctl daemon-reload; true")
        if en != "enabled":
            r = run(f"systemctl enable {svc}.service >/dev/null 2>&1 && echo @@OK")
            out.append(f"{svc}: enabled at boot (was {en})" if "@@OK" in (r or "") else f"{svc}: enable FAILED")
        else:
            out.append(f"{svc}: already starts at boot")
    return out or ["no running Kubernetes service found to start at boot"]
