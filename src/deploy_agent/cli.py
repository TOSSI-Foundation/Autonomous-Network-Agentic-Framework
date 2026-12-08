# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
cli.py — `tossi-core`: the one command.

  sudo tossi-core                     deploy with the defaults (asks once for subscribers, or skip)
  sudo tossi-core deploy --site x.yaml   the defaults, overridden where x.yaml says
  tossi-core plan | status            what a deploy would do / what is deployed (changes nothing)
  sudo tossi-core destroy             remove TossiCore (lists it first, asks to confirm, backs up subscribers)
  sudo tossi-core platform            the NMS and the agents on this server, with Kubernetes (./tossi install); on a
                                      --products core,ran,smo: which products'
                                      agents it installs (a new server: every one; then the ones it has — only grows)
  tossi-core targets                  where TossiCore can go: this host and every server the agents reach
  --target <server>                   deploy / plan / status / destroy on that server instead of this one

Non-interactive: --preset tossicore|oai, --subscribers sims.csv, --skip-subscribers, --yes; --json for machines (the NMS).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time

from deploy_agent import blueprint, engine, kb, kubectl_access, products, questions, runner, selfupdate, subscribers, targets, wizard

STATE_DIR = os.getenv("TOSSI_DEPLOY_STATE", "/var/lib/tossi/deploy")


def _answers(args, d: engine.Deployer, run, say) -> dict | None:
    """The answers for this deploy: from --answers (the NMS / Ansible), else the wizard, else the defaults with the
    flags. {} = already deployed: nothing is asked. None = stop (invalid)."""
    st = d.state()
    if st.get("fingerprint") == d.fp and all(p["status"] in ("done", "compare", "not-wanted") for p in d.plan()) \
            and not (args.answers or args.preset or args.subscribers):
        return {}
    if args.answers:
        with open(args.answers) as fh:
            a = {**questions.defaults(), **json.load(fh)}
        a, kept_dnns, lost = engine.keep_running(a, st.get("record"), d.deployed_answers() if st.get("record") else None)
        if lost:
            say("Not deployed: " + engine.dropped_says(lost) + ".")
            return None
        if kept_dnns:
            say(f"Kept as they run: {', '.join(kept_dnns)} (not in the answers; remove_dnns removes one on purpose).")
    elif not args.yes and sys.stdin.isatty():
        return wizard.run(run, say=say)
    elif live := d.deployed_answers():
        # a redeploy makes the same core as the one deployed: its answers (kept, or read back), never the defaults
        a = {**questions.defaults(), **live, "subscribers": {}}
        say("Using the answers the deployed core was made from (--answers to change them).")
    elif st.get("record"):
        say("Not deployed: the deployed core's answers cannot be read (its record or the NMS), and the defaults would "
            "deploy a different core. Give them: tossi-core deploy --answers <file> (or deploy from the NMS Deploy "
            "page); every deploy after that keeps them.")
        return None
    else:
        a = questions.defaults()
    if args.plmn:
        a["plmn"] = args.plmn
    if args.upf_mode:
        a["upf_mode"] = args.upf_mode
    spec = dict(a.get("subscribers") or {})
    if args.preset:
        spec["preset"] = args.preset
    if args.subscribers:
        spec["vendor"] = subscribers.from_csv(args.subscribers)
    a["subscribers"] = {} if args.skip_subscribers else spec
    return a


def _took(seconds: float) -> str:
    s = int(seconds)
    return f"{s}s" if s < 60 else f"{s // 60}m {s % 60:02d}s"


_ANSI = re.compile(r"\033\[[0-9;]*[A-Za-z]")


def _style(out) -> tuple[bool, bool]:
    """(color, unicode) for this output: color only on a terminal, never with NO_COLOR set or TERM=dumb (no-color.org,
    clig.dev); box and tick characters only when the terminal takes UTF-8, else plain ASCII."""
    tty = out.isatty()
    color = tty and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    return color, "utf" in (getattr(out, "encoding", "") or "").lower()


def box(title: str, body: list[str], tone: str = "36", out=None, width: int = 0) -> str:
    """A rounded box (Terraform's error box, Charm's boxes): title on its top edge, the body wrapped inside."""
    out = out or sys.stdout
    color, uni = _style(out)
    tl, tr, bl, br, h, v = ("╭", "╮", "╰", "╯", "─", "│") if uni else ("+", "+", "+", "+", "-", "|")
    width = width or max(40, min(shutil.get_terminal_size((80, 20)).columns - 2, 76))
    paint = (lambda s: f"\033[{tone}m{s}\033[0m") if color else (lambda s: s)
    inner = width - 4
    rows: list[str] = []
    for part in body:
        text = part
        while len(text) > inner:                           # wrapped at a space, never cut with "…"
            cut = text.rfind(" ", 0, inner + 1)
            cut = cut if cut > inner // 3 else inner
            rows.append(text[:cut].rstrip())
            text = "   " + text[cut:].lstrip()
        rows.append(text)
    head = f"{h} {title} " if title else ""
    top = paint(tl + head + h * max(0, width - 2 - len(head)) + tr)
    mid = [paint(v) + " " + r + " " * max(0, inner - len(_ANSI.sub("", r))) + " " + paint(v) for r in rows]
    bot = paint(bl + h * (width - 2) + br)
    return "\n".join([top, *mid, bot])


class _Steps:
    """Printing for a person, the way established installers do it (Docker Compose's step list, Homebrew's and Bun's
    colors only on a terminal, Terraform's error box; NO_COLOR respected — operator 2026-12-06: "professional, boxes,
    colorful, clear"). On a terminal:

       ✔ Kubernetes                          3m 54s
       ⠏ NMS                                 3m 12s
          ├─ its database running
          └─ downloading mongo:7.0

    Only the running step shows what it is on now, its latest SHOW lines (operator: "which step we are in, not in too
    much detail"): a task once it has run DELAY seconds, every image download. When it ends it folds into its one line;
    when it fails its lines stay, the reason in a red box below. --verbose: every task, nothing folded. Elsewhere (a log
    file) every task is a plain line."""

    DELAY = 1.0
    SHOW = 3
    WIDTH = 36
    SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, out=None, verbose: bool = False):
        self.out = out or sys.stdout
        self.tty = self.out.isatty()
        self.verbose = verbose
        self.color, self.uni = _style(self.out)
        self.open, self.t0 = "", 0.0
        self.lines: list[str] = []                         # what the open step did, latest last
        self.task, self.task_t0, self.task_shown = "", 0.0, True
        self.rows, self.frame = 0, 0                       # terminal rows the live block takes; the spinner's frame
        self.lock = threading.Lock()
        if self.tty:
            threading.Thread(target=self._tick, daemon=True).start()

    # ---- looks
    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.color else s

    def _sym(self, kind: str) -> str:
        if kind == "ok":
            return self._c("32", "✔" if self.uni else "+")
        if kind == "fail":
            return self._c("31", "✖" if self.uni else "x")
        spin = self.SPIN if self.uni else "|/-\\"
        return self._c("36", spin[self.frame % len(spin)])

    def _row(self, sym: str, took: str) -> str:
        return f" {sym} {self.open.strip().ljust(self.WIDTH)} {self._c('2', took.rjust(7))}"

    def _branch(self, text: str, last: bool) -> str:
        mark = ("└─" if last else "├─") if self.uni else ("`-" if last else "|-")
        return self._c("2", f"    {mark} {text}")

    # ---- the live block (only on a terminal)
    def _visible_rows(self, lines: list[str]) -> int:
        cols = max(20, shutil.get_terminal_size((80, 20)).columns)
        return sum(max(1, -(-len(_ANSI.sub("", x)) // cols)) for x in lines)

    def _erase(self) -> None:
        if self.rows:
            self.out.write("\r" + (f"\033[{self.rows - 1}A" if self.rows > 1 else "") + "\033[J")
            self.rows = 0

    def _draw(self) -> None:
        self._erase()
        if not self.open:
            self.out.flush()
            return
        shown = [] if self.verbose else self.lines[-self.SHOW:]
        block = [self._row(self._sym("run"), _took(time.monotonic() - self.t0))]
        block += [self._branch(x, i == len(shown) - 1) for i, x in enumerate(shown)]
        self.out.write("\n".join(block))
        self.out.flush()
        self.rows = self._visible_rows(block)

    def _say_above(self, text: str) -> None:
        """A permanent line, above the live block."""
        self._erase()
        self.out.write(text + "\n")
        self._draw()

    def _tick(self) -> None:
        while True:
            time.sleep(0.15)
            with self.lock:
                if self.open:
                    self.frame += 1
                    if not self.task_shown and time.monotonic() - self.task_t0 >= self.DELAY:
                        self._take_task()
                    self._draw()

    def _take_task(self) -> None:
        if self.task and not self.task_shown:
            self.task_shown = True
            self._add(self.task)

    def _add(self, text: str) -> None:
        self.lines.append(text)
        if self.verbose:
            self._say_above(self._branch(text, False))

    # ---- what the deploy agent calls
    def progress(self, title: str, task: str) -> None:
        with self.lock:
            if self.open != f"  {title}":
                return
            if not self.tty:
                if task:                                   # empty: the last task was skipped (already printed)
                    print(f"      {task}", file=self.out, flush=True)
                return
            self.task, self.task_t0, self.task_shown = task, time.monotonic(), not task
            if self.verbose:
                self._take_task()

    def detail(self, text: str) -> None:
        with self.lock:
            if not self.tty:
                print(f"      {text}", file=self.out, flush=True)
            elif self.open:
                self._add(text)
                self._draw()
            else:
                self.out.write(self._c("2", f"   {text}") + "\n")

    def image(self, what: str, img: str, where: str = "", took: str | None = None, msg: str = "") -> None:
        """An image download Kubernetes reported (what: pulling | pulled | failed)."""
        took = _show_took(took)
        with self.lock:
            if not self.tty:
                if self.verbose:
                    print("      image: " + (f"downloading {img} ({where})" if what == "pulling" else
                                             f"downloaded {img}" + (f" in {took}" if took else "") if what == "pulled"
                                             else f"{msg[:160]} ({where})"), file=self.out, flush=True)
                return
            if not self.open and not self.verbose:
                return
            short = img if self.verbose else _show_image(img)
            # which stack it is for: every download on the server shows under the running step (operator
            # 2026-12-08: "why is my NMS downloading the UPF image?" - it was the core's, deployed at the same time)
            ns = where.split("/", 1)[0] if where else ""
            short += f" (for {ns})" if ns and not self.verbose else ""
            self._take_task()                              # the task that waits on it first, then the download
            self._add(f"downloading {short}" if what == "pulling" else
                      f"downloaded {short}" + (f" in {took}" if took else "") if what == "pulled" else msg[:200])
            self._draw()


    def __call__(self, msg: str = "") -> None:
        with self.lock:
            if self.open and msg == f"{self.open}: done":
                took = _took(time.monotonic() - self.t0)
                if self.tty:
                    self._erase()
                    self.out.write(self._row(self._sym("ok"), took) + "\n")
                    self.out.flush()
                else:
                    print(f"{self.open}: done · {took}", file=self.out, flush=True)
                self.open = ""
                return
            if self.open and self.tty:                     # a failure: the step stays, with what it did
                took = _took(time.monotonic() - self.t0)
                self._erase()
                tail = self.lines[-8:]
                self.out.write("\n".join([self._row(self._sym("fail"), took)] +
                                         [self._branch(x, i == len(tail) - 1) for i, x in enumerate(tail)]) + "\n")
                self.out.flush()
            self.open = ""
            if msg.endswith(" …"):
                self.open, self.t0, self.lines = msg[:-2], time.monotonic(), []
                self.task, self.task_t0, self.task_shown = "", 0.0, True
                if self.tty:
                    self._draw()
                    return
            if self.tty and msg.startswith("Stopped at "):
                where, _, why = msg[len("Stopped at "):].partition(": ")
                print("\n" + box(f"{'✖' if self.uni else 'x'} Stopped at {where}", [why.strip() or "(no reason given)", "",
                                 "Fix the reason above, then run ./tossi install again: it goes on from here."],
                                 "31", self.out), file=self.out, flush=True)
                return
            if self.tty and msg.startswith("Products: "):
                print(" " + self._c("2", "Products") + "  " + msg[len("Products: "):] + "\n", file=self.out, flush=True)
                return
            print(msg, file=self.out, flush=True)


def _watch_images(kube: list[str], steps: "_Steps", stop: threading.Event) -> None:
    """./tossi install -v: every image download as Kubernetes reports it ("downloading X (ns/pod)", "downloaded X in
    6m49s"), each said once. Before Kubernetes runs there is nothing to read: tried again quietly."""
    seen: set[str] = set()
    since = time.time()
    while not stop.wait(5):
        try:
            out = subprocess.run([*kube, "get", "events", "-A", "-o", "json"], capture_output=True, text=True,
                                 timeout=20).stdout
            items = json.loads(out or "{}").get("items") or []
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        for e in sorted(items, key=lambda e: e.get("lastTimestamp") or e.get("eventTime") or ""):
            reason, msg = e.get("reason") or "", e.get("message") or ""
            if reason not in ("Pulling", "Pulled", "Failed") or (reason == "Failed" and "image" not in msg.lower()):
                continue
            if reason == "Pulled" and "already present" in msg:
                continue
            key = (e.get("metadata") or {}).get("uid", "") + str(e.get("count") or "")
            ts = e.get("lastTimestamp") or e.get("eventTime") or ""
            try:
                fresh = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() >= since - 5
            except ValueError:
                fresh = False
            if key in seen or not fresh:
                continue
            seen.add(key)
            obj = e.get("involvedObject") or {}
            where = f"{obj.get('namespace', '')}/{obj.get('name', '')}"
            m = re.search(r'image "([^"]+)"(?: in ([0-9.hms]+))?', msg)
            img, took = (m.group(1), m.group(2)) if m else ("", None)
            steps.image({"Pulling": "pulling", "Pulled": "pulled"}.get(reason, "failed"), img, where, took, msg)


def _kube(bp: dict) -> list[str]:
    return shlex.split(bp.get("kube") or "kubectl")


def _ask(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        return ""


def main(argv=None) -> int:
    try:
        return _main(argv)
    except engine.Busy as e:
        print(f"{e}: wait until it ends, then run it again", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        # Ctrl+C: one line, never a Python traceback; the next run goes on from where this one stopped. The command
        # that ran is in its own process group (so the NMS's Stop can end it): Ctrl+C ends it here
        from deploy_agent import runner
        runner.STOP.set()
        runner.stop_all(grace=3.0, wait=True)
        print("\n  stopped (Ctrl+C)", file=sys.stderr)
        return 130


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tossi-core", description="Deploy TossiCore with one command.")
    ap.add_argument("action", nargs="?", default="deploy",
                    choices=["deploy", "plan", "status", "destroy", "platform", "targets"])
    ap.add_argument("--target", help="the server to deploy to (a name from `tossi-core targets`); default: this host")
    ap.add_argument("--platform", action="store_true", help="destroy / status: the NMS and the agents on this server")
    ap.add_argument("--site", default=os.getenv("TOSSI_DEPLOY_SITE") or None,
                    help="a site file: only the keys that differ from the defaults (default: $TOSSI_DEPLOY_SITE)")
    ap.add_argument("--host", help="deploy to another server over SSH (user@host); default: this server")
    ap.add_argument("--answers", help="a JSON file with the answers (the NMS and installers use this)")
    ap.add_argument("--plmn", help="network code, e.g. 00101")
    ap.add_argument("--upf-mode", choices=["af_packet", "af_xdp", "dpdk", "cndp"])
    ap.add_argument("--preset", help="add this test SIM preset (public keys — labs only)")
    ap.add_argument("--subscribers", help="CSV of SIMs: imsi,key,opc[,sqn]")
    ap.add_argument("--skip-subscribers", action="store_true")
    ap.add_argument("--yes", "-y", action="store_true", help="do not ask (destroy: no confirmation)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--state-dir", default=STATE_DIR)
    ap.add_argument("--k8s", default="", help="another Kubernetes already runs here: use it, replace it (deletes it and everything in it) or stop; asked on a terminal when it is there, never otherwise")
    ap.add_argument("--until", default="", help="platform: end after this step (the rest: a later run)")
    ap.add_argument("--later", default="", help="platform: steps left for a later run, e.g. learning")
    ap.add_argument("--verbose", "-v", action="store_true",
                    help="every task and every image download as it happens (./tossi install -v)")
    ap.add_argument("--products", default="",
                    help="platform: the products whose agents it installs, e.g. core,ran (core is always in; the choice "
                         "only grows: what this server has stays). Without it: every product on a new server, else "
                         "the ones it has")
    args = ap.parse_args(argv)
    say = (lambda *_: None) if args.json else _Steps(verbose=args.verbose)

    if args.action == "targets":
        for t in targets.listing():
            say(f"  {t['name']:16} {'this host' if t.get('host') else (t.get('user') or '?') + '@' + str(t.get('address'))}"
                f"{'' if t.get('host') or t.get('connected') else '  (not reached yet)'}")
        if args.json:
            print(json.dumps({"targets": targets.listing()}))
        return 0
    platform = args.action == "platform" or (args.platform and args.action in ("destroy", "status", "plan"))
    try:
        bp = blueprint.load(args.site, kind="platform" if platform else "core")
        t = dict(targets.HOST) if platform or not args.target else targets.find(args.target)
    except (OSError, ValueError) as e:
        print(f"cannot deploy there: {e}" if isinstance(e, ValueError) and args.target else f"cannot read the site file: {e}",
              file=sys.stderr)
        return 2
    bp = blueprint.for_target(bp, t)
    # the deploy agent of this release, before it deploys: a release folder updated with a new one brings it here
    if args.action in ("deploy", "platform") and selfupdate.enabled():
        rd = (bp.get("release") or {}).get("dir")
        if selfupdate.pending(rd) and not selfupdate.deploy_running(args.state_dir):
            try:
                say(selfupdate.install(rd))
                selfupdate.restart(["deploy_agent", *(sys.argv[1:] if argv is None else argv)])
            except Exception as e:  # noqa: BLE001 — the running agent goes on; the reason is said
                say(f"the deploy agent was not updated: {e}")
    errs = blueprint.validate(bp)
    if errs:
        print("the blueprint is not valid:\n  " + "\n  ".join(errs), file=sys.stderr)
        return 2
    host_run = runner.Local()
    run = runner.Ssh(args.host) if args.host else host_run if t.get("host") else targets.run_for(t)
    state_dir = os.path.join(args.state_dir, "platform") if platform else \
        args.state_dir if t.get("host") else os.path.join(args.state_dir, "targets", t["name"])
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    if platform:
        # which products' agents: install = what was asked, and what this server has; destroy / status / plan = what it
        # has (a server installed before products were chosen has every one)
        try:
            asked = products.parse(args.products) if args.products else None
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
        chosen = products.chosen(state_dir, asked) if args.action == "platform" else \
            (products.saved(state_dir) or set(products.ALL))
        bp = products.steps_for(bp, chosen)
        if args.action == "platform":
            products.save(state_dir, chosen)               # the intent first: a run that stops is finished by the next
            rest = products.left_out(blueprint.load(args.site, kind="platform"), chosen)
            # the products by their names (Q172, operator 2026-11-30: "core, ran, smo" reads like a code)
            names = {"core": "TossiCore", "ran": "TossiRAN", "smo": "TOSSI SMO and NRT RIC"}
            say("Products: " + ", ".join(names.get(p, p) for p in products.PRODUCTS if p in chosen)
                + (f" (later: ./tossi add {' '.join('--' + r for r in rest)})" if rest else ""))
    d = engine.Deployer(bp, run, state_dir, say=say, host_run=host_run,
                        progress=getattr(say, "progress", None))
    d.bp["k8s_choice"] = args.k8s
    d.bp["until"] = args.until if args.action == "platform" else ""
    d.bp["later"] = [x.strip() for x in args.later.split(",") if x.strip()] if args.action == "platform" else []
    d.ask_k8s = _ask if sys.stdin.isatty() and sys.stdout.isatty() else None
    if args.action == "platform":
        # what Kubernetes needs on this server (swap off, kernel modules, settings): --yes, or the operator's yes here
        d.confirm = (lambda steps: True) if args.yes else (lambda steps: sys.stdin.isatty() and input(
            "Kubernetes needs these changes on this server: " + "; ".join(steps) + ". Go ahead? [Y/n]: "
        ).strip().lower() in ("", "y", "yes"))
        stop = threading.Event()
        if isinstance(say, _Steps) and (args.verbose or say.tty):
            threading.Thread(target=_watch_images, args=(_kube(d.bp), say, stop), daemon=True).start()
        try:
            out = d.apply([])
        finally:
            stop.set()
        if not out["ok"]:
            say(f"Stopped at {out.get('stopped_at')}: {out.get('why')}")
        # kubectl and sudo kubectl work now, on a server installed before too (operator 2026-12-05: nothing by hand)
        if t.get("host") and os.geteuid() == 0:
            got = kubectl_access.ensure(os.environ.get("HOME"))
            if got:
                say("  kubectl: ready for " + " and ".join("root" if h == "/root" else os.path.basename(h) for h in got)
                    + " (kubectl get pods -A, or with sudo)")
        if args.json:
            print(json.dumps(out, default=str))
        return 0 if out["ok"] else 1
    out: dict

    if args.action == "plan":
        out = {"plan": d.plan(), "fingerprint": d.fp}
        for p in out["plan"]:
            say(f"  {p['step']:16} {p['status']:15} {p.get('detail') or p.get('title') or ''}")
    elif args.action == "status":
        out = d.status()
        last = out.get("last") or {}
        say(f"TossiCore on {run.where}: " + ("deployed" if out["deployed_fingerprint"] == out["fingerprint_now"]
                                              else "not deployed" if not out["deployed_fingerprint"]
                                              else "deployed from another blueprint — `tossi-core deploy` updates it"))
        if last:
            say(f"  last {last.get('action')}: {'ok' if last.get('ok') else 'stopped at ' + str(last.get('stopped_at'))}"
                + (f" — {last['why']}" if last.get("why") else ""))
        for p in out["plan"]:
            say(f"  {p['step']:16} {p['status']}")
    elif args.action == "destroy":
        dry = d.destroy(dry=True)
        say(("This removes the NMS and the agents from this server (Kubernetes stays):" if platform else
             "This removes TossiCore from " + run.where + " (the cluster, the NMS and the agents stay):"))
        for w in dry["would_remove"]:
            say(f"  - {w}")
        if not args.yes:
            if not sys.stdin.isatty() or input("Type 'destroy' to continue: ").strip() != "destroy":
                say("nothing removed")
                return 1
        if platform:
            try:
                kb.keep_from_cluster(_kube(bp))         # the NMS's TossiKB choice, for the next install
            except OSError:
                pass
        out = d.destroy(dry=False)
        say("removed" if out["ok"] else f"stopped: {out['why']}")
    else:
        say(f"TossiCore deploy on {run.where}" + (f" ({args.site})" if args.site else ""))
        a = _answers(args, d, run, say)
        if a is None:
            return 2
        if a:
            errs = questions.validate(a)
            if errs:
                say("Not deployed — please fix: " + "; ".join(errs))
                return 2
            bp = questions.apply_answers(bp, a)
            say("\nThis will be deployed:")
            for line in wizard.summary(a):
                say(line)
            ask_yes = (lambda steps: True) if args.yes else (
                lambda steps: sys.stdin.isatty() and input(
                    "\nTo get this server ready the deploy agent will: " + "; ".join(steps) + ". Go ahead? [Y/n]: "
                ).strip().lower() in ("", "y", "yes"))
            d = engine.Deployer(bp, run, state_dir, say=say, confirm=ask_yes, host_run=host_run,
                                progress=getattr(say, "progress", None), answers=a)
            d.bp["k8s_choice"] = args.k8s
            d.ask_k8s = _ask if sys.stdin.isatty() and sys.stdout.isatty() else None
        sims = subscribers.expand(a.get("subscribers") or {}) if a else []
        try:
            out = d.apply(sims)
        except engine.Busy as e:
            out = {"ok": False, "why": str(e)}
        if out["ok"]:
            say("TossiCore is deployed." if out.get("changed") else "TossiCore is already deployed — nothing to do.")
            say(f"Open the NMS: {bp['nms']['url']}")
        else:
            say(f"Stopped{' at ' + out['stopped_at'] if out.get('stopped_at') else ''}: {out['why']}")
            say("Fix that and run the same command again — it continues from there.")
    if args.json:
        print(json.dumps(out, default=str))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())


def _show_image(img: str) -> str:
    """An image as the screen shows it: its name and tag, without the registry, account and digest (operator
    2026-12-08: "nms:1.0.0@sha256:46b6...", a pin the screen need not repeat). docker.io/tossifoundation/nms:1.0.0@sha256:..
    -> nms:1.0.0"""
    return img.split("@", 1)[0].rsplit("/", 1)[-1] or img


def _show_took(took: str | None) -> str | None:
    """Kubernetes' duration (Go's "1m21.241s", "21.772s", "350ms", "1h2m3s") as the rest of the screen writes one:
    1 min 21 s, 22 s, 0.4 s, 1 h 2 min. Anything else as it came."""
    if not took:
        return took
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m(?!s))?(?:([\d.]+)(ms|s))?", took)
    if not m or not any(m.groups()):
        return took
    h, mi = int(m.group(1) or 0), int(m.group(2) or 0)
    sec = float(m.group(3) or 0) / (1000 if m.group(4) == "ms" else 1)
    if h:
        return f"{h} h {mi} min" if mi else f"{h} h"
    if mi:
        return f"{mi} min {round(sec)} s" if round(sec) else f"{mi} min"
    return f"{sec:.1f} s" if sec < 1 else f"{round(sec)} s"
