# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""./tossi install -v: every task on its own line, and the image downloads Kubernetes reports (operator 2026-12-05)."""
import io
import json
import time
from datetime import datetime, timezone

from deploy_agent import cli


class Once:
    """A stop event that lets the watcher read the events once."""
    def __init__(self):
        self.n = 0

    def wait(self, _):
        self.n += 1
        return self.n > 1


def test_image_downloads_are_said_once_each(monkeypatch):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ev = lambda uid, reason, msg: {"metadata": {"uid": uid}, "reason": reason, "message": msg, "count": 1,
                                   "lastTimestamp": now, "involvedObject": {"namespace": "tossi-nms", "name": "mongodb-0"}}
    items = [ev("a", "Pulling", 'Pulling image "docker.io/library/mongo:7.0"'),
             ev("b", "Pulled", 'Successfully pulled image "docker.io/library/mongo:7.0" in 6m49s (6m49s including waiting)'),
             ev("c", "Pulled", 'Container image "docker.io/library/mongo:7.0" already present on machine'),
             ev("d", "Scheduled", "Successfully assigned")]

    class R:
        stdout = json.dumps({"items": items})
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **k: R())
    out = io.StringIO()
    steps = cli._Steps(out=out, verbose=True)
    cli._watch_images(["kubectl"], steps, Once())
    lines = out.getvalue().splitlines()
    assert lines == ["      image: downloading docker.io/library/mongo:7.0 (tossi-nms/mongodb-0)",
                     "      image: downloaded docker.io/library/mongo:7.0 in 6 min 49 s"]


def test_verbose_prints_every_task_line():
    out = io.StringIO()
    steps = cli._Steps(out=out, verbose=True)
    steps("  NMS …")
    steps.progress("NMS", "its database running")
    assert "      its database running" in out.getvalue()


class Tty(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


def _screen(raw: str) -> list[str]:
    """What a terminal ends up showing: \\r, \\n, cursor up (ESC[nA), clear to the end (ESC[J); colors dropped."""
    import re
    rows, r, c = [""], 0, 0
    for tok in re.findall(r"\033\[[0-9;]*[A-Za-z]|\r|\n|[^\033\r\n]+", raw):
        if tok == "\r":
            c = 0
        elif tok == "\n":
            r, c = r + 1, 0
            if r == len(rows):
                rows.append("")
        elif tok.endswith("A") and tok.startswith("\033["):
            r = max(0, r - int(tok[2:-1] or 1))
        elif tok == "\033[J":
            rows[r] = rows[r][:c]
            del rows[r + 1:]
        elif tok.startswith("\033["):
            continue
        else:
            line = rows[r].ljust(c)
            rows[r] = line[:c] + tok + line[c + len(tok):]
            c += len(tok)
    return [x.rstrip() for x in rows if x.strip()]


def test_a_terminal_shows_each_step_compose_style(monkeypatch):
    """Operator 2026-12-06: professional, boxed, clear; under a step only what it is on now, folded when done."""
    clock = [100.0]
    monkeypatch.setattr(cli.time, "monotonic", lambda: clock[0])
    monkeypatch.setenv("NO_COLOR", "1")
    out = Tty()
    steps = cli._Steps(out=out)
    steps("Products: TossiCore, TossiRAN")
    steps("  Images …")
    steps("  Images: done")
    steps("  NMS …")
    steps.progress("NMS", "the NMS's manifest")              # instant: never shown
    steps.progress("NMS", "NMS and its database applied")
    clock[0] += 2
    steps.image("pulling", "docker.io/library/mongo:7.0", "tossi-nms/mongodb-0")
    steps.progress("NMS", "its database running")
    mid = _screen(out.getvalue())
    assert mid[-3:] == ["    ├─ NMS and its database applied", "    ├─ downloading mongo:7.0 (for tossi-nms)",
                        "    └─ its database running"] or mid[-2:] == ["    ├─ NMS and its database applied",
                                                                      "    └─ downloading mongo:7.0 (for tossi-nms)"], mid
    assert mid[-3].startswith(" ") and "NMS" in "".join(mid)
    clock[0] += 400
    steps.image("pulled", "docker.io/library/mongo:7.0", took="6m49s")
    steps("  NMS: done")
    shown = _screen(out.getvalue())
    assert shown[0].split() == ["Products", "TossiCore,", "TossiRAN"]
    assert shown[1].split() == ["✔", "Images", "0s"]
    assert shown[2].split() == ["✔", "NMS", "6m", "42s"] and len(shown) == 3     # its lines folded away


def test_a_failed_step_keeps_its_lines_and_the_reason_is_in_a_box(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    out = Tty()
    steps = cli._Steps(out=out)
    steps("  Kubernetes …")
    steps.detail("kubeadm init")
    steps("Stopped at kubernetes: the Kubernetes API did not answer within 3 minutes")
    shown = _screen(out.getvalue())
    assert shown[0].split()[:2] == ["✖", "Kubernetes"] and shown[1].strip() == "└─ kubeadm init"
    assert shown[2].startswith("╭─ ✖ Stopped at kubernetes") and shown[-1].startswith("╰")
    assert any("did not answer within 3 minutes" in x for x in shown)


def test_no_color_and_a_log_file_stay_plain():
    out = io.StringIO()                                     # not a terminal: plain lines, no escape codes
    steps = cli._Steps(out=out)
    steps("  NMS …")
    steps.progress("NMS", "its database running")
    steps("  NMS: done")
    assert "\033[" not in out.getvalue() and out.getvalue().splitlines()[0] == "  NMS …"
