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
                     "      image: downloaded docker.io/library/mongo:7.0 in 6m49s"]


def test_verbose_prints_every_task_line():
    out = io.StringIO()
    steps = cli._Steps(out=out, verbose=True)
    steps("  NMS …")
    steps.progress("NMS", "its database running")
    assert "      its database running" in out.getvalue()
