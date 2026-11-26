# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Integration (needs the a2a SDK + uvicorn, e.g. inside the agent image): the master's recorded, resumable,
retried repair run over a REAL A2A-T server. Run:  python3 tests/it_master_drive.py"""
import json, os, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
rec_dir = tempfile.mkdtemp()
os.environ.update(TOSSIANAF_RUN_RECORDS=rec_dir, REGISTRY_CENTER_HOST="127.0.0.1", REGISTRY_CENTER_PORT="1",
                  AGENT_MEMORY_PATH=os.path.join(tempfile.mkdtemp(), "m.db"))
from TossiANAF_core import config, psop_driver, server
calls, traces = [], []
flaky = {"n": 0}
def remediate(params):
    """test remediate"""
    if params.get("flaky") and flaky["n"] == 0:
        flaky["n"] += 1
        raise RuntimeError("executor pod restarting")
    traces.append(config.current_corr())
    calls.append(params); return {"resolved": True, "reason": f"ok #{len(calls)}"}
threading.Thread(target=server.serve_skills, args=("it-infra", "tossicore", "it", {"remediate": remediate}, 18099,
                 "http://127.0.0.1:18099"), daemon=True).start()
for _ in range(40):
    try:
        card = json.load(urllib.request.urlopen("http://127.0.0.1:18099/.well-known/agent-card.json", timeout=2)); break
    except Exception: time.sleep(0.5)
async def cards(self): return [card]
psop_driver.RegistryClient.fetch_agent_cards = cards
p = {"diagnosis": {"investigation": {"cause": "c"}}}
a = psop_driver.drive("it-infra", "remediate", p, "INC-0009-a1", retry={"max_attempts": 2, "backoff_s": 1}, timeout_s=60)
b = psop_driver.drive("it-infra", "remediate", p, "INC-0009-a1", retry={"max_attempts": 2, "backoff_s": 1}, timeout_s=60)
c = psop_driver.drive("it-infra", "remediate", p, "INC-0009-a2", retry={"max_attempts": 2, "backoff_s": 1}, timeout_s=60)
print("run1:", a); print("run1 again:", b); print("run2:", c); print("skill calls:", len(calls))
print("records:", sorted(os.listdir(rec_dir)))                  # one record per repair run
ok = a["outputs"]["resolved"] and b["restored"] == 1 and (b["outputs"] or {}).get("reason") == "ok #1" and len(calls) == 2 and c["outputs"]["reason"] == "ok #2"
print("DRIVE-IT", "PASS" if ok else "FAIL")
d = psop_driver.drive("it-infra", "remediate", {**p, "flaky": True}, "INC-0010-a1", retry={"max_attempts": 2, "backoff_s": 1}, timeout_s=60)
print("flaky:", d); print("RETRY-IT", "PASS" if d["retries"] == 1 and (d["outputs"] or {}).get("resolved") else "FAIL")
with config.correlation("tossicore-upf-agent|fact:upf-route-to-gnb|42"):
    e = psop_driver.drive("it-infra", "remediate", p, "INC-0011-a1", timeout_s=60)
m = urllib.request.urlopen("http://127.0.0.1:18099/metrics", timeout=5).read().decode()
print("trace seen by the executor:", traces[-1])
print("TRACE-IT", "PASS" if traces[-1] == "tossicore-upf-agent|fact:upf-route-to-gnb|42" else "FAIL")
print("METRICS-IT", "PASS" if "tossi_anaf_agent_start_time_seconds" in m else "FAIL")
