# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""End-to-end intent tests through the master's operator API (what the portal does). Usage:
   python3 e2e_intents.py <case> [<case> ...]     cases: n310 | zmq | ambiguous | question | loglevel
"""
import json
import os
import sys
import time
import urllib.request

from TossiANAF_core import config

BASE = "http://127.0.0.1:" + os.getenv("STATUS_API_PORT", "8090")
HDR = {"Content-Type": "application/json", "Authorization": f"Bearer {config.OPERATOR_TOKEN}"}


def get(path):
    return json.loads(urllib.request.urlopen(BASE + path, timeout=20).read())


def post(path, body):
    req = urllib.request.Request(BASE + path, json.dumps(body).encode(), HDR, method="POST")
    return json.loads(urllib.request.urlopen(req, timeout=120).read())


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def reading(rid):
    r = get(f"/api/v1/agents/intent-reading/{rid}")
    return r.get("reading_record", r)


def wait_reading(rid, until, limit=300):
    t0 = time.time()
    while time.time() - t0 < limit:
        r = reading(rid)
        if r["status"] in until:
            return r
        time.sleep(2)
    return reading(rid)


def facts(prefixes):
    d = get("/api/v1/agents/facts").get("facts") or {}
    return {f["id"]: (f.get("status"), str(f.get("evidence"))[:140]) for rec in d.values()
            for f in rec.get("facts") or [] if f.get("id", "").startswith(prefixes)}


def change(intent, choose, expect_to, verify_facts, timeout=420):
    t0 = time.time()
    rid = post("/api/v1/agents/intent", {"intent": intent})["reading_id"]
    r = wait_reading(rid, ("confirm", "failed", "ready", "running", "planned"))
    rd = r.get("reading") or {}
    log(f"read in {time.time() - t0:.0f}s [{r['status']}]: {[(c.get('target'), c.get('to')) for c in rd.get('changes') or []]}"
        f" | asks {[(q.get('question', '')[:50], q.get('options')) for q in rd.get('unknowns') or []]}")
    if r["status"] != "confirm":
        return False, f"reading ended {r['status']}: {r.get('error')}"
    if not any(expect_to in str(c.get("to")) for c in rd.get("changes") or []):
        return False, f"read as {rd.get('changes')} — expected {expect_to}"
    answers = {}
    for i, q in enumerate(rd.get("unknowns") or []):
        if not q.get("options"):
            return False, f"free-text question: {q.get('question')}"
        pick = next((o for o in q["options"] if o == choose), None)
        if pick is None:
            return False, f"choice {q['options']} has no {choose}"
        answers[str(i)] = pick
    post("/api/v1/agents/intent", {"reading_id": rid, "answers": answers})
    r = wait_reading(rid, ("planned", "failed", "running", "confirm"), limit=240)
    log(f"planned in {time.time() - t0:.0f}s [{r['status']}]: {r.get('plan_id')} {r.get('plan_state')} "
        f"| {str(r.get('plan_answer') or r.get('error') or r.get('note'))[:300]}")
    if r["status"] != "planned" or r.get("plan_state") == "refused":
        return False, f"not planned: {r['status']} {r.get('plan_state')} {str(r.get('plan_answer') or r.get('error'))[:300]}"
    pid = r["plan_id"]
    rec = get(f"/api/v1/agents/change-records/{pid}")
    rec = rec.get("record") or rec
    qs = (rec.get("plan") or {}).get("questions") or []
    if any(q.get("id") not in ("accept-disruption", "accept-risks") for q in qs):
        return False, f"planner asks: {[q.get('text') for q in qs]}"
    res = post(f"/api/v1/agents/change-records/{pid}/answer",
               {"answers": {q["id"]: "accept" for q in qs}, "run": True}) if qs else \
        post(f"/api/v1/agents/change-records/{pid}/execute", {})
    run_id = res.get("plan_id") or pid
    log(f"accept and run -> {run_id}: ok={res.get('ok')} {str(res.get('answer') or res.get('error'))[:160]}")
    if not res.get("ok"):
        return False, f"accept/run failed: {res.get('error')}"
    while time.time() - t0 < timeout:
        rec = get(f"/api/v1/agents/change-records/{run_id}")
        rec = rec.get("record") or rec
        st = (rec.get("txn") or {}).get("state") or rec.get("state")
        if st in ("committed", "rolled-back", "failed", "refused", "cancelled"):
            break
        time.sleep(5)
    t = rec.get("txn") or {}
    ev = [e.get("text") for e in t.get("events") or [] if e.get("kind") == "evidence"]
    log(f"txn {t.get('id')} -> {st} in {time.time() - t0:.0f}s | {json.dumps((t.get('error') or {}).get('failed'))[:300]}"
        + (f"\n    DU said: {ev[0][:600]}" if ev else ""))
    if st != "committed":
        return False, f"txn {st}"
    time.sleep(15)
    got = facts(verify_facts)
    log("facts:", got)
    bad = {k: v for k, v in got.items() if v[0] == "fail"}
    return (not bad), ("ok" if not bad else f"failing after commit: {bad}")


def question(intent, timeout=300):
    t0 = time.time()
    rid = post("/api/v1/agents/intent", {"intent": intent})["reading_id"]
    r = wait_reading(rid, ("running", "failed", "confirm", "ready"))
    log(f"read in {time.time() - t0:.0f}s [{r['status']}] kind={(r.get('reading') or {}).get('kind')}")
    if r["status"] == "confirm":
        post("/api/v1/agents/intent", {"reading_id": rid, "cancel": True})
        return False, f"a question was read as a change: {(r.get('reading') or {}).get('changes')}"
    eid = r.get("execution_id")
    while not eid and time.time() - t0 < 60:
        time.sleep(2)
        eid = reading(rid).get("execution_id")
    while time.time() - t0 < timeout:
        run = get(f"/api/v1/agents/intent/{eid}")
        if run.get("answer") is not None and run.get("status") not in ("running", "pending"):
            break
        time.sleep(5)
    log(f"answered in {time.time() - t0:.0f}s [{run.get('status')}/{run.get('outcome')}]: {str(run.get('answer'))[:400]}")
    return run.get("status") == "success" and bool(run.get("answer")), run.get("outcome")


def ambiguous(intent):
    t0 = time.time()
    rid = post("/api/v1/agents/intent", {"intent": intent})["reading_id"]
    r = wait_reading(rid, ("confirm", "failed", "ready", "running"))
    rd = r.get("reading") or {}
    opts = [q.get("options") for q in rd.get("unknowns") or [] if q.get("options")]
    log(f"read in {time.time() - t0:.0f}s [{r['status']}]: {[(c.get('target'), c.get('to')) for c in rd.get('changes') or []]} | choices {opts}")
    post("/api/v1/agents/intent", {"reading_id": rid, "cancel": True})
    return any("ocudu-du" in (o or []) and "ocudu-du-2" in (o or []) for o in opts), "asks which DU" if opts else "no choice"


CASES = {
    "n310": lambda: change("switch ocudu-du-2 to n310", "ocudu-du-2", "preset:n310-sdr",
                           ("du-cell:ocudu-du-2", "nf-ready:ocudu-du-2", "du-f1c:ocudu-du-2", "du-radio-rt:ocudu-du-2")),
    "n310lite": lambda: change("switch ocudu-du-2 to the n310-sdr-20mhz preset", "ocudu-du-2", "preset:n310-sdr-20mhz",
                               ("du-cell:ocudu-du-2", "nf-ready:ocudu-du-2", "du-f1c:ocudu-du-2", "du-radio-rt:ocudu-du-2")),
    "zmq": lambda: change("switch ocudu-du-2 back to zmq", "ocudu-du-2", "preset:zmq",
                          ("du-cell:ocudu-du-2", "nf-ready:ocudu-du-2", "du-f1c:ocudu-du-2", "du-ue:ocudu-ue-2")),
    "ambiguous": lambda: ambiguous("switch my du to n310"),
    "question": lambda: question("how are my DUs doing?"),
}

if __name__ == "__main__":
    results = {}
    for c in sys.argv[1:]:
        log(f"===== {c}")
        try:
            ok, why = CASES[c]()
        except Exception as e:  # noqa: BLE001
            ok, why = False, f"{type(e).__name__}: {e}"
        results[c] = (ok, why)
        log(f"===== {c}: {'PASS' if ok else 'FAIL'} — {why}")
    print("RESULTS", json.dumps(results))
