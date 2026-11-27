# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
RCA accuracy benchmark: replay recorded fault cases through the REAL diagnosis pipeline — causality picks the root,
the evidence playbook seeds the differential, the real LLM investigates (verifier, adversarial review, PROVEN rule) —
with every read-only check answered from the case's recorded output instead of the live cluster. Nothing is written
to the agents' memory. Scores: root, cause, status reached, false proofs on negative cases, rounds, time, tokens.

    python3 tests/bench/run_bench.py                       # every case, primary model
    python3 tests/bench/run_bench.py --model both --json out.json --min-accuracy 0.7
    python3 tests/bench/run_bench.py --case route-to-gnb-via-eth0

LLM endpoints: the agents' own variables (A2AT_LLM_BASE_URL / A2AT_LLM_MODEL, DIAG_LLM_BASE_URL / DIAG_LLM_MODEL), with
the live values as defaults. Cases run one at a time: the model server is shared with the live agents. A case whose
LLM calls failed is an ERROR, never a pass (a negative case must not pass because nothing answered).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import statistics
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
_TMP = tempfile.mkdtemp(prefix="tossi-anaf-bench-")
os.environ.update(TOSSIANAF_TOOLGATEWAY_DEV="1", TOSSIANAF_MASTER_LEASE="off", AGENT_SEMANTIC_MEMORY="off",
                  TOSSIANAF_JSON_LOG="off", AGENT_MEMORY_PATH=os.path.join(_TMP, "skillhub.db"),
                  TOSSIANAF_LLM_IO_LOG=os.path.join(_TMP, "llm-io.jsonl"))
# the same endpoints the agents use (their ConfigMap tossi-anaf-config); override through the same variables
os.environ.setdefault("A2AT_LLM_BASE_URL", "http://100.95.194.6:8084/v1")
os.environ.setdefault("A2AT_LLM_MODEL", "qwen3-coder-next")
os.environ.setdefault("A2AT_LLM_API_KEY", "none")
os.environ.setdefault("DIAG_LLM_BASE_URL", "http://100.95.194.6:8081/v1")
os.environ.setdefault("DIAG_LLM_MODEL", "/Users/vr_team/AI_Stuff/models/TelecomGPT-R1-MLX-bf16")

import TossiANAF_core  # noqa: E402

if "TossiANAF_core.psop_driver" not in sys.modules:           # no A2A-T in a benchmark
    sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import causality, checks, config, investigate, memory, semantic  # noqa: E402
# the switch these modules read once, at import: set on the module (conftest undoes it after this file)
from TossiANAF_core import semantic as _sw_semantic  # noqa: E402
_sw_semantic.ENABLED = False

RANK = {"undetermined": 0, "probable": 1, "proven": 2}
OWNER = {"tossicore-cp-agent": "cp", "tossicore-upf-agent": "upf", "infra-agent": "infra"}
AGENT = {"cp": "tossicore-cp-agent", "upf": "tossicore-upf-agent", "infra": "infra-agent"}

# the benchmark never writes the agents' memory, and recalls none of it (each case stands alone)
memory.past_diagnoses = lambda *a, **k: []
memory.save_diagnosis = lambda *a, **k: None
memory.remember_benign = lambda *a, **k: None
semantic.remember_incident = lambda *a, **k: None
semantic.recall_similar = lambda *a, **k: []


def load(pattern: str = "*") -> list[dict]:
    return [json.load(open(p)) for p in sorted(glob.glob(os.path.join(HERE, "cases", f"{pattern}.json")))]


def _norm_args(a) -> str:
    return json.dumps(a or {}, sort_keys=True)


class Replay:
    """checks.run for one case: the real availability / argument rules, then the recorded output. An exact
    recording wins; a case's recorded LOGS answer log_search / log_window and its recorded CONFIGMAPS answer
    configmap with the model's own pattern — as the real tools grep the real log / ConfigMap."""
    def __init__(self, case: dict):
        self.rec = case.get("checks") or []
        self.logs = case.get("logs") or []
        self.cms = case.get("configmaps") or {}
        self.asked: list[dict] = []

    def _log(self, args: dict) -> dict | None:
        pod, cont = str(args.get("pod") or ""), str(args.get("container") or "")
        return next((lg for lg in self.logs if (pod.startswith(lg["pod"]) or lg["pod"].startswith(pod)) and pod
                     and cont == lg["container"]), None)

    def _derived(self, tool: str, args: dict) -> str | None:
        import re as _re
        from collections import Counter
        if tool == "configmap" and args.get("name") in self.cms:
            rows = self.cms[args["name"]]
            rx = _re.compile(args["grep"], _re.I) if args.get("grep") else None
            return "\n".join(r for r in rows if not rx or rx.search(r)) or "no matching keys"
        lg = self._log(args) if tool in ("log_search", "log_window") else None
        if lg is None:
            return None
        lines = lg["text"].splitlines()
        if tool == "log_search":
            rx = _re.compile(str(args.get("pattern") or "."), _re.I)
            hits = [ln for ln in lines if rx.search(ln)]
            per_min = Counter(ln[:16] for ln in hits)
            return (f"{len(hits)} matching line(s) in {lg['pod']}/{lg['container']} (log from "
                    f"{(lines[0].split(' ')[0] if lines else '?')})\nper minute: "
                    + ", ".join(f"{k[11:16]}={v}" for k, v in sorted(per_min.items())[-40:]) + "\n"
                    + "\n".join(ln[:300] for ln in hits[-60:]))
        import datetime as _dt
        try:
            at = _dt.datetime.fromisoformat(str(args.get("around")).replace("Z", "+00:00"))
        except ValueError:
            return None
        lo = at - _dt.timedelta(seconds=int(args.get("before_s") or 10))
        hi = at + _dt.timedelta(seconds=int(args.get("after_s") or 5))
        keep = []
        for ln in lines:
            try:
                t = _dt.datetime.fromisoformat(ln.split(" ")[0].replace("Z", "+00:00")[:26] + "+00:00")
            except ValueError:
                continue
            if lo <= t <= hi:
                keep.append(ln)
        return "\n".join(keep[-120:]) or "no log lines in that window"

    def __call__(self, agent: str, tool: str, args: dict) -> tuple[bool, str]:
        spec = checks.available(agent).get(tool)
        if not spec:
            return False, f"[refused] {tool!r} is not a read-only check available to {agent}"
        if not isinstance(args, dict):
            return False, "[refused] args must be a JSON object"
        if set(args) - set(spec[1]):
            return False, f"[refused] unknown argument(s) {sorted(set(args) - set(spec[1]))} for {tool}; allowed {list(spec[1])}"
        hit = next((r for r in self.rec if r["check"] == tool and _norm_args(r.get("args")) == _norm_args(args)), None)
        if hit is None and tool in ("pods", "events") and not args:
            hit = next((r for r in self.rec if r["check"] == tool), None)
        derived = None if hit else self._derived(tool, args)
        self.asked.append({"check": tool, "args": args, "recorded": hit is not None or derived is not None})
        if hit is not None:
            return bool(hit.get("ok", True)), hit["output"]
        if derived is not None:
            return True, derived
        return False, ("no data: this check was not recorded for this benchmark case (a replay only has the "
                       "outputs the case recorded)")


def _root(case: dict) -> tuple[dict | None, list[str]]:
    """The root the agent would investigate: its own roots first, upstream first (as diagnosis does)."""
    ca = causality.analyze(case["facts"], now=case.get("now"))
    mine = OWNER[case["agent_name"]]
    own = [r for r in ca["roots"] if r["fact"].get("owner") == mine] or ca["roots"]
    return (own[0] if own else None), [r["fact"]["id"] for r in ca["roots"]]


def run_case(case: dict, role: str) -> dict:
    case = {**case, "agent_name": AGENT[case["agent"]]}
    root, roots = _root(case)
    res = {"case": case["id"], "model": role, "roots": roots, "root": root["fact"]["id"] if root else None}
    exp = case["expect"]
    res["root_ok"] = res["root"] in (exp["root"] if isinstance(exp["root"], list) else [exp["root"]])
    if root is None:
        return {**res, "status": "no-root", "correct": False}
    replay, usage = Replay(case), {"calls": 0, "prompt": 0, "completion": 0}
    real_llm = config.llm

    def counted(*a, **k):
        out = real_llm(*a, **k)
        u = out.get("usage") or {}
        usage["calls"] += 1
        usage["prompt"] += u.get("prompt_tokens") or 0
        usage["completion"] += u.get("completion_tokens") or 0
        return out
    real_run, real_pods = checks.run, checks._pods
    checks.run, checks._pods, config.llm = replay, (lambda: case.get("pods") or []), counted
    tok = investigate._MODEL.set(role)
    st = {"key": f"bench|{case['id']}|{role}", "root": root["fact"]["id"], "status": "running", "phase": "starting",
          "round": 0, "started": time.time(), "attempt": 1}
    try:
        with config.correlation(st["key"]):
            investigate._run(st, SimpleNamespace(name=case["agent_name"]), case["facts"], root,
                             f"fact:{root['fact']['id']}", {})
    except Exception as e:  # noqa: BLE001 — a crashed run is a failed case, not a crashed benchmark
        st.update(status="undetermined", reason=f"crashed: {type(e).__name__}: {e}")
    finally:
        checks.run, checks._pods, config.llm = real_run, real_pods, real_llm
        investigate._MODEL.reset(tok)
    cause = str(st.get("cause") or "")
    low = cause.lower()
    if usage["calls"] == 0 or "LLM unavailable" in str(st.get("reason") or ""):
        return {**res, "status": st.get("status"), "error": str(st.get("reason") or "no LLM call")[:300],
                "correct": False, "cause_ok": False, "rounds": st.get("round"), "llm_calls": usage["calls"]}
    res.update(status=st.get("status"), cause=cause, rounds=st.get("round"), seconds=round(time.time() - st["started"], 1),
               checks_asked=len(replay.asked), checks_missing=sum(1 for a in replay.asked if not a["recorded"]),
               asked=replay.asked,
               llm_calls=usage["calls"], prompt_tokens=usage["prompt"], completion_tokens=usage["completion"],
               reason=str(st.get("reason") or "")[:300])
    if exp.get("negative"):
        benign = any(k.lower() in low for k in exp.get("benign_any", []))
        res["false_proof"] = st.get("status") == "proven" and not benign
        res["cause_ok"] = benign or st.get("status") != "proven"
        res["correct"] = not res["false_proof"]
    else:
        res["cause_ok"] = bool(cause) and all(any(k.lower() in low for k in grp) for grp in exp["cause_any"]) \
            and not any(k.lower() in low for k in exp.get("cause_not", []))
        res["status_ok"] = RANK.get(st.get("status"), 0) >= RANK[exp.get("min_status", "proven")]
        res["correct"] = res["cause_ok"] and res["status_ok"]   # the RCA answer; root selection is scored apart
    return res


def _run_one(item: tuple) -> dict:
    return run_case(*item)


def summary(results: list[dict]) -> dict:
    errors = [r for r in results if r.get("error")]
    results = [r for r in results if not r.get("error")]
    pos = [r for r in results if "status_ok" in r]
    neg = [r for r in results if "false_proof" in r]
    n = len(results) or 1
    return {"cases": len(results), "errors": len(errors), "accuracy": round(sum(r["correct"] for r in results) / n, 3),
            "root_accuracy": round(sum(r["root_ok"] for r in results) / n, 3),
            "cause_accuracy": round(sum(r["cause_ok"] for r in pos) / (len(pos) or 1), 3),
            "proven_rate": round(sum(r.get("status") == "proven" for r in pos) / (len(pos) or 1), 3),
            "false_proof_rate": round(sum(r["false_proof"] for r in neg) / (len(neg) or 1), 3) if neg else None,
            "median_seconds": statistics.median([r.get("seconds") or 0 for r in results]) if results else 0,
            "tokens": sum((r.get("prompt_tokens") or 0) + (r.get("completion_tokens") or 0) for r in results)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--model", choices=["primary", "second", "both"], default="primary")
    ap.add_argument("--case", default="*", help="case id (file name without .json); glob allowed")
    ap.add_argument("--json", default="", help="write every result + the summary here")
    ap.add_argument("--min-accuracy", type=float, default=0.0, help="exit 1 below this accuracy")
    ap.add_argument("--jobs", type=int, default=1, help="cases at once, each in its own process (the replay swaps "
                                                        "module functions, so cases never share one); <= the model "
                                                        "server's slots")
    a = ap.parse_args()
    cases = load(a.case)
    roles = ["primary", "second"] if a.model == "both" else [a.model]
    if "second" in roles and not config.DIAG_LLM_BASE_URL:
        print("no second model configured (DIAG_LLM_BASE_URL)"); return 2
    results = []
    print(f"{'case':38s} {'model':8s} {'root':5s} {'status':12s} {'cause':6s} {'ok':4s} {'rnd':>3s} {'s':>6s} {'miss':>4s}")
    todo = [(c, role) for role in roles for c in cases]
    if a.jobs > 1:
        import concurrent.futures as cf
        import multiprocessing as mp
        with cf.ProcessPoolExecutor(max_workers=a.jobs, mp_context=mp.get_context("fork")) as ex:
            done_ = list(ex.map(_run_one, todo))
    else:
        done_ = map(_run_one, todo)
    for r in done_:
        role = r["model"]
        results.append(r)
        print(f"{r['case'][:38]:38s} {role:8s} {'yes' if r['root_ok'] else 'NO':5s} {str(r.get('status')):12s} "
              f"{'yes' if r.get('cause_ok') else 'NO':6s} {'OK' if r['correct'] else 'FAIL':4s} "
              f"{r.get('rounds') or 0:3d} {r.get('seconds') or 0:6.0f} {r.get('checks_missing') or 0:4d}", flush=True)
        if r.get("error"):
            print(f"    -> ERROR (not scored): {r['error'][:160]}")
        elif not r["correct"]:
            print(f"    -> root={r['root']} cause={r.get('cause','')[:150]!r} | {r.get('reason','')[:150]}")
    out = {role: summary([r for r in results if r["model"] == role]) for role in roles}
    print(json.dumps(out, indent=1))
    if a.json:
        json.dump({"summary": out, "results": results, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
                  open(a.json, "w"), indent=1, default=str)
    if any(s["errors"] for s in out.values()):
        print("ERRORS: some cases could not be scored (see 'error' above) — the LLM endpoint failed")
        return 2
    worst = min(s["accuracy"] for s in out.values()) if out else 0
    return 1 if worst < a.min_accuracy else 0


if __name__ == "__main__":
    sys.exit(main())
