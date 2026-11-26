# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
TossiANAF investigates an intent itself before it reads it (operator 2026-10-18: "i dont have to tell you anything ... you
can fully investigate things yourself"): a read-only ReAct loop over typed tools, every output kept as evidence; the
reading may take a value from the evidence it cites; the operator gets only real choices (which of the files found).
Run:  python3 -m pytest tests/test_explore.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_TMP = tempfile.mkdtemp(prefix="tossi-anaf-explore-")
os.environ.update({"TOSSIANAF_TOOLGATEWAY_DEV": "1", "AGENT_MEMORY_PATH": os.path.join(_TMP, "skillhub.db")})

from master_agent import profiles  # noqa: E402
from master_agent import status_api as sa  # noqa: E402
from master_agent import understand as u  # noqa: E402
from TossiANAF_core.change import explore  # noqa: E402

N310 = """ru_sdr:
  device_driver: uhd
  device_args: "type=n3xx,addr=192.168.20.2,mgmt_addr=192.168.1.73"
  clock: internal
cell_cfg:
  band: 3
  plmn: "00101"
"""
FILES = {"/home/three/ocudu/configs/gnb_n310_sdcore.yml": N310,
         "/home/three/ocudu/configs/gnb_n310_aether_ims.yml": N310.replace("internal", "external")}
FACTS = [{"id": "du-split:ocudu-du", "status": "n/a", "evidence": "split 8 over ZeroMQ (simulated RF); RU zmq",
          "du": "ocudu-du"},
         {"id": "du-split:ocudu-du-2", "status": "n/a", "evidence": "split 8 over ZeroMQ (simulated RF); RU zmq",
          "du": "ocudu-du-2"}]


def host(cmd: str) -> str:
    if cmd.startswith("find "):
        return "\n".join(FILES)
    if cmd.startswith("head -c"):
        path = cmd.split()[-1].strip("'")
        return FILES.get(path, "")
    if cmd.startswith("timeout 2"):
        return "OPEN"
    if cmd.startswith("ping "):
        return "UP"
    if cmd.startswith("ps "):
        return "1493822 14:20:42 odu -c /tmp/du.yml"
    if cmd.startswith("ip -j"):
        return "[]"
    return ""


def tools():
    return explore.Tools(run=host, kubectl=lambda a: "kind refused" if "secrets" in a else "ok",
                         facts=lambda: FACTS, kb=lambda q: "")


def model(*answers):
    seen = []

    def ask(text):
        seen.append(text)
        a = answers[min(len(seen), len(answers)) - 1]
        return a if isinstance(a, str) else json.dumps(a)
    ask.seen = seen
    return ask


# independent look-ups batched, as an engineer would run them together: 3 model rounds, not 7
STEPS = [{"thought": "what the DUs are, and which N310 files exist",
          "calls": [{"tool": "facts", "args": {"match": "du-split"}},
                    {"tool": "find_files", "args": {"name_contains": "n310"}}]},
         {"thought": "read both, check the radio answers and nothing uses it",
          "calls": [{"tool": "read_file", "args": {"path": "/home/three/ocudu/configs/gnb_n310_sdcore.yml"}},
                    {"tool": "read_file", "args": {"path": "/home/three/ocudu/configs/gnb_n310_aether_ims.yml"}},
                    {"tool": "reach", "args": {"address": "192.168.1.73"}},
                    {"tool": "processes", "args": {"match": "uhd"}}]},
         {"finish": {"findings": [{"what": "the DUs", "value": "split 8 over ZeroMQ", "evidence": ["E1"]},
                                  {"what": "N310 management address answers", "value": "192.168.1.73",
                                   "evidence": ["E5"]},
                                  {"what": "invented", "value": "9.9.9.9", "evidence": ["E5"]}],
                     "decisions": [{"what": "the N310 configuration to use",
                                    "options": list(FILES), "evidence": ["E2"]}],
                     "summary": "Both DUs run split 8 over ZeroMQ; two N310 configurations exist; the N310 answers."}}]


def test_the_investigation_looks_itself_and_keeps_only_cited_findings():
    asks, seen = model(*STEPS), []
    r = explore.investigate("can you switch my du to 8 split with n310 config .", ask=asks, tools=tools(),
                            on_step=seen.append)
    assert r["stopped"] == "finished" and len(r["steps"]) == 6 and len(asks.seen) == 3   # 6 look-ups, 3 rounds
    assert [s["tool"] for s in seen] == [s["tool"] for s in r["steps"]]       # each step reported as it lands
    assert "split 8 over ZeroMQ" in r["steps"][0]["out"] and "gnb_n310_sdcore.yml" in r["steps"][1]["out"]
    assert [f["what"] for f in r["findings"]] == ["the DUs", "N310 management address answers"]   # 9.9.9.9 dropped
    assert r["decisions"][0]["options"] == list(FILES)
    assert set(r["files"]) == set(FILES)                                 # the files it read, kept whole


def test_the_tools_cannot_reach_outside_what_is_allowed():
    t = tools()
    assert "outside the folders" in t.call("read_file", {"path": "/etc/shadow"})
    assert "only configuration files" in t.call("read_file", {"path": "/home/three/.ssh/id_rsa"})
    assert "Secrets are never read" in t.call("kubectl_get", {"kind": "secrets"})
    assert "2-40 letters" in t.call("find_files", {"name_contains": "x; rm -rf /"})
    assert "no such tool" in t.call("shell", {"cmd": "reboot"})
    assert explore.redact("  k: abc123\n  opc: def\n  band: 3") == "  k: <secret>\n  opc: <secret>\n  band: 3"


def test_a_repeated_call_is_not_run_twice():
    find = {"tool": "find_files", "args": {"name_contains": "n310"}}
    r = explore.investigate("x", ask=model(find, find, {"finish": {"summary": "s"}}), tools=tools())
    assert r["steps"][1]["out"].startswith("(already done")


def test_the_intent_is_investigated_read_with_evidence_and_only_real_choices_are_asked(monkeypatch, tmp_path):
    monkeypatch.setattr(profiles, "_path", lambda: str(tmp_path / "p.json"))
    monkeypatch.setattr(profiles, "_STATE", {"profiles": {}})
    monkeypatch.setattr(profiles, "_LOADED", {"done": True})
    by_agent = {"du-agent": FACTS + [{"id": f"{x}:{d}", "status": "ok", "scope": d, "evidence": x}
                                     for d in ("ocudu-du", "ocudu-du-2") for x in ("du-cell", "du-f1c")]}
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: by_agent)
    monkeypatch.setattr(u, "cards", lambda: {})
    inv = explore.investigate("can you switch my du to 8 split with n310 config .", ask=model(*STEPS), tools=tools())
    monkeypatch.setattr(u, "_investigate", lambda intent, hints="", rid="": inv)
    reading = {"kind": "change", "reading": "Switch the DU's radio from ZeroMQ to the N310 found on this host; split 8 "
                                            "stays.",
               "targets": ["ocudu-du"],
               "changes": [{"target": "ocudu-du", "what": "radio", "from": "ZeroMQ (simulated RF)",
                            "from_fact": "du-split:ocudu-du", "to": "uhd type=n3xx", "words": "",
                            "evidence": ["E3"]}],                    # from the file it read, not the operator's words
               "keep": [{"target": "ocudu-du", "what": "functional split", "value": "8", "fact": "du-split:ocudu-du"}]}
    # facts first: the first reading (from the agents' facts alone) still needs the host's files — looked up next
    first = {"kind": "change", "reading": "Switch the DU to the N310", "targets": ["ocudu-du"], "changes": [],
             "lookup": "the N310 configuration files on the host"}
    asks = model(first, reading, {**reading, "unknowns": []})
    monkeypatch.setattr(u, "_ask", asks)
    planned = []
    monkeypatch.setattr(sa, "_plan_on_executor", lambda r, text, who: planned.append((r, text)) or
                        {"handled": True, "plan_id": "CP-7", "executor": "infra-agent", "state": "clarify"})
    out = sa._create_intent({"intent": "can you switch my du to 8 split with n310 config .", "_by": "nitin"})
    rid = out["reading_id"]
    for _ in range(200):
        if u.get(rid)["status"] in ("confirm", "failed"):
            break
        time.sleep(0.02)
    rec = u.get(rid)
    assert rec["status"] == "confirm", rec.get("error")
    assert "E3 = read_file" in asks.seen[1] and "Summary: Both DUs run split 8" in asks.seen[1]
    ch = rec["reading"]["changes"][0]
    assert ch["to"] == "uhd type=n3xx" and ch["evidence"] == ["E3"]          # accepted: the evidence shows it
    qs = rec["reading"]["unknowns"]
    which = next(q for q in qs if q["what"] == "the object meant")
    files = next(q for q in qs if q.get("files"))
    assert which["options"] == ["ocudu-du", "ocudu-du-2", "all of them"] and files["options"] == list(FILES)
    assert len(qs) == 2                                                      # nothing it could look up is asked
    assert rec["investigation"]["steps"][1]["tool"] == "find_files"          # the portal shows what it looked at
    ans = {str(qs.index(which)): "ocudu-du", str(qs.index(files)): "/home/three/ocudu/configs/gnb_n310_sdcore.yml"}
    sa._create_intent({"reading_id": rid, "answers": ans, "_by": "nitin"})
    for _ in range(200):
        if u.get(rid)["status"] in ("planned", "failed", "confirm"):
            break
        time.sleep(0.02)
    rec = u.get(rid)
    assert rec["status"] == "planned", (rec["status"], rec.get("error"), rec["reading"].get("unknowns"))
    assert profiles.get("gnb-n310-sdcore")["source"] == "file:/home/three/ocudu/configs/gnb_n310_sdcore.yml"
    assert planned and planned[0][0]["answers"][str(qs.index(files))] == "profile:gnb-n310-sdcore"
    assert "E3 = read_file" in asks.seen[-1]                                 # the re-read keeps the evidence


def test_when_the_steps_run_out_it_is_asked_to_conclude():
    many = [{"tool": "find_files", "args": {"name_contains": f"x{i}"}} for i in range(explore.MAX_STEPS)]
    end = {"finish": {"summary": "concluded", "decisions": [{"what": "file", "options": list(FILES),
                                                             "evidence": ["E1"]}]}}
    asks = model(*many, end)
    r = explore.investigate("x", ask=asks, tools=tools())
    assert r["stopped"].startswith("finished after") and r["summary"] == "concluded"
    assert "NO STEPS LEFT" in asks.seen[-1] and len(r["decisions"]) == 1


def test_a_guessed_object_name_gets_the_real_names_back():
    """Live 2026-10-21: the look-up asked for 'tossicore-smf' / 'tossicore-upf' for 24 steps; the objects are 'smf' / 'upf'."""
    from TossiANAF_core.change import explore
    calls = []

    def kubectl(args):
        calls.append(args)
        if "-o" in args and args[args.index("-o") + 1] == "name":
            return "deployment.apps/smf\\ndeployment.apps/amf\\nstatefulset.apps/upf"
        return 'Error from server (NotFound): deployments.apps "tossicore-smf" not found'
    t = explore.Tools(run=lambda c: "", kubectl=kubectl, facts=lambda m="": "", kb=lambda q: "")
    out = t.call("kubectl_get", {"kind": "deployments", "namespace": "aether-5gc", "name": "tossicore-smf"})
    assert "does not exist" in out and "deployment.apps/smf" in out
    out = t.call("workload_config", {"name": "tossicore-upf", "namespace": "aether-5gc"})
    assert "statefulset.apps/upf" in out
