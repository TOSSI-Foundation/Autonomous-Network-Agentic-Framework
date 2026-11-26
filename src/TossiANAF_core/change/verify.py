# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
verify.py — did the change do what it said, and nothing else? (design §7.6)

An expectation passes when its predicate is true CONTINUOUSLY for its hold window, before its deadline: a single sample
never decides. Every reading is tri-state — true, false, unknown (a fact missing or 'n/a', a read that failed) — and
unknown never counts as true. The harm check: every fact that was ok in the baseline and is not an expected effect
of the change must stay ok; one that fails and stays failing for HARM_PERSIST_S is harm. Facts of workloads the
change restarts are excused for their restart grace. No LLM judges anything here.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from TossiANAF_core.change import resolve
from TossiANAF_core.change.model import JSON, Expectation, Resource, ResourceRef, VerificationFailed

POLL_S = float(os.getenv("TOSSIANAF_CHANGE_POLL_S", "5"))
MIN_HOLD_S = int(os.getenv("TOSSIANAF_CHANGE_MIN_HOLD_S", "10"))        # floor for a stage verdict (no single sample)
HARM_PERSIST_S = int(os.getenv("TOSSIANAF_CHANGE_HARM_PERSIST_S", "60"))
RESTART_GRACE_S = int(os.getenv("TOSSIANAF_CHANGE_RESTART_GRACE_S", "180"))

Facts = Callable[[], "Mapping[str, JSON] | None"]                    # fact id -> fact; None = could not read
Inspect = Callable[[ResourceRef], "tuple[Resource | None, JSON]"]     # -> (resource or None, observed status)

UNKNOWN = None


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _compare(pred: str, got: Any, want: Any) -> bool | None:
    if pred == "eq":
        return got == want
    if pred == "ne":
        return got != want
    if pred in ("le", "ge"):
        a, b = _num(got), _num(want)
        if a is None or b is None:
            return UNKNOWN
        return a <= b if pred == "le" else a >= b
    if pred == "contains":
        if isinstance(got, (list, tuple, set)):
            return want in got
        if isinstance(got, dict):
            return want in got.values() or want in got
        if isinstance(got, str):
            return str(want) in got
        return UNKNOWN
    return UNKNOWN


_PRED_TEXT = {"ok": "is ok", "fail": "is failing", "eq": "equals", "ne": "differs from", "le": "is at most",
              "ge": "is at least", "contains": "contains", "absent": "is absent", "present": "is present"}


def describe(e: Expectation) -> str:
    """For people: 'DeviceGroup gnbsim-user-group1 holds the new configuration (held 10 s within 60 s)'. Never the
    full value of a spec (it can be long; secrets are references anyway)."""
    kind, ident, ptr = subject_parts(e.subject)
    window = f" (held {e.hold_s} s within {e.within_s} s)"
    if kind == "adapter":
        try:
            ref = ResourceRef.parse(ident)
            what = f"{ref.kind} {ref.name}"
        except ValueError:
            what = ident
        if ptr in ("", "/") and e.predicate == "absent":
            return f"{what} is gone{window}"
        if ptr == "/spec" and e.predicate == "eq":
            return f"{what} holds the new configuration{window}"
        if ptr.startswith("/spec"):
            field = ptr[len("/spec"):] or "/"
            val = "" if e.predicate in ("ok", "fail", "absent", "present") else f" {str(e.value)[:40]}"
            return f"{what} {field} {_PRED_TEXT[e.predicate]}{val}{window}"
        val = "" if e.predicate in ("ok", "fail", "absent", "present") else f" {str(e.value)[:40]}"
        return f"{what} {ptr.lstrip('/') or 'state'} {_PRED_TEXT[e.predicate]}{val}{window}"
    val = "" if e.predicate in ("ok", "fail", "absent", "present") else f" {str(e.value)[:40]}"
    return f"{ident}{(' ' + ptr.lstrip('/')) if ptr else ''} {_PRED_TEXT[e.predicate]}{val}{window}"


def subject_parts(subject: str) -> tuple[str, str, str]:
    """-> (kind 'fact' | 'adapter', id or resource key, pointer)."""
    if subject.startswith("adapter:"):
        key, _, ptr = subject[len("adapter:"):].partition("#")
        return "adapter", key, ptr
    fid, _, ptr = subject.partition("#")
    return "fact", fid, ptr


FAIL_FAST_S = float(os.getenv("TOSSIANAF_CHANGE_FAIL_FAST_S", "60"))   # explicitly failing this long: give up


def evaluate(e: Expectation, facts: Mapping[str, JSON] | None, inspect: Inspect | None) -> bool | None:
    """One reading of one expectation: True, False or None (unknown)."""
    kind, ident, ptr = subject_parts(e.subject)
    if kind == "fact":
        if facts is None:
            return UNKNOWN
        f = facts.get(ident)
        if e.predicate == "absent":
            return f is None
        if e.predicate == "present":
            return f is not None
        if f is None:
            return UNKNOWN
        status = f.get("status")
        if e.predicate in ("ok", "fail"):
            if status not in ("ok", "fail"):
                return UNKNOWN                                # 'n/a', 'unknown', stale: not a verdict either way
            return status == e.predicate
        got = resolve.get(f, ptr or "/value", None)
        return UNKNOWN if got is None else _compare(e.predicate, got, e.value)
    if inspect is None:
        return UNKNOWN
    try:
        res, status = inspect(ResourceRef.parse(ident))
    except Exception:  # noqa: BLE001 — a failed read is unknown, never a pass
        return UNKNOWN
    if e.predicate in ("absent", "present") and ptr in ("", "/", "/exists"):
        return (res is None) if e.predicate == "absent" else (res is not None)
    doc = {"exists": res is not None, "spec": res.spec if res else None, "status": status or {},
           "version": res.version if res else ""}
    got = resolve.get(doc, ptr or "/exists", KeyError)
    if e.predicate == "absent":
        return got is KeyError or got is None
    if e.predicate == "present":
        return got is not KeyError and got is not None
    if got is KeyError:
        return UNKNOWN
    if e.predicate in ("ok", "fail"):
        ok = got in (True, "ok", "Ready", "Running", "True") if not isinstance(got, dict) else got.get("status") == "ok"
        return ok if e.predicate == "ok" else not ok
    return _compare(e.predicate, got, e.value)


def measure_now(e: Expectation, facts: Mapping[str, JSON] | None, inspect: Inspect | None) -> bool | None:
    """A precondition: one current reading (None stays None: an unmeasured precondition blocks)."""
    return evaluate(e, facts, inspect)


def measurable(e: Expectation, facts: Mapping[str, JSON] | None, known_keys: Iterable[str]) -> str:
    """'' when code can evaluate this expectation, else why not. A fact must exist now or belong to a family that
    exists now ('du-cell:ocudu-du-3' for a new DU when 'du-cell:' facts exist); a resource must be one the plan
    touches or can read."""
    kind, ident, ptr = subject_parts(e.subject)
    try:
        resolve.parse_pointer(ptr)
    except ValueError as err:
        return str(err)
    if kind == "adapter":
        try:
            ref = ResourceRef.parse(ident)
        except ValueError as err:
            return str(err)
        return "" if ref.key() in set(known_keys) else f"{ident} is not a resource this plan touches"
    if e.source == "adapter-new-family":   # facts the NEW config brings (a 7.2 DU's du-ofh:*): the adapter vouches
        return ""                          # they appear; never seen = the expectation fails and the change rolls back
    if facts is None:
        return "the facts could not be read to check it"
    if ident in facts:
        return ""
    fam = ident.split(":", 1)[0] + ":" if ":" in ident else None
    if fam and any(k.startswith(fam) for k in facts):
        return ""
    return f"no fact '{ident}' (nor any '{fam or ident}' fact) is observed: it cannot be checked"


@dataclass
class Outcome:
    ok: bool
    held: list[str] = field(default_factory=list)
    failed: list[JSON] = field(default_factory=list)    # {expectation, last, why}
    harm: list[JSON] = field(default_factory=list)      # {fact, since, evidence}
    took_s: float = 0.0


class Verifier:
    def __init__(self, facts: Facts, inspect: Inspect | None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, poll_s: float = POLL_S,
                 harm_persist_s: int = HARM_PERSIST_S, min_hold_s: int = MIN_HOLD_S):
        self.facts, self.inspect, self.clock, self.sleep = facts, inspect, clock, sleep
        self.poll_s, self.harm_persist_s, self.min_hold_s = poll_s, harm_persist_s, min_hold_s

    def read_facts(self) -> Mapping[str, JSON] | None:
        try:
            return self.facts()
        except Exception:  # noqa: BLE001 — unreadable facts are unknown, not ok
            return None

    def baseline(self) -> set[str]:
        """Fact ids that are ok now: the harm check's reference."""
        f = self.read_facts() or {}
        return {k for k, v in f.items() if v.get("status") == "ok"}

    def until(self, expectations: list[Expectation], baseline: set[str], timeout_s: float,
              excuse: Mapping[str, float] | None = None, should_stop: Callable[[], str] | None = None,
              min_observe_s: float = 0, fail_fast_s: float | None = None) -> Outcome:
        """Poll until every expectation held for its window and no harm is pending, or a deadline passes.
        `excuse`: name -> until (epoch): a fact whose id contains the name is not harm until then (a restart).
        `should_stop`: returns a reason to stop early (kill switch, cancel, lost lease) — that is a failure.
        `min_observe_s`: success is not declared before this much watching (harm that starts a little late)."""
        ff = FAIL_FAST_S if fail_fast_s is None else fail_fast_s   # 0: never (a recovery is given its whole window)
        t0 = self.clock()
        expected_subjects = {subject_parts(e.subject)[1] for e in expectations}
        since: dict[int, float | None] = {i: None for i in range(len(expectations))}
        failing_since: dict[int, float] = {}       # an expectation explicitly FAILING (not unknown): fail fast
        held: set[int] = set()
        last: dict[int, bool | None] = {}
        bad_since: dict[str, float] = {}
        while True:
            now = self.clock()
            facts = self.read_facts()
            for i, e in enumerate(expectations):
                if i in held:
                    continue
                v = evaluate(e, facts, self.inspect)
                last[i] = v
                if v is True:
                    since[i] = since[i] if since[i] is not None else now
                    failing_since.pop(i, None)
                    if now - since[i] >= max(e.hold_s, self.min_hold_s):
                        held.add(i)
                else:
                    since[i] = None
                    if v is False:
                        failing_since.setdefault(i, now)
                    else:
                        failing_since.pop(i, None)
            # fail fast (operator 2026-10-18: "do you really think any client will wait that much"): a result that has
            # been explicitly failing for FAIL_FAST_S is not going to come — stop now and put it back
            stuck = [i for i, t in failing_since.items() if ff and now - t >= ff and now - t0 >= ff]
            if stuck:
                return Outcome(False, [expectations[i].subject for i in sorted(held)],
                               [{"expectation": expectations[i].text(), "last": False,
                                 "why": f"failing for {int(now - failing_since[i])} s"} for i in stuck], [], now - t0)
            # harm: baseline-ok facts that fail now, not named by the plan, not excused by a restart grace
            if facts is not None:
                for fid in baseline:
                    f = facts.get(fid)
                    failing = f is not None and f.get("status") == "fail"
                    excused = fid in expected_subjects or any(
                        name and name in fid and now < until for name, until in (excuse or {}).items())
                    if failing and not excused:
                        bad_since.setdefault(fid, now)
                    else:
                        bad_since.pop(fid, None)
            harm = [{"fact": fid, "since": t, "evidence": str((facts or {}).get(fid, {}).get("evidence", ""))[:300]}
                    for fid, t in sorted(bad_since.items()) if now - t >= self.harm_persist_s]
            if harm:
                return Outcome(False, [expectations[i].subject for i in sorted(held)], [], harm, now - t0)
            # late: past the deadline to become true and not true now (it never came, or it came and went)
            late = [i for i, e in enumerate(expectations) if i not in held and now - t0 > e.within_s
                    and since[i] is None]
            if late or now - t0 > timeout_s:
                timed_out = now - t0 > timeout_s
                failed = [{"expectation": expectations[i].text(), "last": last.get(i), "why":
                           "did not hold within its window" if i in late else
                           "the stage timed out" if timed_out else "still pending when another one failed"}
                          for i in range(len(expectations)) if i not in held]
                if not failed and bad_since:
                    failed = [{"expectation": f"{fid} stays ok", "last": False,
                               "why": "failing when the stage timed out"} for fid in sorted(bad_since)]
                if failed:
                    return Outcome(False, [expectations[i].subject for i in sorted(held)], failed, [], now - t0)
            if len(held) == len(expectations) and not bad_since and now - t0 >= min_observe_s:
                return Outcome(True, [e.subject for e in expectations], [], [], now - t0)
            if should_stop:
                why = should_stop()
                if why:
                    return Outcome(False, [expectations[i].subject for i in sorted(held)],
                                   [{"expectation": "-", "last": None, "why": why}], [], now - t0)
            self.sleep(self.poll_s)

    def raise_for(self, out: Outcome, what: str) -> None:
        if not out.ok:
            raise VerificationFailed(f"{what} did not verify", failed=out.failed, harm=out.harm, held=out.held)

    def recovered(self, ids: Iterable[str], timeout_s: float, hold_s: int) -> Outcome:
        """After a rollback: the facts the transaction broke are ok again, held (unknown is not ok)."""
        exps = [Expectation(subject=i, predicate="ok", within_s=int(timeout_s), hold_s=hold_s, source="harm-baseline")
                for i in sorted(set(ids))]
        if not exps:
            return Outcome(True)
        return self.until(exps, set(), timeout_s)
