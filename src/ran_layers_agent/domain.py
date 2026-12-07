# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers_agent/domain.py — one agent for one RAN stack (operator 2026-12-07: "one agent named RAN layers agent, built
like the CU and DU agents, beside the core agents; it takes over from the CU and DU agents and the RAN team's layer
agents").

Phase 1 (this file): the agent sees and judges everything the CU agent and the DU agent see — every CU (combined or
split CU-CP / CU-UP) and every DU (any split) of its stack, their N2 / F1 / E1 links from the kernel, the core-match, the
cells, the radio, the host prerequisites — by running both halves' perception over its stack. Their facts keep the owners
"cu" and "du", so the master's judge, causality (a CU's N2 explained by the AMF) and incidents read them as before; the
agent owns both (diagnosis._OWNER). Its actions are both halves' actions: an action naming a DU goes to the DU half, one
naming a CU to the CU half. The per-layer view (PHY, MAC, RLC, PDCP, RRC, slice, RU) and the layer actions with their
roll-back check come in the next phases.

Phase 5 (cutover): it is the RAN stack's only agent (the CU agent, the DU agent and the RAN team's layer agents service
are retired; it adopts what they learned under AGENT_FORMER_NAMES). The operator's brakes (control.py): the kill switch
and the autonomy level, held before every change it would make on its own. Run in shadow (TOSSIANAF_SHADOW=on) it
publishes its facts and hands the master no diagnosis.
"""
from __future__ import annotations

import copy
import os

from cu_agent import domain as cu
from du_agent import domain as du
from ran_layers_agent import actions, control, layers, specialists
from TossiANAF_core import config, toolgateway
from TossiANAF_core.model import Domain, Signals, fact

# this instance's name: ran-layers-agent for the first RAN stack, ran-layers-agent-<server> for each further one (the
# fleet supervisor sets AGENT_NAME)
ROLE = "ran-layers-agent"
NAME = os.getenv("AGENT_NAME") if str(os.getenv("AGENT_NAME") or "").startswith(ROLE) else ROLE
# the halves label their facts' source with their agent's name: this agent's
cu.NAME = du.NAME = NAME

HALVES = (("cu", cu), ("du", du))
actions.HALVES.update(cu=cu, du=du)
# the operator's brakes: held before each of this agent's changes (the kill is watched by the running agent, __main__)
toolgateway.hold = control.hold


def _probe() -> dict:
    """Both halves' measurements, kept apart (each half's facts read its own), and the stack serving if either says so."""
    p: dict = {}
    for key, half in HALVES:
        try:
            p[key] = half._probe() or {}
        except Exception as e:  # noqa: BLE001 — one half failing never hides the other
            p[key] = {"error": f"{type(e).__name__}: {e}"}
    said = [p[k].get("service_active") for k, _ in HALVES if p[k].get("service_active") is not None]
    p["service_active"] = any(said) if said else None
    return p


def _snaps(half) -> list[tuple[str, dict]]:
    """Each instance's metrics, from the feed its half already holds (no second connection)."""
    try:
        return [(i.name, i.snap()) for i in half.instances()]
    except Exception:  # noqa: BLE001 — the halves' own facts say why the instances cannot be read
        return []


def _facts(s: Signals) -> list[dict]:
    """Each half's facts from its own measurements, as its own agent made them (owners "cu" and "du"), then the per-layer
    view of the same instances (owner "rl", phase 2), each failing layer fact with its specialist's latest
    recommendation; the specialists are asked in the background."""
    out: list[dict] = []
    for key, half in HALVES:
        view = copy.copy(s)
        view.probes = (s.probes or {}).get(key) or {}
        out += half._facts(view) or []
    out += specialists.attach(layers.facts(_snaps(cu), _snaps(du)))
    specialists.advise(NAME, out)
    # how this agent runs, for the NMS (never a fault): shadow, frozen, the operator's kill switch and autonomy level
    c = control.read()
    out.append(fact("rl-agent", None, "rl", "", na="the agent's own mode", source=NAME, layer="agent",
                    shadow=config.SHADOW, frozen=config.ACTIONS_FROZEN, killed=c["killed"], autonomy=c["autonomy"]))
    return out


class _Foci(dict):
    """The log focus follows every CU's and every DU's current pod (perception reads it each cycle)."""

    def items(self):
        return [*cu._Foci().items(), *du._Foci().items()]


def _route(name: str):
    """An action both halves define (ocudu-command, set-admin-state) goes to the half its arguments name: du -> DU."""
    c, d = cu.DOMAIN.extra_primitives.get(name), du.DOMAIN.extra_primitives.get(name)
    if not (c and d):
        return c or d

    def _prim(a, authz, dry):
        return (d if (a or {}).get("du") else c)(a, authz, dry)
    return _prim


PRIMITIVES = {**{n: _route(n) for n in {*cu.DOMAIN.extra_primitives, *du.DOMAIN.extra_primitives}},
              **actions.PRIMITIVES}         # the layer changes (phase 3)


def _serving(key: str):
    return lambda s: bool(((s.probes or {}).get(key) or {}).get("service_active"))


DOMAIN = Domain(
    name=NAME,
    org="ran",
    description=("Observes, diagnoses and heals one RAN stack: every OCUDU CU (combined, or split CU-CP / CU-UP) and every "
                 "DU of any split — N2 to the AMF, F1 and E1, N3, cells on air, HARQ and BLER, RACH, fronthaul timing, "
                 "the radio, hung processes and the host prerequisites — from OCUDU's own metrics and the kernel. Host "
                 "faults go to infra-agent, core faults to the core agents."),
    kpis=[*cu.KPIS, *du.KPIS],
    log_foci=_Foci(),
    ready_nfs=[],
    probes=_probe,
    facts=_facts,
    ontology=[*cu.DOMAIN.ontology, *du.DOMAIN.ontology],
    runbooks={**cu.DOMAIN.runbooks, **du.DOMAIN.runbooks},
    extra_primitives=PRIMITIVES,
    action_hint=("This agent watches one RAN stack: its CUs and its DUs. An action on a CU takes cu: <that CU>; an "
                 "action on a DU takes du: <that DU>. " + cu.DOMAIN.action_hint + " " + du.DOMAIN.action_hint + " "
                 "LAYER CHANGES (rl-*): rl-cell-bar / rl-cell-unbar / rl-cell-lock / rl-cell-unlock {du, plmn, nci}; "
                 "rl-slice-ratio {du, plmn, sst, sd, min_prb_ratio, max_prb_ratio, dedicated_ratio}; rl-ssb-power {du, plmn, "
                 "nci, ssb_block_power_dbm}; rl-ru-gain {du, direction: tx|rx, port, gain_db} (6 dB per step at most); "
                 "rl-ue-sched {du, ue_index, plmn, sst, min_prb_policy_ratio | max_prb_policy_ratio | max_harq_retx}; "
                 "rl-la-policy {du, pci, mode: off|shadow, ...} (shadow first), rl-la-policy-active {du, pci, ...}; "
                 "rl-handover {cu, serving_pci, rnti, target_pci, plmn, tac}; rl-mobility-config {cu, report_cfg_id, "
                 "report_type, ...}; rl-gnb-config {du, key, value} (p0_nominal_with_grant or the t1a_* / ta4_* windows; the "
                 "DU restarts); rl-dapp-state {du, instance, state: activate|deactivate}; rl-dapp-config {du, instance, set}; "
                 "rl-release-ue {cu, serving_pci, rnti, target_arfcn, ssb_scs}; rl-ru-time-offset {du, sector, offset_us} "
                 "(not on an Open Fronthaul radio). "
                 "Give every layer change an expected_effect {kpi, direction: up|down, within_s, scope: {pci, rnti}} with a "
                 "kpi from cell_dl_mbps, cell_ul_mbps, cell_dl_bler, cell_ul_bler, cell_cqi, cell_snr, cell_ues and the same "
                 "ue_*: it is measured and undone when it made things worse. One change at a time; the layer facts "
                 "(rl-phy, rl-mac, rl-rlc, rl-pdcp, rl-rrc, rl-slice, rl-ru) say what is wrong and their advice what to try."),
    conditions={"cu_serving": _serving("cu"), "du_serving": _serving("du"),
                "ran_serving": lambda s: bool((s.probes or {}).get("service_active"))},
    slot_schema={"type": "object", "properties": {"target_kpi": {"type": "string"}, "cu": {"type": "string"},
                                                  "du": {"type": "string"}, "cell": {"type": "string"},
                                                  "fault_hint": {"type": "string"}, "dry_run": {"type": "boolean"}},
                 "required": ["target_kpi"]},
    baseline="ran-layers",
    rag_scope={"domain": "ran", "vendor": ["ocudu", "generic"]},
)
