# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers_agent/layers.py — the per-layer view of one RAN stack (phase 2, operator 2026-12-07).

One fact per layer and instance, from the OCUDU metrics the CU and DU halves already subscribe to (no second
connection): PHY (DU-low decoding), MAC (each UE on a cell), RLC (each bearer), PDCP (the CU-UP), RRC and mobility (the
CU-CP), slices (each S-NSSAI on a cell) and the RU (Open Fronthaul). The checks and thresholds are the RAN team's layer
agents' (tossi-ran-services ran-agents app/agents/layers.py), so nothing they caught is lost.

The facts are owned by "rl" and judged as radio QUALITY (layers.py "ran-radio"): a failing one makes the RAN degraded,
never down, and never cuts the radio path. A layer with no fresh report is n/a with the reason, never a failure.
"""
from __future__ import annotations

import os

from TossiANAF_core.model import fact

OWNER = "rl"
BLER_HIGH = float(os.getenv("TOSSIANAF_RL_BLER_HIGH", "0.10"))
CQI_LOW = float(os.getenv("TOSSIANAF_RL_CQI_LOW", "5"))
SINR_LOW_DB = float(os.getenv("TOSSIANAF_RL_PHY_SINR_LOW_DB", "5"))
LDPC_LATENCY_US = float(os.getenv("TOSSIANAF_RL_LDPC_LATENCY_US", "300"))
PDCP_LATENCY_US = float(os.getenv("TOSSIANAF_RL_PDCP_LATENCY_US", "5000"))
A3_MARGIN_DB = float(os.getenv("TOSSIANAF_RL_A3_MARGIN_DB", "3"))
UE_MIN_TBS = 20                 # a UE's BLER means something only over this many transport blocks
SLICE_MIN_TBS = 50
SHOW = 4                        # findings named in a fact's evidence

_RRC: dict[str, dict] = {}      # per CU: the counters at the last cycle (growth is what matters)


def _find(d, key: str) -> list:
    """Every value under `key`, at any depth (the reports nest per cell, per direction, per plane)."""
    out = []
    if isinstance(d, dict):
        for k, v in d.items():
            if k == key:
                out.append(v)
            out += _find(v, key)
    elif isinstance(d, list):
        for v in d:
            out += _find(v, key)
    return out


def _nums(d, key: str) -> list[float]:
    return [float(v) for v in _find(d, key) if isinstance(v, (int, float)) and not isinstance(v, bool)]


def _root(snap: dict, name: str) -> dict | None:
    r = (snap.get("roots") or {}).get(name)
    return r.get("data") if isinstance(r, dict) and isinstance(r.get("data"), dict) else None


def _layer(fid: str, layer: str, findings: list[str], src: str, none: str | None, **kw) -> dict:
    """A layer fact: n/a with `none` when there is nothing to judge, else ok / fail with its findings. Its scope is what
    it judged (an OK without one cannot be proven)."""
    scope = f"{layer.upper()} of {kw.get('cu') or kw.get('du')}" + (f", cell PCI {kw['pci']}" if kw.get("pci") else "")
    if none:
        return fact(fid, None, OWNER, "", na=none, source=src, scope=scope, layer=layer, **kw)
    ok = not findings
    ev = "no problem in the last reports" if ok else "; ".join(findings[:SHOW]) + (
        f" (+{len(findings) - SHOW} more)" if len(findings) > SHOW else "")
    return fact(fid, ok, OWNER, ev, source=src, scope=scope, layer=layer, findings=findings[:20], quality=True, **kw)


def _bler(ok, nok) -> float | None:
    ok, nok = float(ok or 0), float(nok or 0)
    return nok / (ok + nok) if ok + nok >= UE_MIN_TBS else None


def phy(du: str, snap: dict) -> dict:
    low = _root(snap, "du_low")
    if low is None:
        return _layer(f"rl-phy:{du}", "phy", [], "OCUDU du_low metrics", "no PHY report (the du_low metrics layer is "
                      "off, or the DU has not reported yet)", du=du)
    # with no UE on the DU nothing is decoded on the uplink: its SINR and BLER read 0 and mean nothing (live 2026-12-07,
    # rfsim-cu-du before any UE attached: "UL SINR 0.0 dB")
    if not any((c.get("data") or {}).get("ue_list") for c in (snap.get("cells") or {}).values()):
        return _layer(f"rl-phy:{du}", "phy", [], "OCUDU du_low metrics", "no UE on the DU: nothing decoded on the uplink",
                      du=du)
    ul, out = low.get("ul") or {}, []
    out += [f"UL decoding BLER {b:.2f}" for b in _nums(ul, "bler") if b > BLER_HIGH]
    out += [f"UL SINR {s:.1f} dB" for s in _nums(ul, "sinr_db") if s < SINR_LOW_DB]
    out += [f"LDPC decoder latency {x:.0f} us" for x in _nums(ul.get("ldpc_decoder") or {}, "average_latency_us")
            if x > LDPC_LATENCY_US]
    return _layer(f"rl-phy:{du}", "phy", sorted(set(out)), "OCUDU du_low metrics", None, du=du)


def mac(du: str, snap: dict) -> list[dict]:
    out = []
    for pci, c in sorted((snap.get("cells") or {}).items()):
        d = c.get("data") or {}
        cm, ues = d.get("cell_metrics") or {}, [u for u in d.get("ue_list") or [] if isinstance(u, dict)]
        found = []
        if int(cm.get("nof_failed_uci_allocs") or 0) > 0:
            found.append(f"failed UCI allocations {cm.get('nof_failed_uci_allocs')}")
        for u in ues:
            tag = f"RNTI {u['rnti']:#06x}" if isinstance(u.get("rnti"), int) else f"RNTI {u.get('rnti')}"
            for dr in ("dl", "ul"):
                b = _bler(u.get(f"{dr}_nof_ok"), u.get(f"{dr}_nof_nok"))
                if b is not None and b > BLER_HIGH:
                    found.append(f"{tag} {dr.upper()} BLER {b:.0%}")
            if isinstance(u.get("cqi"), (int, float)) and 0 < u["cqi"] < CQI_LOW:
                found.append(f"{tag} low CQI {u['cqi']}")
        none = None if ues or found else "no UE on this cell"
        out.append(_layer(f"rl-mac:{pci}", "mac", found, "OCUDU scheduler metrics", none, du=du, pci=str(pci),
                          ues=len(ues)))
    return out


def slices(du: str, snap: dict) -> list[dict]:
    out = []
    for pci, c in sorted((snap.get("cells") or {}).items()):
        groups: dict = {}
        for u in (c.get("data") or {}).get("ue_list") or []:
            if isinstance(u, dict) and u.get("sst") is not None:
                groups.setdefault((u.get("sst"), u.get("sd")), []).append(u)
        if not groups:
            continue                                    # no slice reported on this cell: no slice fact
        found = []
        for (sst, sd), ues in sorted(groups.items(), key=lambda x: str(x[0])):
            ok = sum(float(u.get("dl_nof_ok") or 0) for u in ues)
            nok = sum(float(u.get("dl_nof_nok") or 0) for u in ues)
            if ok + nok >= SLICE_MIN_TBS and nok / (ok + nok) > BLER_HIGH:
                found.append(f"slice SST {sst} SD {sd}: DL BLER {nok / (ok + nok):.0%}")
        out.append(_layer(f"rl-slice:{pci}", "slice", found, "OCUDU scheduler metrics", None, du=du, pci=str(pci),
                          slices=len(groups)))
    return out


def rlc(du: str, snap: dict) -> dict:
    bearers = snap.get("rlc") or []
    if not bearers:
        return _layer(f"rl-rlc:{du}", "rlc", [], "OCUDU rlc metrics", "no RLC report (the rlc metrics layer is off, "
                      "or no UE has a bearer)", du=du)
    found = []
    for m in bearers:
        tx, rx = m.get("tx") or {}, m.get("rx") or {}
        drops = sum(_nums(tx, "num_dropped_sdus")) + sum(_nums(tx, "num_discarded_sdus"))
        lost = sum(_nums(rx, "num_lost_pdus"))
        if drops or lost:
            found.append(f"UE {m.get('ue_id')} DRB {m.get('drb_id')}: {drops:.0f} SDUs dropped or discarded, "
                         f"{lost:.0f} PDUs lost")
    return _layer(f"rl-rlc:{du}", "rlc", sorted(set(found)), "OCUDU rlc metrics", None, du=du, bearers=len(bearers))


def ru(du: str, snap: dict) -> dict:
    r = _root(snap, "ru")
    cells = ((r or {}).get("ofh") or {}).get("cells") if r else None
    if not cells:
        return _layer(f"rl-ru:{du}", "ru", [], "OCUDU ru metrics", "no fronthaul report (no Open Fronthaul radio, or "
                      "the ru metrics layer is off)", du=du)
    found = []
    for c in cells:
        pkts = ((c.get("ul") or {}).get("received_packets")) or {}
        for k in ("late", "early"):
            if (pkts.get(k) or 0) > 0:
                found.append(f"PCI {c.get('pci')}: {pkts[k]} {k} UL packets")
        late_dl = sum(_nums(c.get("dl") or {}, "late_dl_slots"))
        if late_dl:
            found.append(f"PCI {c.get('pci')}: {late_dl:.0f} late DL slots")
    return _layer(f"rl-ru:{du}", "ru", sorted(set(found)), "OCUDU ru metrics", None, du=du)


def pdcp(cu: str, snap: dict) -> dict:
    up = _root(snap, "cu-up")
    p = (up or {}).get("pdcp") if up else None
    if not p:
        return _layer(f"rl-pdcp:{cu}", "pdcp", [], "OCUDU cu-up metrics", "no PDCP report (no CU-UP here, or the pdcp "
                      "metrics layer is off)", cu=cu)
    found = [f"PDCP {d.upper()} latency {x:.0f} us" for d in ("dl", "ul")
             for x in _nums(p.get(d) or {}, "average_latency_us") if x > PDCP_LATENCY_US]
    return _layer(f"rl-pdcp:{cu}", "pdcp", sorted(set(found)), "OCUDU cu-up metrics", None, cu=cu)


def rrc(cu: str, snap: dict) -> dict:
    cp = _root(snap, "cu-cp")
    if cp is None:
        return _layer(f"rl-rrc:{cu}", "rrc", [], "OCUDU cu-cp metrics", "no RRC report (no CU-CP here, or the rrc "
                      "metrics layer is off)", cu=cu)
    rrcs, found = cp.get("rrcs") or {}, []
    reest = sum(_nums(rrcs, "attempted_rrc_connection_reestablishments"))
    ho_fail = sum(_nums(rrcs, "nof_handover_executions_requested")) - sum(_nums(rrcs, "nof_successful_handover_executions"))
    prev = _RRC.get(cu)
    if prev is not None:
        if reest > prev["reest"]:
            found.append(f"RRC re-establishments +{reest - prev['reest']:.0f}")
        if ho_fail > prev["ho_fail"]:
            found.append(f"handover execution failures {ho_fail:.0f} (were {prev['ho_fail']:.0f})")
    _RRC[cu] = {"reest": reest, "ho_fail": ho_fail}
    for m in cp.get("meas_reports") or []:
        serv = [c.get("ssb_rsrp_dbm") for c in m.get("serving") or [] if c.get("ssb_rsrp_dbm") is not None]
        best = [(c.get("ssb_rsrp_dbm"), c.get("pci")) for c in m.get("best_neigh") or [] if c.get("ssb_rsrp_dbm") is not None]
        if serv and best and max(best)[0] > max(serv) + A3_MARGIN_DB:
            found.append(f"RNTI {m.get('rnti')} on PCI {m.get('serving_pci')}: neighbour PCI {max(best)[1]} "
                         f"{max(best)[0] - max(serv):.1f} dB stronger")
    return _layer(f"rl-rrc:{cu}", "rrc", found, "OCUDU cu-cp metrics", None, cu=cu)


def facts(cus: list[tuple[str, dict]], dus: list[tuple[str, dict]]) -> list[dict]:
    """Every layer's fact for the stack's CUs and DUs: (name, the feed's snapshot) each. A monolithic gNB shows up in
    both lists under one name; its facts carry one id each, so the master keeps one copy."""
    out: list[dict] = []
    for name, snap in dus:
        out += [phy(name, snap), *mac(name, snap), *slices(name, snap), rlc(name, snap), ru(name, snap)]
    for name, snap in cus:
        out += [pdcp(name, snap), rrc(name, snap)]
    seen, uniq = set(), []
    for f in out:
        if f["id"] not in seen:
            seen.add(f["id"])
            uniq.append(f)
    return uniq
