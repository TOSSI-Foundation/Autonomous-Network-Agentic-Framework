# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
judge.py — the master agent's END-TO-END verdict over every agent's facts (read-only, deterministic).

The domain agents perceive their own NFs in detail and publish typed facts (model.fact). The judge does
NOT re-perceive and does NOT act: it merges the freshest facts from every agent, notices an agent that has
gone silent, and answers per SERVICE: is it working, and if not, which fact fails FIRST in dependency
order (a stopped gNB explains everything downstream of it) and which agent owns that fact.
"""
from __future__ import annotations

import os
import time
from TossiANAF_core.names import CP_AGENT, UPF_AGENT

STALE_S = 180
# the agents whose silence makes the verdict 'unknown' (lost view) — this site's agents, not a fixed list
EXPECTED_AGENTS = tuple(a.strip() for a in os.getenv(
    "TOSSIANAF_EXPECTED_AGENTS", f"{CP_AGENT},{UPF_AGENT},infra-agent").split(",") if a.strip())
AGENT_OF = {"infra": "infra-agent", "upf": UPF_AGENT, "cp": CP_AGENT,
            "cu": "ran-layers-agent", "du": "ran-layers-agent", "rl": "ran-layers-agent",   # one agent per RAN stack
            "ran": "operator (RAN side)", "ue": "operator (UE side: its own settings)",
            "external": "operator (outside the core)"}

from TossiANAF_core.layers import LAYERS, layer as _layer  # noqa: E402  (shared with diagnosis)
from TossiANAF_core.model import prefer  # noqa: E402

# what each service depends on (fact-id prefixes)
# the radio path a UE needs to reach the core: a cut here means no UE is served, whatever the core still holds
RAN_PATH = ("site-link:", "gnb-n2", "cu-n2", "cu-f1c", "du-f1c", "du-cell", "kpi:cells_on_air")
SERVICES = {
    "platform": ("node:", "pods-not-", "mongo-"),
    "ran-n2": ("gnb-n2", "ng-setup"),
    "registration": ("gnb-n2", "nf-ready:amf", "nf-ready:ausf", "nf-ready:udm", "nf-ready:udr", "nf-ready:nrf",
                     "nf-ready:nssf", "nf-ready:mongodb", "mongo-primary", "nrf-heartbeat:", "subscriber:", "ue:",
                     "sbi:amf", "sbi:ausf", "sbi:udm", "sbi:udr", "sbi:nrf", "sbi:nssf", "log:amf", "log:ausf",
                     "log:udm", "log:udr", "log:nrf", "nrf-notify", "kpi:registration_success_rate"),
    "pdu-session": ("nf-ready:smf", "nf-ready:pcf", "smf-upf-adapter-intent", "pfcp-association", "n4-accept",
                    "n4-association-stable", "pfcp-peer", "pfcp-session-rejects", "rollouts:upf-adapter",
                    "upf-datapath-pod", "smf-sessions", "upf-has-smf-sessions",
                    "sbi:smf", "sbi:pcf", "log:smf", "log:pcf", "log:pfcp-agent", "log:upf-adapter",
                    "nf-ready:upf-adapter", "kpi:pdu_session_success_rate",
                    "kpi:pfcp_failure_rate", "pdu:"),
    "ue-internet": ("gnb-n2", "upf-datapath-pod", "restart:", "routectl-connected", "bess-core-routes",
                    "bess-observable", "pfcp-association", "n4-association-stable",
                    "pfcp-peer", "host-upf-route-", "l2-adjacency-", "host-neighbor-", "host-ue-pool-",
                    "host-ip-forward", "upf-next-hops", "upf-route-to-gnb", "bess-session:", "bess-uplink:",
                    "bess-downlink:", "bess-view", "hop:", "datapath-facts", "log:bessd",
                    "log:routectl"),
    # the RAN itself (CU/DU agents): NFs up, F1, N2/N3 from the CU side, cells on air, radio real-time, and the
    # host prerequisites the DU needs. No CU/DU agent reporting -> n/a-free empty row -> 'unknown', never 'ok'
    "ran-cu-du": ("nf-ready:ocudu-", "restart:ocudu-", "cu-", "du-", "host:", "kpi:cells_on_air",
                  "kpi:ues_connected", "kpi:late_harqs", "kpi:ul_bler", "kpi:amf_connected",
                  "kpi:rrc_setup_success_rate", "kpi:pdu_session_setup_success_rate",
                  # the RAN layers agent's per-layer view (2026-12-07): radio quality, never the RAN being down
                  "rl-"),
}


def _brief(f: dict) -> dict:
    return {"id": f["id"], "owner": f["owner"], "agent": f.get("_by") or AGENT_OF.get(f["owner"], f["owner"]),
            "confidence": f.get("confidence"), "evidence": f.get("evidence", "")[:300],
            "fix": f.get("fix"), "layer": LAYERS[_layer(f["id"])][0] if _layer(f["id"]) < len(LAYERS) else "other"}


def _verdict(facts: list[dict], missing: list[str]) -> dict:
    fail = sorted((f for f in facts if f["status"] == "fail"), key=lambda f: (_layer(f["id"]), f["id"]))
    unknown = [f["id"] for f in facts if f["status"] == "unknown"]
    applicable = [f for f in facts if f["status"] != "n/a"]
    has_ok = any(f["status"] == "ok" for f in facts)
    # 'ok' when something is confirmed working and nothing is failing: a lone unreadable probe (e.g. an idle-window
    # tcpdump 'hop:uplink-on-wire') must NOT turn a green service yellow (2026-10-01: ue-internet showed 'unknown'
    # with ue-service/pdu/upf-route/bess all ok). 'unknown' still wins when a needed agent went silent (lost view).
    health = ("fail" if fail else "unknown" if missing else "ok" if has_ok
              else "n/a" if facts and not applicable else "unknown")
    return {"health": health, "first_failure": _brief(fail[0]) if fail else None,
            "failing": [f["id"] for f in fail], "unknown": unknown + [f"no facts from {m}" for m in missing],
            "not_applicable": [f["id"] for f in facts if f["status"] == "n/a"]}


def _route_to_gnb(m: dict[str, dict]) -> list[dict]:
    """Downlink GTP-U leaves BESS through accessRoutes: every gNB N3 address the SMF programs (CP agent)
    must be covered by an access route in BESS (UPF agent), else downlink hits accessbad_route."""
    import ipaddress
    from TossiANAF_core.model import fact
    n3, ar, gnb = m.get("gnb-n3"), m.get("bess-access-routes"), m.get("gnb-n2")
    src, scope = "CP gnb-n3 + UPF bess-access-routes", "BESS accessRoutes vs gNB N3 addresses"
    if not gnb:                     # not reported (yet): e.g. right after the master restarted — unknown, not "none"
        return [fact("upf-route-to-gnb", None, "upf", "the gNB state (gnb-n2) is not reported yet", source=src,
                     scope=scope)]
    if gnb["status"] != "ok":
        return [fact("upf-route-to-gnb", None, "upf", "", source=src, scope=scope, na="no gNB connected")]
    sm = m.get("smf-sessions")
    if sm and sm["status"] == "ok" and not sm.get("sessions"):
        return [fact("upf-route-to-gnb", None, "upf", "", source=src, scope=scope, na="no active PDU session")]
    if not n3 or not ar:
        return [fact("upf-route-to-gnb", None, "upf", f"missing input: gNB N3 address={bool(n3)}, BESS access "
                     f"routes={bool(ar)}", source=src, scope=scope)]
    def covered(ip):
        return any(ipaddress.ip_address(ip) in ipaddress.ip_network(p, strict=False) for p in ar.get("routes") or [])
    miss = [ip for ip in n3.get("addrs") or [] if not covered(ip)]
    if miss and not ar.get("routes") and ar.get("exits"):
        # the route list came from routectl's log and holds nothing, while BESS's live table routes to a next hop: which
        # prefixes it holds is not readable, so coverage is unknown — never "no route" (live 12-11, three: 3.8 M downlink
        # packets out through accessDstMAC..., the incident "BESS has no access route to gNB N3 (access routes: [])")
        return [fact("upf-route-to-gnb", None, "upf",
                     f"gNB N3 {n3.get('addrs')}: routectl's log gives no access-route list, BESS's live accessRoutes "
                     f"routes to {ar.get('exits')} — coverage not readable here", source=src, scope=scope)]
    # The route list is what routectl RE-PROGRAMMED, read from its log — and that log RESETS when routectl restarts,
    # while bessd KEEPS its routes across a routectl restart (bessd did not restart). So a route 'missing' from the
    # re-programmed list can still be LIVE in the datapath. Trust the DATAPATH over the proxy: if downlink is NOT
    # actually hitting accessbad_route (the UPF's own bess-drops telemetry), bessd is routing it — say so, do not
    # report it dropped (2026-10-01: a routectl restart lost the gNB N3 route from the log while bessd still routed
    # 723k pkt through it, and the portal false-failed 'ue internet'; the operator: fix the perception, not the UE).
    bd = m.get("bess-drops")
    # ...but only with POSITIVE evidence that downlink reaches the gNB (the trace's upf-downlink-forward hop): no new
    # drops in bess-drops' short window can simply mean no traffic in it (live 2026-11-14: the phones were idle for 12 s,
    # the route to a gNB on another server read 'healthy, list stale' and the repair already handed over stopped, while
    # accessbad_route held 1752 dropped downlink packets and the route was missing from the UPF)
    fwd = m.get("hop:upf-downlink-forward") or {}
    datapath_routing = (bool(bd) and not any("bad_route" in str(k) for k in (bd.get("sinks") or {}))
                        and fwd.get("status") == "ok")
    if miss and datapath_routing:
        return [fact("upf-route-to-gnb", True, "upf",
                     f"gNB N3 {n3.get('addrs')} is not in the routes routectl re-programmed ({ar.get('routes')}), but "
                     f"downlink is NOT hitting accessbad_route — bessd is still routing it (bessd keeps its routes "
                     f"across a routectl restart; the log reset). Datapath healthy; the programmed-route list is stale.",
                     source=src, scope=scope, confidence="medium", missing=miss)]
    # a MEASURED cause: downlink drops iff a programmed gNB N3 address is not covered AND it is actually dropping (above)
    # — pure set membership + datapath confirmation. The model still CHOOSES the fix (add the access route), applies it
    # behind the gate and verifies it against this fact; proven only while a live gNB + active PDU session exist.
    return [fact("upf-route-to-gnb", not miss, "upf",
                 f"BESS has no access route to gNB N3 {miss} (access routes: {ar.get('routes')}) — downlink toward "
                 f"it hits accessbad_route and is dropped" if miss else
                 f"gNB N3 {n3.get('addrs')} covered by access routes {ar.get('routes')}",
                 source=src, scope=scope, confidence="high" if miss else "medium", missing=miss,
                 cause_measured=bool(miss))]


def _cross_domain(m: dict[str, dict]) -> list[dict]:
    """Facts no single agent can see: the SMF's sessions (CP agent) must have rules in BESS (UPF agent), and
    BESS must be able to route downlink back to the gNB the SMF points it at."""
    from TossiANAF_core.model import fact
    out = _route_to_gnb(m)
    sm, br, gnb = m.get("smf-sessions"), m.get("bess-pdr-rules"), m.get("gnb-n2")
    if not sm or sm["status"] != "ok":
        return out
    n = sm.get("sessions") or 0
    src, scope = "CP smf-sessions + UPF bess-pdr-rules", "SMF PDU sessions vs BESS pdrLookup rules"
    if n == 0:
        return out + [fact("upf-has-smf-sessions", None, "cp", "", source=src, scope=scope,
                           na="no active PDU sessions")]
    if not br or br.get("rules") is None:
        return out + [fact("upf-has-smf-sessions", None, "upf", "the UPF agent published no BESS rule count",
                           source=src, scope=scope)]
    ok, no_ran = br["rules"] >= n, bool(gnb and gnb["status"] == "fail")
    ev = (f"SMF holds {n} session(s) ({sm['evidence'][:200]}); BESS pdrLookup holds {br['rules']} rule(s)"
          + ("" if ok else " — the UPF lost these sessions (it restarted after they were set up) and the SMF "
                           "never re-established or released them (TS 23.527 restoration)"))
    return out + [fact("upf-has-smf-sessions", ok, "cp", ev, source=src, scope=scope, confidence="medium",
                       na="no gNB connected — LATENT: these sessions will fail when the UE returns"
                       if no_ran and not ok else "")]


def judge(store: dict[str, dict], now: float | None = None, extra: list[dict] | None = None,
          expected: set[str] | None = None, infra: str | None = None) -> dict:
    """store: agent -> {"ts", "health", "facts": [fact...]} as published by each agent; extra: facts the
    master agent derives itself (the live network state from NF logs). expected / infra (§16, the fleet supervisor):
    the instances that should be reporting, and the infra agent on the core's own server (it traces the user plane)."""
    now = now or time.time()
    agents, merged = {}, {}
    for agent, rec in store.items():
        age = now - float(rec.get("ts") or 0)
        agents[agent] = {"health": rec.get("health"), "age_s": int(age), "stale": age > STALE_S,
                         "facts": len(rec.get("facts") or [])}
        if age > STALE_S:
            continue
        for f in rec.get("facts") or []:
            if prefer(f, merged.get(f["id"])):
                merged[f["id"]] = {**f, "_by": agent} if f["owner"] == "infra" else f   # which server's infra agent
    for f in extra or []:
        merged[f["id"]] = f
    merged.update({f["id"]: f for f in _cross_domain(merged)})
    infra = infra or "infra-agent"
    silent = [a for a in sorted(expected or EXPECTED_AGENTS) if a not in agents or agents[a]["stale"]]
    facts = list(merged.values())
    services = {}
    agent_of = {**AGENT_OF, "infra": infra}
    for name, deps in SERVICES.items():
        sf = [f for f in facts if f["id"].startswith(deps)]
        # an agent whose facts this service needs has gone silent -> the service is unknown, not ok
        need = {agent_of.get(f["owner"]) for f in sf} | ({infra} if name == "ue-internet" else set())
        services[name] = _verdict(sf, [a for a in silent if a in need])
    overall = _verdict(facts, silent)
    # the user's own truth per tile: 'UE registration' / 'PDU sessions' are FAILING only when a UE fails to register /
    # to get its session (or something other than a log / SBI / KPI proxy fails). Proxies alone are a degradation
    # (live 2026-10-22: 'UE registration: failing, PDU sessions: failing' from an AUSF 4xx and AMF/SMF log patterns
    # while the phone was registered, in session and browsing)
    for name, good_p, bad_p in (("registration", ("ue:",), ("ue:",)),
                                ("pdu-session", ("pdu:",), ("pdu:", "ue-service:"))):
        s = services.get(name) or {}
        good = [f for f in facts if f["id"].startswith(good_p) and f["status"] == "ok"]
        bad = [f for f in facts if f["id"].startswith(bad_p) and f["status"] == "fail"]
        proxies = all(str(i).startswith(("log:", "sbi:", "kpi:")) for i in s.get("failing") or [])
        if s.get("health") == "fail" and good and not bad and proxies:
            services[name] = {**s, "health": "degraded",
                              "user_truth": f"{len(good)} UE(s) {'registered' if name == 'registration' else 'in session'}"
                                            f"; only background checks fail: {(s.get('failing') or [])[:4]}"}
    # the RAN tile ('CU-DU link (F1)') fails on the RAN not working — F1, N2, the cell — not on radio QUALITY alone (the
    # declared radio and KPI layers: HARQ, BLER, fronthaul lateness): live 2026-10-22, during a core outage the phone's
    # retries raised HARQ/BLER and the tile read 'F1 failing' while F1, N2 and the cell were up the whole time
    s = services.get("ran-cu-du") or {}
    if s.get("health") == "fail":
        quality = all(LAYERS[_layer(i)][0] in ("ran-radio", "kpi") if _layer(i) < len(LAYERS) else False
                      for i in s.get("failing") or [])
        cell_up = not any(f["status"] == "fail" for f in facts if f["id"].startswith(("du-cell", "kpi:cells_on_air")))
        if quality and cell_up:
            services["ran-cu-du"] = {**s, "health": "degraded",
                                     "user_truth": f"F1, N2 and the cell work; radio quality checks fail: "
                                                   f"{(s.get('failing') or [])[:4]}"}
    from TossiANAF_core import service_truth
    served, ev = service_truth.serving(facts)
    if not served:
        # no UE can reach the core while the radio path is down — whatever the core still holds (live 2026-10-21: the
        # cell was off air for hours — the CU had no PLMN, F1 refused — and 'UE registration / PDU sessions / UE
        # internet' stayed green: the AMF/SMF still held the phone's old registration and session)
        cut = next((f for f in sorted(facts, key=lambda f: (_layer(f["id"]), f["id"])) if f["status"] == "fail"
                    and f["id"].startswith(RAN_PATH)), None)
        if cut:
            for name in ("registration", "pdu-session", "ue-internet"):
                s = services.get(name) or {}
                if s.get("health") != "fail":
                    services[name] = {**s, "health": "fail", "first_failure": _brief(cut),
                                      "failing": [cut["id"], *(s.get("failing") or [])],
                                      "path_down": f"the radio path to the core is down: {cut['id']}"}
    if served:
        # the network DELIVERS its service (a UE registered, in session, data both ways): what still fails is a
        # degradation, not a service that is down (live 2026-10-21: 'UE registration / PDU sessions / F1: failing'
        # while the phone browsed — one other SIM rejected, 2.8 % late fronthaul uplink)
        ran_up = all(f["status"] != "fail" for f in facts if f["id"].startswith(("cu-f1c", "du-f1c", "du-cell")))
        for name in ("registration", "pdu-session", "ue-internet") + (("ran-cu-du",) if ran_up else ()):
            if services.get(name, {}).get("health") == "fail":
                services[name] = {**services[name], "health": "degraded", "served": ev}
        if overall["health"] == "fail":
            overall = {**overall, "health": "degraded", "served": ev}
    return {"ts": now, "overall": overall, "services": services, "agents": agents, "facts": len(facts),
            "serving": {"ok": served, "evidence": ev}}


def render(v: dict) -> str:
    """One log line: overall + each service, with the first failure named."""
    def one(name, x):
        ff = x["first_failure"]
        return f"{name}={x['health']}" + (f"[{ff['id']}->{ff['agent']}]" if ff else "")
    return " | ".join([one("OVERALL", v["overall"])] + [one(n, x) for n, x in v["services"].items()])
