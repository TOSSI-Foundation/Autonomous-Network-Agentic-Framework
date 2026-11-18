# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
nms.py — the network settings of a deploy (PLMN, slice, device group, gNB/UPF inventory, subscribers) written through
the TOSSI NMS API, exactly as its own pages write them: the NMS shows them as if entered there. Read first, write only
what differs — a second deploy writes nothing; an existing subscriber is never overwritten.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

# 5QI -> packet delay budget / error rate, as the NMS's own pages send them
_QOS = {1: (100, 2), 2: (150, 3), 5: (100, 6), 6: (300, 6), 7: (100, 3), 8: (300, 6), 9: (300, 6)}


class NmsError(Exception):
    pass


class Nms:
    def __init__(self, url: str, user: str, password: str, opener=urllib.request.urlopen):
        self.url, self.user, self.password, self.open = url.rstrip("/"), user, password, opener
        self.token = ""

    @classmethod
    def from_blueprint(cls, bp: dict) -> "Nms":
        n = bp.get("nms") or {}
        user, pw = os.getenv(n.get("user_env", "")), os.getenv(n.get("password_env", ""))
        if not user or not pw:
            raise NmsError(f"set {n.get('user_env')} and {n.get('password_env')} to the NMS service user's name and "
                           "password (an NMS admin user)")
        return cls(n.get("url", ""), user, pw)

    def _call(self, method: str, path: str, body=None) -> tuple[int, object]:
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        try:
            with self.open(req, timeout=20) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw.strip() else None)
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"null")
            except ValueError:
                return e.code, None
        except (urllib.error.URLError, OSError) as e:
            raise NmsError(f"the NMS at {self.url} does not answer: {getattr(e, 'reason', e)}") from None

    def login(self) -> None:
        """Log in as the service user. A new NMS has no account yet: the first one is created (the NMS makes the first
        account its admin and refuses that once any account exists, so an NMS in use is never taken over)."""
        creds = {"username": self.user, "password": self.password}
        st, data = self._call("POST", "/login", creds)
        if st != 200 and self._call("POST", "/config/v1/account", creds)[0] == 201:
            st, data = self._call("POST", "/login", creds)
        if st != 200 or not isinstance(data, dict) or not data.get("token"):
            raise NmsError(f"the NMS refused the service user's login (HTTP {st}); if the NMS already has accounts, "
                           "give the deploy agent an NMS admin's name and password")
        self.token = data["token"]

    def _get(self, path: str):
        st, data = self._call("GET", path)
        if st == 404:
            return None
        if st != 200:
            raise NmsError(f"GET {path}: HTTP {st}")
        return data

    def _write(self, method: str, path: str, body) -> None:
        st, data = self._call(method, path, body)
        if st not in (200, 201, 204):
            err = data.get("error") if isinstance(data, dict) else ""
            raise NmsError(f"{method} {path}: HTTP {st} {err or ''}".strip())


def desired(bp: dict, imsis: list[str]) -> dict:
    """The bodies the NMS should hold for this blueprint."""
    n = bp["network"]
    q = n.get("qos") or {}
    fqi = int(q.get("five_qi", 9))
    pdb, pelr = _QOS.get(fqi, (300, 6))
    dns = list(n.get("dns") or [])
    # the NMS takes the UPF only by a full name; the SMF reaches it by that name through the cluster's DNS
    upf = str(n["upf"]["name"])
    if "." not in upf:
        upf = f"{upf}.{bp.get('namespace') or 'tossi-core'}.svc.cluster.local"
    from deploy_agent import blueprint as _bp

    def group(i: int, d: dict) -> dict:
        # SD-Core: one data network per device group. The first keeps the deploy's device-group name (earlier deploys
        # wrote it); every SIM is in every group, so every SIM may use every data network
        dq = {**q, **(d.get("qos") or {})}
        fq = int(dq.get("five_qi", 9))
        db, el = _QOS.get(fq, (300, 6))
        return {"group-name": n["device_group"] if i == 0 else f"{n['device_group']}-{d['dnn']}", "site-info": "tossi",
                "imsis": sorted(imsis), "ip-domain-name": f"pool{i + 1}",
                "ip-domain-expanded": {
                    "dnn": d["dnn"], "ue-ip-pool": d["ue_pool"], "dns-primary": dns[0] if dns else "",
                    **({"dns-secondary": dns[1]} if len(dns) > 1 else {}), "mtu": int(n["mtu"]),
                    "ue-dnn-qos": {"dnn-mbr-uplink": int(dq.get("uplink_mbps", 200)) * 1_000_000,
                                   "dnn-mbr-downlink": int(dq.get("downlink_mbps", 1000)) * 1_000_000,
                                   "bitrate-unit": "bps",
                                   "traffic-class": {"name": dq.get("traffic_class", "platinum"),
                                                     "arp": int(dq.get("arp", 6)), "pdb": db, "pelr": el,
                                                     "qci": fq}}}}
    groups = [group(i, d) for i, d in enumerate(_bp.dnns(bp))]
    dg = groups[0]
    sl = n["slice"]
    # the network's tracking area: SD-Core's AMF learns the TAC it serves from the gNB records of its slices, so the TAC
    # is kept as one such record, named after it (no radio is configured: a gNodeB just connects with this TAC)
    tac = int(n["gnb"]["tac"])
    ta = {"name": f"tac-{tac}", "tac": tac}
    slice_ = {"slice-name": sl["name"], "slice-id": {"sst": str(sl["sst"]), "sd": str(sl["sd"])},
              "site-device-group": [g["group-name"] for g in groups],
              "site-info": {"site-name": "tossi", "plmn": {"mcc": n["plmn"]["mcc"], "mnc": n["plmn"]["mnc"]},
                            "gNodeBs": [ta],
                            "upf": {"upf-name": upf, "upf-port": str(n["upf"]["port"])}}}
    return {"device_group": dg, "device_groups": groups, "slice": slice_, "gnb": ta,
            "upf": {"hostname": upf, "port": str(n["upf"]["port"])}}


def _same(want, have) -> bool:
    """Every value we set is there (the NMS may add fields of its own)."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(_same(v, have.get(k)) for k, v in want.items())
    if isinstance(want, list):
        return isinstance(have, list) and len(want) == len(have) and all(_same(a, b) for a, b in zip(want, have))
    return str(want) == str(have)


def carry(old: Nms, new: Nms, device_group: str, dry: bool = False) -> tuple[list[str], list[str]]:
    """Before there was one NMS, each core had its own (its webui). What that one keeps and this NMS lacks is moved here
    when the core switches over: its subscribers with their keys (read there, written here, server to server: never
    shown), and the IMSIs its device group listed (the seed keeps them in the device group).
    -> (what was moved, the device group's IMSIs there)."""
    if not old.token:
        old.login()
    if not new.token:
        new.login()
    have = {x.get("ueId") for x in new._get("/api/subscriber") or []}
    moved = []
    for x in old._get("/api/subscriber") or []:
        ue = str(x.get("ueId") or "")
        if not ue or ue in have:
            continue
        a = (old._get(f"/api/subscriber/{ue}") or {}).get("AuthenticationSubscription") or {}
        key = (a.get("permanentKey") or {}).get("permanentKeyValue")
        opc = (a.get("opc") or {}).get("opcValue")
        if not key or not opc:
            continue                                    # nothing a phone could sign in with: not moved
        moved.append(f"subscriber {ue.removeprefix('imsi-')} moved from the core's earlier NMS")
        if not dry:
            new._write("POST", f"/api/subscriber/{ue}", {"plmnID": str(x.get("plmnID") or ""), "key": key, "opc": opc,
                                                         "sequenceNumber": a.get("sequenceNumber") or "000000000020"})
    keep = list((old._get(f"/config/v1/device-group/{device_group}") or {}).get("imsis") or [])
    return moved, keep


def seed(nms: Nms, bp: dict, subs: list[dict], dry: bool = False, keep_imsis: list[str] | tuple = ()) -> list[str]:
    """Make the NMS hold this blueprint's network settings and these subscribers. -> what was (or would be) written."""
    done: list[str] = []
    plmn = bp["network"]["plmn"]
    want_gnb, want_upf = None, None
    if not nms.token:
        nms.login()
    d0 = desired(bp, [])
    have_gnbs = nms._get("/config/v1/inventory/gnb") or []
    if not any(g.get("name") == d0["gnb"]["name"] for g in have_gnbs):
        want_gnb = d0["gnb"]
    have_upfs = nms._get("/config/v1/inventory/upf") or []
    if not any(u.get("hostname") == d0["upf"]["hostname"] for u in have_upfs):
        want_upf = d0["upf"]
    if want_gnb:
        done.append(f"tracking area TAC {want_gnb['tac']} set")
        if not dry:
            nms._write("POST", "/config/v1/inventory/gnb", want_gnb)
    if want_upf:
        done.append(f"UPF {want_upf['hostname']}:{want_upf['port']} added to the inventory")
        if not dry:
            nms._write("POST", "/config/v1/inventory/upf", want_upf)
    for s in subs:
        if nms._get(f"/api/subscriber/imsi-{s['imsi']}") is not None:
            done.append(f"subscriber {s['imsi']} already in the NMS — kept as it is")
            continue
        done.append(f"subscriber {s['imsi']} added")
        if not dry:
            nms._write("POST", f"/api/subscriber/imsi-{s['imsi']}",
                       {"plmnID": f"{plmn['mcc']}{plmn['mnc']}", "key": s["key"], "opc": s["opc"],
                        "sequenceNumber": s.get("sqn") or "000000000020"})
    dg_name = bp["network"]["device_group"]
    have_dg = nms._get(f"/config/v1/device-group/{dg_name}")
    imsis = sorted(set((have_dg or {}).get("imsis") or []) | {s["imsi"] for s in subs} | set(keep_imsis))
    want = desired(bp, imsis)
    for g in want["device_groups"]:                    # every data network's group, before the slice that lists them
        name = g["group-name"]
        have = have_dg if name == dg_name else nms._get(f"/config/v1/device-group/{name}")
        if not _same(g, have):
            done.append(f"device group {name}: DNN {g['ip-domain-expanded']['dnn']}, pool "
                        f"{g['ip-domain-expanded']['ue-ip-pool']}, {len(imsis)} subscriber(s)")
            if not dry:
                nms._write("PUT" if have else "POST", f"/config/v1/device-group/{name}", g)
    sl_name = bp["network"]["slice"]["name"]
    have_sl = nms._get(f"/config/v1/network-slice/{sl_name}")
    if not _same(want["slice"], have_sl):
        sid = want["slice"]["slice-id"]
        done.append(f"network slice {sl_name}: SST {sid['sst']} SD {sid['sd']}, PLMN {plmn['mcc']}/{plmn['mnc']}")
        if not dry:
            nms._write("PUT" if have_sl else "POST", f"/config/v1/network-slice/{sl_name}", want["slice"])
    # gNB records no slice uses (left from before, or added by hand) configure nothing: a gNodeB is never configured
    # here, it connects (NG Setup) and shows as connected
    used = {g.get("name") for g in want["slice"]["site-info"]["gNodeBs"]}
    for other in nms._get("/config/v1/network-slice") or []:
        if other != sl_name:
            used |= {g.get("name") for g in ((nms._get(f"/config/v1/network-slice/{other}") or {}).get("site-info") or {})
                     .get("gNodeBs") or []}
    for g in nms._get("/config/v1/inventory/gnb") or []:
        if g.get("name") not in used:
            done.append(f"gNB record {g.get('name')} removed (no slice uses it)")
            if not dry:
                nms._write("DELETE", f"/config/v1/inventory/gnb/{g.get('name')}", None)
    return done


def backup(nms: Nms, bp: dict, path: str) -> int:
    """Everything a destroy would remove from the NMS, saved first (0600: it holds subscriber keys). -> subscribers."""
    if not nms.token:
        nms.login()
    subs = []
    for s in nms._get("/api/subscriber") or []:
        ue = s.get("ueId") or ""
        subs.append(nms._get(f"/api/subscriber/{ue}") or {"ueId": ue})
    n = bp["network"]
    names = [g["group-name"] for g in desired(bp, [])["device_groups"]]
    data = {"subscribers": subs, "device_group": nms._get(f"/config/v1/device-group/{n['device_group']}"),
            "device_groups": {x: nms._get(f"/config/v1/device-group/{x}") for x in names},
            "slice": nms._get(f"/config/v1/network-slice/{n['slice']['name']}")}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=1)
    return len(subs)


def remove(nms: Nms, bp: dict, imsis: list[str]) -> list[str]:
    """What this deploy wrote, taken out again (slice, device group, the subscribers it added)."""
    if not nms.token:
        nms.login()
    n, out = bp["network"], []
    groups = [g["group-name"] for g in desired(bp, [])["device_groups"]]
    for kind, path in (("network slice", f"/config/v1/network-slice/{n['slice']['name']}"),
                       *(("device group", f"/config/v1/device-group/{g}") for g in groups)):
        if nms._get(path) is not None:
            nms._write("DELETE", path, None)
            out.append(f"{kind} removed")
    for i in imsis:
        if nms._get(f"/api/subscriber/imsi-{i}") is not None:
            nms._write("DELETE", f"/api/subscriber/imsi-{i}", None)
            out.append(f"subscriber {i} removed")
    return out
