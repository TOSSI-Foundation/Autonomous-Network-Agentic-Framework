# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
clone.py — the configuration of a workload TossiANAF cloned from a chart-managed one (du-agent's ranscale: ocudu-du-2 is
a clone of the Helm release's ocudu-du), changed the way an engineer would: render what the CHART changes on the base
for the same values (e.g. ZeroMQ -> SDR), and make that same change on the clone, keeping the clone's own identities
(names, DU id, PCI, its radio peers). Live 2026-10-18: the operator asked to switch ocudu-du-2 to the N310; no adapter
held it, the intent fell to the Orchestration Center and failed on its first step.

Design §6.2 ("ConfigMap patch for clones"). The same checks as the chart's own release: the chart renders the values,
the NF's own --dryrun validates the clone's NEW config, the host requirements of the new config are measured, and the
Kubernetes API dry-runs the new objects. Written with `kubectl replace` on the objects as read (their resourceVersion:
a conditional write). A radio peer the chart drops for these values (a soft UE when the radio becomes real) is scaled
to 0, never deleted. The objects as they were before the write are saved, and restore puts them back.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import os
import re
import time
from typing import Mapping

from TossiANAF_core.change.adapters.helm import _NAME, KIND_PREFIX, HelmAdapter, mask
from TossiANAF_core.change.model import (
    ApplyFailed,
    ApplyResult,
    KindSchema,
    Resource,
    ResourceRef,
    Snapshot,
    VersionConflict,
    digest,
)
from TossiANAF_core.names import LABEL, TAG

CLONE_PREFIX = "HelmClone-"
CLONE_OF, MANAGED, PEERS = LABEL + "clone-of", LABEL + "managed-by", LABEL + "radio-peers"
VALUES_ANN = LABEL + "values"                    # the values the clone was last rendered from (credentials masked)
DIGEST_ANN = LABEL + "config-digest"             # its ConfigMaps' content: a config change restarts the pod
SCALED_ANN = LABEL + "scaled-by-change"          # replicas before a change stopped it (a dropped radio peer)
_NETWORKS = "k8s.v1.cni.cncf.io/networks"
_SERVER = ("resourceVersion", "uid", "creationTimestamp", "managedFields", "generation", "selfLink")


def _snap_dir() -> str:
    from TossiANAF_core.change import store
    return os.getenv("TOSSIANAF_CHANGE_SNAPSHOTS") or os.path.join(os.path.dirname(store.default_path()) or ".",
                                                                "change-snapshots")


# ---- what the chart changes, made on another object ------------------------------------------------------------
def _esc(k) -> str:
    return str(k).replace("~", "~0").replace("/", "~1")


def _unesc(s: str) -> str:
    return s.replace("~1", "/").replace("~0", "~")


def diff(a, b, path: str = "") -> list[tuple[str, str, object]]:
    """(op, pointer, value) that turn `a` into `b`: dicts key by key, same-length lists item by item, else replaced."""
    if isinstance(a, dict) and isinstance(b, dict):
        ops = [("remove", f"{path}/{_esc(k)}", None) for k in a if k not in b]
        for k, v in b.items():
            p = f"{path}/{_esc(k)}"
            ops += [("set", p, copy.deepcopy(v))] if k not in a else diff(a[k], v, p)
        return ops
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [op for i, (x, y) in enumerate(zip(a, b)) for op in diff(x, y, f"{path}/{i}")]
    return [] if a == b else [("set", path, copy.deepcopy(b))]


def apply_ops(doc, ops) -> list[str]:
    """Make the ops on `doc` in place (missing parents are created). -> the pointers that could not be made."""
    skipped = []
    for op, ptr, val in ops:
        segs = [_unesc(s) for s in ptr.split("/")[1:]]
        if not segs:
            skipped.append(ptr or "/")
            continue
        node = doc
        for s in segs[:-1]:
            if isinstance(node, list) and s.isdigit() and int(s) < len(node):
                node = node[int(s)]
            elif isinstance(node, dict):
                node = node.setdefault(s, {}) if op == "set" else node.get(s)
            else:
                node = None
            if node is None:
                break
        last = segs[-1]
        if isinstance(node, dict):
            if op == "set":
                node[last] = val
            else:
                node.pop(last, None)
        elif isinstance(node, list) and last.isdigit() and int(last) <= len(node):
            i = int(last)
            if op == "remove" and i < len(node):
                node.pop(i)
            elif op == "set":
                node[i:i + 1] = [val]
        else:
            skipped.append(ptr)
    return skipped


def sub_names(value, names: dict[str, str]):
    """Every base object's name in a value -> its clone's (whole names, longest first)."""
    from TossiANAF_core import ranscale
    if not names:
        return value
    return json.loads(ranscale._sub_names(json.dumps(value), names))


def _base_name(name: str, clone: str, base: str) -> str:
    return base + name[len(clone):] if name.startswith(clone) else name


def _clean(obj: dict) -> dict:
    o = copy.deepcopy(obj)
    o.pop("status", None)
    return o


def _no_restart(tpl: dict | None) -> dict:
    """A pod template without the restart stamp: a restart re-runs the same configuration (live 2026-10-18: a
    restart by du-agent made the rollback think someone else had changed the clone)."""
    t = copy.deepcopy(tpl or {})
    md = t.get("metadata") or {}
    ann = md.get("annotations")
    if isinstance(ann, dict):
        ann.pop("kubectl.kubernetes.io/restartedAt", None)
        if not ann:
            md.pop("annotations", None)
    if "metadata" in t and not md:
        t.pop("metadata")
    return t


def _tpl(tpl: dict) -> dict:
    """A pod template without the chart's checksum annotations (the clone has its own config digest)."""
    t = copy.deepcopy(tpl or {})
    ann = (t.get("metadata") or {}).get("annotations")
    if isinstance(ann, dict):
        t["metadata"]["annotations"] = {k: v for k, v in ann.items() if not k.startswith("checksum/")}
    return t


def change_text(text: str, cur: str, new: str, names: dict[str, str]) -> str:
    """The clone's config file with what the chart changed between `cur` and `new` (structured when YAML)."""
    import yaml
    try:
        c, a, b = yaml.safe_load(text), yaml.safe_load(cur), yaml.safe_load(new)
    except Exception:  # noqa: BLE001
        c = a = b = None
    if isinstance(c, dict) and isinstance(a, dict) and isinstance(b, dict):
        apply_ops(c, [(op, p, sub_names(v, names)) for op, p, v in diff(a, b)])
        return yaml.safe_dump(c, sort_keys=False, default_flow_style=False)
    from TossiANAF_core import ranscale
    return ranscale._sub_names(new, names)


class CloneAdapter(HelmAdapter):
    name = "clone"
    gateway_tier = "host-privileged"

    # ---- kinds: one per chart, for the clones of its workloads ----
    def kinds(self) -> Mapping[str, KindSchema]:
        return {CLONE_PREFIX + k[len(KIND_PREFIX):]: dataclasses.replace(s, kind=CLONE_PREFIX + k[len(KIND_PREFIX):])
                for k, s in HelmAdapter.kinds(self).items()}

    def _chart_of(self, kind: str) -> str:
        return kind[len(CLONE_PREFIX):] if kind.startswith(CLONE_PREFIX) else kind[len(KIND_PREFIX):]

    # ---- reading ----
    def _get(self, kind: str, name: str, ns: str) -> dict | None:
        if not (_NAME.match(name or "") and _NAME.match(ns or "")):
            return None
        rc, out = self.host.kubectl(["get", kind, name, "-n", ns, "-o", "json"], timeout=30)
        try:
            return json.loads(out) if rc == 0 else None
        except ValueError:
            return None

    def _base_ref(self, base: str, ns: str) -> ResourceRef | None:
        """The Helm release that renders the base workload (the clone's source of truth)."""
        d = self._get("deployment", base, ns)
        ann = ((d or {}).get("metadata") or {}).get("annotations") or {}
        rel, rns = ann.get("meta.helm.sh/release-name"), ann.get("meta.helm.sh/release-namespace")
        if not (rel and rns):
            return None
        meta = self._release(rns, rel)
        if meta and KIND_PREFIX + meta["chart"] in HelmAdapter.kinds(self):
            return ResourceRef(self.target, "deploy", KIND_PREFIX + meta["chart"], rel, rns)
        return None

    def resource_of(self, obj: str) -> ResourceRef | None:
        """A Deployment TossiANAF cloned (clone-of, managed-by) from a workload of a chart this adapter knows."""
        if not _NAME.match(obj or ""):
            return None
        rc, out = self.host.kubectl(["get", "deployment", "-A", "--field-selector", f"metadata.name={obj}", "-o",
                                     "json"], timeout=30)
        if rc != 0:
            return None
        for it in json.loads(out or "{}").get("items") or []:
            md = it.get("metadata") or {}
            ann = md.get("annotations") or {}
            if ann.get(CLONE_OF) and ann.get(MANAGED) and not ann.get("meta.helm.sh/release-name"):
                base = self._base_ref(ann[CLONE_OF], md.get("namespace") or "")
                if base:
                    return ResourceRef(self.target, self.name, CLONE_PREFIX + self._chart_of(base.kind), obj,
                                       md.get("namespace") or "")
        return None

    def family(self, ref: ResourceRef) -> dict | None:
        """The clone and its radio peers (each a clone too), their ConfigMaps, the base release, and the name map
        base -> clone (workloads, ConfigMaps, Services) used to rewire what the chart renders."""
        d = self._get("deployment", ref.name, ref.scope)
        ann = ((d or {}).get("metadata") or {}).get("annotations") or {}
        if not d or not ann.get(CLONE_OF):
            return None
        bref = self._base_ref(ann[CLONE_OF], ref.scope)
        if bref is None:
            return None
        from TossiANAF_core import ranscale
        members = [(ref.name, ann[CLONE_OF], d)]
        for peer in [p.strip() for p in str(ann.get(PEERS) or "").split(",") if p.strip()]:
            pd = self._get("deployment", peer, ref.scope)
            pb = (((pd or {}).get("metadata") or {}).get("annotations") or {}).get(CLONE_OF)
            if pd and pb:
                members.append((peer, pb, pd))
        names: dict[str, str] = {}
        out = []
        for name, base, dj in members:
            names[base] = name
            cms = {}
            for c in ranscale.configmaps_of(dj):
                bc = _base_name(c, name, base)
                cms[c] = {"base": bc, "obj": self._get("configmap", c, ref.scope) or {}}
                names[bc] = c
            out.append({"name": name, "base": base, "deploy": dj, "cms": cms})
        rc, sv = self.host.kubectl(["get", "service", "-n", ref.scope, "-o", "json"], timeout=30)
        bases = {b: n for n, b, _ in members}
        for s in (json.loads(sv or "{}").get("items") or []) if rc == 0 else []:
            sa = (s.get("metadata") or {}).get("annotations") or {}
            if sa.get(CLONE_OF) in bases:
                names[_base_name(s["metadata"]["name"], bases[sa[CLONE_OF]], sa[CLONE_OF])] = s["metadata"]["name"]
        return {"members": out, "base_ref": bref, "names": names}

    @staticmethod
    def version_of(fam: dict) -> str:
        """Content, not resourceVersion: a pod restarting does not move it; a spec or config change does."""
        rows = [[m["name"], (m["deploy"].get("spec") or {}).get("replicas"),
                 _no_restart((m["deploy"].get("spec") or {}).get("template")),
                 ((m["deploy"].get("metadata") or {}).get("annotations") or {}).get(VALUES_ANN),
                 {c: (i["obj"].get("data") or {}) for c, i in m["cms"].items()}] for m in fam["members"]]
        return digest(rows)[:16]

    def read(self, ref: ResourceRef) -> Resource | None:
        fam = self.family(ref)
        if fam is None:
            return None
        bref = fam["base_ref"]
        cat = self.catalog(self._chart_of(bref.kind)) or {}
        ann = (fam["members"][0]["deploy"].get("metadata") or {}).get("annotations") or {}
        try:
            spec = json.loads(ann[VALUES_ANN]) if ann.get(VALUES_ANN) else None
        except ValueError:
            spec = None
        if not isinstance(spec, dict):           # never changed by TossiANAF: it was cloned from the release's values
            spec = mask(self._raw_values(bref.scope, bref.name), list(cat.get("secrets") or []))
        return Resource(ref=ref, spec=spec, version=self.version_of(fam), owner=f"{TAG}:{ann.get(MANAGED)}",
                        status={"clone_of": ann.get(CLONE_OF), "release": f"{bref.scope}/{bref.name}"})

    def list(self, kind: str, scope: str = "") -> list[Resource]:
        args = ["get", "deployment", "-o", "json"] + (["-n", scope] if scope else ["-A"])
        rc, out = self.host.kubectl(args, timeout=30)
        res = []
        for it in (json.loads(out or "{}").get("items") or []) if rc == 0 else []:
            md = it.get("metadata") or {}
            if ((md.get("annotations") or {}).get(CLONE_OF)):
                ref = self.resource_of(md.get("name") or "")
                if ref and ref.kind == kind:
                    x = self.read(ref)
                    if x:
                        res.append(x)
        return res

    # ---- rendering: the chart's change, made on the clone ----
    def render(self, ref: ResourceRef, desired: dict) -> dict:
        if not ref.kind.startswith(CLONE_PREFIX):
            return HelmAdapter.render(self, ref, desired)
        empty = {"ok": False, "workloads": {}, "configs": {}, "removed": [], "objects": [], "notes": []}
        fam = self.family(ref)
        if fam is None:
            return {**empty, "error": f"{ref.name} is not (any more) a clone of a chart-managed workload"}
        bref, names = fam["base_ref"], fam["names"]
        cur = self.read(ref)
        b_cur = HelmAdapter.render(self, bref, cur.spec if cur else desired)
        b_new = HelmAdapter.render(self, bref, desired)
        if not (b_cur.get("ok") and b_new.get("ok")):
            return {**empty, "error": b_new.get("error") or b_cur.get("error") or "the chart did not render"}
        res = {**empty, "ok": True, "error": ""}
        for m in fam["members"]:
            bw, name = m["base"], m["name"]
            cw, nw = b_cur["workloads"].get(bw), b_new["workloads"].get(bw)
            dj = _clean(m["deploy"])
            dann = dj.setdefault("metadata", {}).setdefault("annotations", {})
            if name == ref.name:
                dann[VALUES_ANN] = json.dumps(desired, sort_keys=True)
            if cw and not nw:                    # the chart drops its base for these values: the clone stops
                if (dj.get("spec") or {}).get("replicas", 1):
                    dann[SCALED_ANN] = str(dj["spec"].get("replicas", 1))
                dj["spec"]["replicas"] = 0
                res["removed"].append(name)
                res["objects"].append(dj)
                res["notes"].append(f"{name} stops (replicas 0): the chart drops {bw} for these values")
                continue
            if nw and not cw and dann.get(SCALED_ANN) and not (dj.get("spec") or {}).get("replicas"):
                # the chart brings it back (e.g. the soft UE when the radio is ZeroMQ again): the clone's counterpart
                # that a change stopped starts again as it was (live 2026-10-18: N310 -> zmq left UE-2 at 0)
                dj["spec"]["replicas"] = int(dann.pop(SCALED_ANN) or 1)
                res["objects"].append(dj)
                res["notes"].append(f"{name} starts again ({dj['spec']['replicas']} replica(s)): "
                                    f"the chart renders {bw}")
                tpl = (dj.get("spec") or {}).get("template") or {}
                ts = tpl.get("spec") or {}
                cont = (ts.get("containers") or [{}])[0]
                res["workloads"][name] = {
                    "kind": "Deployment", "image": cont.get("image"), "container": cont,
                    "pod": {"hostNetwork": bool(ts.get("hostNetwork")),
                            "networks": ((tpl.get("metadata") or {}).get("annotations") or {}).get(_NETWORKS, "")},
                    "replicas": dj["spec"]["replicas"], "configmaps": list(m["cms"]),
                    "digest": digest({"tpl": _tpl(tpl), "replicas": dj["spec"]["replicas"]}), "template": tpl,
                    "labels": dict((dj.get("metadata") or {}).get("labels") or {})}
                continue
            if not (cw and nw):
                if nw and not cw:
                    res["notes"].append(f"the chart adds {bw} for these values; the clone gets no counterpart")
                continue
            if dann.get(SCALED_ANN) and not dj["spec"].get("replicas"):   # back, when the chart renders it again
                dj["spec"]["replicas"] = int(dann.pop(SCALED_ANN) or 1)
            tpl = dj.setdefault("spec", {}).setdefault("template", {})
            ops = [(op, p, sub_names(v, names)) for op, p, v in diff(_tpl(cw["template"]), _tpl(nw["template"]))]
            skipped = apply_ops(tpl, ops)
            res["notes"] += [f"{name}: could not make {p} as the chart does" for p in skipped]
            data: dict[str, dict] = {}
            for c, info in m["cms"].items():
                cm = _clean(info["obj"])
                for key, text in list((cm.get("data") or {}).items()):
                    src = f"{info['base']}/{key}"
                    bc, bn = b_cur["configs"].get(src), b_new["configs"].get(src)
                    if bc is not None and bn is not None and bc != bn:
                        cm["data"][key] = change_text(text, bc, bn, names)
                    res["configs"][f"{c}/{key}"] = cm["data"][key]
                data[c] = cm.get("data") or {}
                if cm:
                    res["objects"].append(cm)
            tpl.setdefault("metadata", {}).setdefault("annotations", {})[DIGEST_ANN] = digest(data)[:16]
            res["objects"].append(dj)
            ts = tpl.get("spec") or {}
            cont = (ts.get("containers") or [{}])[0]
            res["workloads"][name] = {
                "kind": "Deployment", "image": cont.get("image"), "container": cont,
                "pod": {"hostNetwork": bool(ts.get("hostNetwork")),
                        "networks": ((tpl.get("metadata") or {}).get("annotations") or {}).get(_NETWORKS, "")},
                "replicas": dj["spec"].get("replicas", 1), "configmaps": list(m["cms"]),
                "digest": digest({"tpl": _tpl(tpl), "cm": data}), "template": tpl,
                "labels": dict((dj.get("metadata") or {}).get("labels") or {})}
        return res

    def validate_system(self, desired, current) -> list[dict]:
        import yaml
        errs = HelmAdapter.validate_system(self, desired, current)
        for key, res in desired.items():
            ref = ResourceRef.parse(key)
            if res is None or not ref.kind.startswith(CLONE_PREFIX):
                continue
            r = self.render(ref, res.spec)
            if not r.get("ok") or not r["objects"]:
                continue
            rc, out = self.host.kubectl(["replace", "--dry-run=server", "-f", "-"],
                                        stdin=yaml.safe_dump_all(r["objects"]), timeout=60)
            if rc != 0:
                errs.append({"ref": key, "message": f"the Kubernetes API refuses the clone's new objects: "
                                                    f"{out.strip()[-300:]}", "source": "system"})
        return errs

    def validator_name(self) -> str:
        return ("chart render of the base + the same change made on the clone, the NF's own --dryrun on the clone's "
                "new config, and the Kubernetes API's server dry-run")

    def impact(self, change, desired, current):
        imp = HelmAdapter.impact(self, change, desired, current)
        r = self.render(change.ref, desired.spec) if desired is not None else {}
        gone = set(r.get("removed") or [])                  # said once, as what happens: it stops (replicas 0)
        imp.notes = [n for n in imp.notes if not any(n.startswith(f"{w} is removed") for w in gone)] + \
            list(r.get("notes") or [])
        return imp

    # ---- writing ----
    def _write(self, ref: ResourceRef, spec, live, expect_version: str) -> ApplyResult:
        import yaml
        if spec is None or live is None:
            return ApplyResult(ok=False, detail="creating or deleting a clone is the RAN layers agent's (scale the RAN)")
        fam = self.family(ref)
        if fam is None or self.version_of(fam) != expect_version:
            raise VersionConflict(f"{ref.short()} moved since it was planned", ref=ref.key())
        r = self.render(ref, spec)
        if not r.get("ok"):
            raise ApplyFailed(ref, r.get("error") or "no render", transient=False)
        rc, out = self.host.kubectl(["replace", "-f", "-"], stdin=yaml.safe_dump_all(r["objects"]), timeout=120)
        if rc != 0:
            if re.search(r"has been modified|conflict", out, re.I):
                raise VersionConflict(f"{ref.short()} was changed while it was written: {out[-200:]}", ref=ref.key())
            raise ApplyFailed(ref, f"kubectl replace: {out[-400:]}", transient=False)
        after = self.family(ref)
        restarts, removed, _, _ = self._changed_workloads(ref, spec, live)
        return ApplyResult(ok=True, new_version=self.version_of(after) if after else "", restarted=restarts,
                           detail=f"{len(r['objects'])} objects replaced" + (f"; stopped {', '.join(removed)}"
                                                                              if removed else ""))

    def snapshot(self, ref: ResourceRef) -> Snapshot:
        live = self.guard_read(lambda: self.read(ref))
        fam = self.family(ref)
        if live is not None and fam is not None:
            objs = [_clean(m["deploy"]) for m in fam["members"]] + [_clean(i["obj"]) for m in fam["members"]
                                                                     for i in m["cms"].values() if i["obj"]]
            os.makedirs(_snap_dir(), exist_ok=True)
            with open(self._snap_path(ref, live.version), "w") as fh:
                json.dump({"ref": ref.key(), "objects": objs, "at": time.time()}, fh)
        return Snapshot(ref=ref, existed=live is not None, version=live.version if live else "",
                        spec=copy.deepcopy(live.spec) if live else None, taken_at=time.time())

    def _snap_path(self, ref: ResourceRef, version: str) -> str:
        return os.path.join(_snap_dir(), f"{hashlib.sha256(ref.key().encode()).hexdigest()[:16]}-{version}.json")

    def restore(self, snap: Snapshot, expect_version: str | None, idem_key: str) -> ApplyResult:
        """The objects as they were before the change, replaced back (pods restarted on them)."""
        import yaml
        ref = snap.ref
        fam = self.family(ref)
        if fam is None:
            raise ApplyFailed(ref, "the clone is gone: nothing to put back", transient=False)
        now = self.version_of(fam)
        if now == snap.version:
            return ApplyResult(ok=True, new_version=now, noop=True, detail="already as before")
        if expect_version is not None and now != expect_version:
            raise VersionConflict(f"{ref.short()} was changed by someone else after this change: not put back over "
                                  f"it", ref=ref.key())
        try:
            with open(self._snap_path(ref, snap.version)) as fh:
                objs = json.load(fh)["objects"]
        except (OSError, ValueError, KeyError) as e:
            raise ApplyFailed(ref, f"the objects saved before the change are gone ({e})", transient=False) from e
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for o in objs:
            for k in _SERVER:
                (o.get("metadata") or {}).pop(k, None)
            if o.get("kind") == "Deployment":       # the restored ConfigMap is read only at start: restart on it
                t = o.setdefault("spec", {}).setdefault("template", {}).setdefault("metadata", {})
                t.setdefault("annotations", {})["kubectl.kubernetes.io/restartedAt"] = stamp
        rc, out = self.host.kubectl(["replace", "-f", "-"], stdin=yaml.safe_dump_all(objs), timeout=120)
        if rc != 0:
            raise ApplyFailed(ref, f"kubectl replace (restore): {out[-400:]}", transient=False)
        after = self.family(ref)
        return ApplyResult(ok=True, new_version=self.version_of(after) if after else "",
                           detail=f"{len(objs)} objects put back as they were before the change")

    def observe(self, ref: ResourceRef) -> dict:
        d = self._get("deployment", ref.name, ref.scope) or {}
        st = d.get("status") or {}
        return {"replicas": st.get("replicas"), "ready": st.get("readyReplicas"),
                "generation": (d.get("metadata") or {}).get("generation")}
