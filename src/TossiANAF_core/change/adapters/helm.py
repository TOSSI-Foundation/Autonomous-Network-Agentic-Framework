# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
helm.py — the `deploy` adapter: any Helm release whose chart carries a `<tag>.yaml` (names.TAG) (design §6.3).

Kind `HelmRelease-<chart>`; the spec is the release's user-supplied values. Everything chart-specific is DATA in the
chart's <tag>.yaml (which values may change, which are credentials, what they mean, which rendered config files the
NF's own validator checks, which facts prove a restarted workload works, how an operator profile maps into the values);
nothing here names an NF, a radio or a vendor.

  read      `helm get values` (credentials masked: they never leave Helm), version = the release revision
  validate  the chart renders with the change (its own required/fail checks run), then every rendered config file it
            declares is checked by the NF's own validator (`<binary> ... --dryrun`) in a short-lived pod of the NF's own
            image, deleted afterwards
  preconditions  host requirements of the RENDERED new config (hostspec: radio reachable, PTP, VFs, hugepages, CPU
            isolation ...), measured from the workload's running pod; unmeasurable blocks
  impact    workloads whose pod template or mounted config changes restart; workloads that disappear are named
  apply     `helm upgrade --reuse-values -f -` with only what changed, after re-reading the revision
  restore   `helm rollback <release> <revision before>` — exact, credentials included
Runs on the executor with host access (infra-agent), through node_tools.node_exec.
"""
from __future__ import annotations

import copy
import json
import os
import re
import shlex
import time
from typing import Mapping

from TossiANAF_core.change import resolve
from TossiANAF_core.change.adapters.base import BaseAdapter, same
from TossiANAF_core.change.model import (
    JSON,
    ApplyFailed,
    ApplyResult,
    Change,
    Expectation,
    Impact,
    KindSchema,
    PolicyClass,
    Precondition,
    Resource,
    ResourceRef,
    Snapshot,
    VersionConflict,
    digest,
)
from TossiANAF_core.names import LABEL, TAG

# the host's kubectl / helm, found on the host when the command runs (node_tools.KUBECTL_SH); an operator may pin them
KUBECTL = os.getenv("TOSSIANAF_HOST_KUBECTL", "")
HELM = os.getenv("TOSSIANAF_HOST_HELM", "")
VALIDATE_NS = os.getenv("TOSSIANAF_VALIDATE_NS", "")              # "" = the release's own namespace
VALIDATE_TIMEOUT_S = int(os.getenv("TOSSIANAF_VALIDATE_TIMEOUT_S", "120"))
_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
_CRED = re.compile(r"^(k|ki|opc|op|key|password|passwd|secret|token|apikey|api_key|private_key)$", re.I)
KIND_PREFIX = "HelmRelease-"


def presets_from_env() -> dict[str, str]:
    """TOSSIANAF_PRESETS=<chart>=<folder>[,...]: the site's validated configurations for a chart (one YAML file each)."""
    out = {}
    for item in os.getenv("TOSSIANAF_PRESETS", "").split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip() and v.strip():
                out[k.strip()] = v.strip()
    return out


def site_presets(host=None) -> dict[str, list[dict]]:
    """Every chart's presets at this site: {chart: [preset]}."""
    ad = HelmAdapter("local/any", host=host)
    return {c: ad.presets(ResourceRef("local/any", "deploy", KIND_PREFIX + c, "presets", ""))
            for c in presets_from_env()}


def charts_from_env() -> dict[str, str]:
    """TOSSIANAF_CHARTS="<chart>=<dir on the host>,...": the charts this site deploys from (site knob)."""
    out = {}
    for item in os.getenv("TOSSIANAF_CHARTS", "").split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip() and v.strip():
                out[k.strip()] = v.strip()
    return out


# charts that describe themselves (a <tag>.yaml catalog next to Chart.yaml) are FOUND on the host — a site's charts
# work without a setting naming their folders (live 2026-10-28: three's executor had no TOSSIANAF_CHARTS after the
# reinstall, so "point the CU at the AMF" was "no adapter here holds the configuration of ocudu-cu")
CHART_ROOTS = os.getenv("TOSSIANAF_CHART_ROOTS", "/home /opt /srv /root")
_FOUND: dict = {"t": 0.0, "charts": {}}


def discovered_charts(host=None) -> dict[str, str]:
    """{chart: folder} for every chart catalog on the host ('chart:' in <tag>.yaml / <legacy>.yaml), backups skipped;
    remembered 10 min."""
    if os.getenv("TOSSIANAF_DISCOVER_CHARTS", "on") == "off":
        return {}
    if time.time() - _FOUND["t"] < 600:
        return dict(_FOUND["charts"])
    script = (f"for f in $(find {CHART_ROOTS} -maxdepth 12 -name {TAG}.yaml "
              "-not -path '*/backups/*' -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/.venv/*' 2>/dev/null | head -40); do "
              "[ -f \"$(dirname $f)/Chart.yaml\" ] || continue; "
              "c=$(sed -n 's/^chart: *//p' \"$f\" | head -1 | tr -d ' '); [ -n \"$c\" ] && echo \"$c=$(dirname $f)\"; done")
    found: dict[str, str] = {}
    try:
        rc, out = (host or Host()).run(["sh", "-c", script], timeout=40)
        for ln in out.splitlines() if rc == 0 else []:
            c, _, d = ln.partition("=")
            if c and d.startswith("/") and _NAME.match(c):
                found.setdefault(c, d)
    except Exception:  # noqa: BLE001 — nothing found is no worse than no setting
        found = {}
    # nothing found is looked for again within a minute (a server still starting, SSH not up yet), found charts in 10
    _FOUND.update(t=time.time() - (0 if found else 540), charts=found)
    return dict(found)


class Host:
    """Commands on the host, built from validated values as argument lists (no shell interpolation of data)."""

    def run(self, args: list[str], timeout: int = 60, stdin: str | None = None) -> tuple[int, str]:
        from TossiANAF_core import node_tools
        # a bare kubectl / helm is the host's own, found when the command runs (a fixed fragment of ours, never data;
        # every argument after it stays quoted)
        found = {"kubectl": node_tools.KUBECTL_SH, "helm": node_tools.HELM_SH}.get(args[0]) if args else None
        # 2>&1: helm and kubectl say WHY on stderr (live 2026-10-18: "ue.enabled needs du.ru.mode=zmq" was lost, the
        # planner was told "the chart refuses these values:" with nothing after it and guessed blindly 6 times)
        cmd = (f"{found} " + " ".join(shlex.quote(a) for a in args[1:]) if found
               else " ".join(shlex.quote(a) for a in args)) + ' 2>&1; echo "@@RC=$?"'
        out = node_tools.node_exec(cmd, timeout=timeout, stdin=stdin)
        m = re.search(r"@@RC=(\d+)\s*$", out)
        if m is None:
            if "[node-exec-error]" in out and "timed out" in out.lower():
                raise TimeoutError(out[-300:])
            return 255, out
        return int(m.group(1)), out[:m.start()].rstrip()

    def kubectl(self, args: list[str], **kw) -> tuple[int, str]:
        return self.run([*(shlex.split(KUBECTL) if KUBECTL else ["kubectl"]), *args], **kw)

    def helm(self, args: list[str], **kw) -> tuple[int, str]:
        return self.run([*(shlex.split(HELM) if HELM else ["helm"]), *args], **kw)


def _glob(doc, ptr: str) -> list:
    """Values at a JSON pointer whose segments may be '*' (every list item / dict value)."""
    nodes = [doc]
    for seg in [x for x in ptr.split("/")[1:]] if ptr else []:
        nxt = []
        for n in nodes:
            if seg == "*":
                nxt += list(n.values()) if isinstance(n, dict) else list(n) if isinstance(n, list) else []
            elif isinstance(n, dict) and seg in n:
                nxt.append(n[seg])
            elif isinstance(n, list) and seg.isdigit() and int(seg) < len(n):
                nxt.append(n[int(seg)])
        nodes = nxt
    return nodes if ptr else []


def _set(doc: dict, ptr: str, value) -> None:
    segs = resolve.parse_pointer(ptr)
    cur = doc
    for s in segs[:-1]:
        nxt = cur.get(s)
        if not isinstance(nxt, dict):
            nxt = cur[s] = {}
        cur = nxt
    if value is None:
        cur.pop(segs[-1], None)
    else:
        cur[segs[-1]] = value


def mask(values: dict, secrets: list[str]) -> dict:
    """Credentials replaced by a marker: the catalog's secret pointers, and any key that is named like one."""
    out = copy.deepcopy(values)
    for ptr in secrets:
        if resolve.get(out, ptr, None) is not None:
            _set(out, ptr, "<secret>")

    def walk(node):
        if isinstance(node, dict):
            for k in list(node):
                if _CRED.match(str(k)) and isinstance(node[k], (str, int)) and node[k] not in ("", "<secret>"):
                    node[k] = "<secret>"
                else:
                    walk(node[k])
        elif isinstance(node, list):
            for x in node:
                walk(x)
    walk(out)
    return out


def delta(before: dict, after: dict) -> dict:
    """The values to pass with --reuse-values: only what changed (a removed key is null)."""
    out: dict = {}
    for k in sorted(set(before) | set(after)):
        if k not in after:
            out[k] = None
        elif k not in before:
            out[k] = copy.deepcopy(after[k])
        elif isinstance(before[k], dict) and isinstance(after[k], dict):
            sub = delta(before[k], after[k])
            if sub:
                out[k] = sub
        elif before[k] != after[k]:
            out[k] = copy.deepcopy(after[k])
    return out


def _no_nulls(d):
    """A null value in Helm values means 'no such key' (it deletes a chart default). With --reuse-values Helm keeps
    the nulls of earlier upgrades and `get values --all` prints them (live 2026-10-21: du.ru.sdr / du.ru.zmq null
    from the zmq->ofh switch made the next change's read-back differ from its plan, and it was rolled back)."""
    if isinstance(d, dict):
        return {k: _no_nulls(v) for k, v in d.items() if v is not None}
    if isinstance(d, list):
        return [_no_nulls(x) for x in d]
    return d


def merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _secret_paths(d: dict, prefix: str = "") -> list[str]:
    out = []
    for k, v in d.items():
        p = f"{prefix}/{k}"
        if v == "<secret>":
            out.append(p)
        elif isinstance(v, dict):
            out += _secret_paths(v, p)
    return out


class HelmAdapter(BaseAdapter):
    name = "deploy"
    gateway_tier = "host-privileged"   # helm and kubectl run on the host

    def __init__(self, target: str, host: Host | None = None, charts: Mapping[str, str] | None = None,
                 server=None):
        super().__init__(target)
        self.host = host or Host()
        self.server = server                       # the `host` adapter of this target (None: made when needed)
        self.host_run = None                       # run(cmd) on the server for the fronthaul look (None: node_exec)
        self._given_charts = dict(charts) if charts is not None else None
        self._catalogs: dict[str, dict | None] = {}
        self._renders: dict[str, dict] = {}
        self.notes: list[str] = []                 # what the last preset resolution measured (for the plan's notes)
        self._radio: dict[str, dict[str, bool]] = {}   # desired digest -> workload -> radio reachable (preconditions)

    @property
    def charts(self) -> dict[str, str]:
        """The charts of this host: as given, else found now (cached) + the site setting — never fixed at start (live
        2026-10-28: the adapter made when the agent started kept an empty list for hours)."""
        if self._given_charts is not None:
            return self._given_charts
        return {**discovered_charts(self.host), **charts_from_env()}

    # ---- the charts' own descriptions ----
    def catalog(self, chart: str) -> dict | None:
        if chart not in self._catalogs:
            d = self.charts.get(chart)
            cat = None
            if d:
                for name in (TAG,):
                    rc, out = self.host.run(["cat", f"{d.rstrip('/')}/{name}.yaml"], timeout=15)
                    if rc == 0:
                        break
                if rc == 0:
                    import yaml
                    try:
                        cat = yaml.safe_load(out)
                    except Exception:  # noqa: BLE001
                        cat = None
            self._catalogs[chart] = cat if isinstance(cat, dict) else None
        return self._catalogs[chart]

    def kinds(self) -> Mapping[str, KindSchema]:
        """One kind per chart of this target's stack that describes itself (<tag>.yaml)."""
        out = {}
        stack = self.target.split("/", 1)[1]
        for chart in self.charts:
            cat = self.catalog(chart)
            if not cat or str(cat.get("stack") or "") != stack:
                continue
            out[KIND_PREFIX + chart] = KindSchema(
                kind=KIND_PREFIX + chart, version=digest(cat)[:12], json_schema={"type": "object"}, identity=[],
                writable=list(cat.get("writable") or []), secret=list(cat.get("secrets") or []),
                restart_on=list(cat.get("writable") or []), docs=dict(cat.get("docs") or {}),
                policy={"create": PolicyClass.IRREVERSIBLE, "delete": PolicyClass.IRREVERSIBLE})
        return out

    def _chart_of(self, kind: str) -> str:
        return kind[len(KIND_PREFIX):]

    def resource_of(self, obj: str) -> ResourceRef | None:
        """The resource that holds the configuration of a live object named in an intent (planner, §8)."""
        return self.release_of_workload(obj)

    def identity(self, ref: ResourceRef) -> list[str]:
        """Value paths that ARE the object's identity (never changed as a side effect: e.g. a DU's PCI)."""
        return list((self.catalog(self._chart_of(ref.kind)) or {}).get("identity") or [])

    def presets(self, ref: ResourceRef) -> list[dict]:
        """The site's validated configurations for this chart: [{name, description, replace, values}] (operator
        2026-10-18: "my config should have 2-3 configs already there ... a user just needs to switch between them")."""
        import yaml
        d = presets_from_env().get(self._chart_of(ref.kind))
        if not d:
            return []
        rc, out = self.host.run(["sh", "-c", f"for f in {shlex.quote(d.rstrip('/'))}/*.yaml; do "
                                              f"[ -f \"$f\" ] && echo \"@@FILE $f\" && cat \"$f\"; done"], timeout=20)
        if rc != 0:
            return []
        res = []
        for chunk in out.split("@@FILE ")[1:]:
            path, _, body = chunk.partition("\n")
            try:
                p = yaml.safe_load(body) or {}
            except Exception:  # noqa: BLE001
                continue
            if isinstance(p, dict) and p.get("name") and isinstance(p.get("values"), dict):
                res.append({"name": str(p["name"]), "description": str(p.get("description") or ""),
                            "replace": [str(x) for x in p.get("replace") or []], "values": p["values"],
                            "source": path.strip()})
        return res

    def preset_patches(self, ref: ResourceRef, preset: dict, current: dict) -> list:
        """A preset as patches on the release's values: the subtrees it REPLACES whole (e.g. /du/ru: the old radio
        section goes), every other value it sets leaf by leaf (what it does not name stays)."""
        from TossiANAF_core.change.model import PatchOp
        self.notes = []
        vals, out = self.place_fronthaul(ref, preset.get("values") or {}), []
        replace = [p.rstrip("/") for p in preset.get("replace") or []]

        def put(ptr: str, v):
            parent = ptr.rsplit("/", 1)[0]
            if parent and resolve.get(current, parent, None) is None:     # create the parent with the value in it
                put(parent, {ptr.rsplit("/", 1)[1]: v})
                return
            out.append(PatchOp("replace" if resolve.get(current, ptr, None) is not None else "add", ptr, v))

        def walk(node, ptr):             # a section the release does not have yet is added whole, never field by field
            if ptr in replace or not isinstance(node, dict) or not node or \
                    not isinstance(resolve.get(current, ptr, None), dict):
                put(ptr, node)
                return
            for k, v in node.items():
                walk(v, f"{ptr}/{k}")
        for k, v in vals.items():
            walk(v, f"/{k}")
        for r in replace:                                # a replaced subtree the preset leaves out is removed
            if resolve.get(vals, r, None) is None and resolve.get(current, r, None) is not None:
                out.append(PatchOp("remove", r, None))
        return out

    def place_fronthaul(self, ref: ResourceRef, values: dict, run=None) -> dict:
        """A preset's SR-IOV recipe (the chart's `fronthaul.sriov` value: the operator's VF MACs, VLAN, driver) placed on
        the port the radio unit is MEASURED on (fronthaul.locate), and "{vf<k>}" in the preset's values replaced by
        that port's VF k PCI address. pf 'auto' (or '') is measured; a named pf is used as named. What was measured
        goes to self.notes. ValueError when no port can be named."""
        from TossiANAF_core import fronthaul
        fh = (self.catalog(self._chart_of(ref.kind)) or {}).get("fronthaul") or {}
        sptr = fh.get("sriov")
        sr = resolve.get(values, sptr, None) if sptr else None
        if not isinstance(sr, dict):
            return values
        vals = copy.deepcopy(values)
        sr = resolve.get(vals, sptr)
        if run is None:
            from TossiANAF_core import node_tools
            run = self.host_run or (lambda c: node_tools.node_exec(c, timeout=90))       # noqa: E731
        pf = str(sr.get("pf") or "auto")
        ru = [m for m in _glob(vals, str(fh.get("ru_macs") or "")) if isinstance(m, str)]
        if pf == "auto":
            loc = fronthaul.locate(run, ru, hint=str(sr.get("hint") or ""))
            if not loc["pf"]:
                raise ValueError("no fronthaul port for the radio unit: " + fronthaul.connected_text(loc)
                                 + (f" — {loc['how']}" if loc.get("how") else "")
                                 + "; name the port in the preset (sriov.pf or sriov.hint)")
            self.notes.append(f"fronthaul port {loc['pf']}: {loc['how']}")
            self.notes.append(fronthaul.connected_text(loc, str(sr.get("radio") or "the radio unit")))
        else:
            pfs, _ = fronthaul.ports(run)
            loc = next(({**x, "pf": x["if"]} for x in pfs if x["if"] == pf), None)
            if loc is None:
                raise ValueError(f"{pf} (named in the preset) is not an SR-IOV port on this server")
            self.notes.append(f"fronthaul port {pf}: named in the preset")
        if loc.get("offset") is None or loc.get("stride") is None:
            raise ValueError(f"{loc['pf']}: its SR-IOV offset / stride cannot be read, so its VF addresses are unknown")
        sr["pf"] = loc["pf"]
        n = len(sr.get("vfs") or [])
        pcis = [fronthaul.vf_pci(loc["pci"], loc["offset"], loc["stride"], k) for k in range(n)]
        self.notes.append(f"{loc['pf']} VFs: {', '.join(pcis)} ({n} from the preset's recipe)")

        def sub(o):
            if isinstance(o, str):
                def one(m):
                    k = int(m.group(1))
                    if k >= n:
                        raise ValueError(f"the preset names {{vf{k}}} but its recipe has {n} VF(s)")
                    return pcis[k]
                return re.sub(r"\{vf(\d+)\}", one, o)
            if isinstance(o, dict):
                return {k: sub(v) for k, v in o.items()}
            if isinstance(o, list):
                return [sub(v) for v in o]
            return o
        return sub(vals)

    def profile_patches(self, ref: ResourceRef, profile: dict) -> list:
        """An operator profile (OCUDU sections) as patches on this chart's values, by the chart's profile_map. Data
        only: a section the chart does not map is reported, never guessed."""
        from TossiANAF_core.change.model import PatchOp
        cat = self.catalog(self._chart_of(ref.kind)) or {}
        pm = cat.get("profile_map") or {}
        out, unmapped = [], []
        for sec, body in (profile.get("sections") or {}).items():
            m = pm.get(sec)
            if not m:
                unmapped.append(sec)
                continue
            if isinstance(body, dict) and m.get("exclude"):
                body = {k: v for k, v in body.items() if k not in set(m["exclude"])}
            if isinstance(body, dict) and m.get("keys"):
                val = {m["keys"][k]: v for k, v in body.items() if k in m["keys"]}
                rest = {k: v for k, v in body.items() if k not in m["keys"]}
                if rest:
                    val[m.get("rest", "extra")] = rest
            else:
                val = body
            out.append(PatchOp("add", m["to"], val))
            for ptr, v in (m.get("set") or {}).items():
                out.append(PatchOp("add", ptr, v))
        return out, unmapped

    # ---- reading ----
    def _release(self, ns: str, rel: str) -> dict | None:
        if not (_NAME.match(ns) and _NAME.match(rel)):
            raise ValueError(f"not a valid namespace/release: {ns}/{rel}")
        rc, out = self.host.helm(["list", "-n", ns, "--filter", f"^{re.escape(rel)}$", "-o", "json"], timeout=30)
        if rc != 0:
            raise ConnectionError(f"helm list: {out[-300:]}")
        rows = [r for r in json.loads(out or "[]") if r.get("name") == rel]
        if not rows:
            return None
        r = rows[0]
        return {"revision": str(r.get("revision")), "chart": re.sub(r"-\d[\w.+-]*$", "", str(r.get("chart") or "")),
                "status": r.get("status"), "app_version": r.get("app_version")}

    def _raw_values(self, ns: str, rel: str) -> dict:
        """The release's effective values (chart defaults + what was set) WITH credentials: only ever used inside the
        adapter. Effective, so every value the chart has can be planned; an upgrade still sends only what changed."""
        rc, out = self.host.helm(["get", "values", rel, "-n", ns, "--all", "-o", "json"], timeout=30)
        if rc != 0:
            raise ConnectionError(f"helm get values: {out[-300:]}")
        v = json.loads(out or "null")
        return _no_nulls(v) if isinstance(v, dict) else {}

    def read(self, ref: ResourceRef) -> Resource | None:
        meta = self._release(ref.scope, ref.name)
        if meta is None or KIND_PREFIX + meta["chart"] != ref.kind:
            return None
        cat = self.catalog(meta["chart"]) or {}
        spec = mask(self._raw_values(ref.scope, ref.name), list(cat.get("secrets") or []))
        return Resource(ref=ref, spec=spec, version=meta["revision"], owner=f"helm:{ref.name}",
                        status={k: meta[k] for k in ("status", "app_version")})

    def list(self, kind: str, scope: str = "") -> list[Resource]:
        args = ["list", "-o", "json"] + (["-n", scope] if scope else ["-A"])
        rc, out = self.host.helm(args, timeout=30)
        if rc != 0:
            return []
        chart = self._chart_of(kind)
        res = []
        for r in json.loads(out or "[]"):
            if re.sub(r"-\d[\w.+-]*$", "", str(r.get("chart") or "")) == chart:
                ref = ResourceRef(self.target, self.name, kind, r["name"], r.get("namespace") or scope)
                x = self.read(ref)
                if x:
                    res.append(x)
        return res

    def release_of_workload(self, workload: str, namespaces: list[str] | None = None) -> ResourceRef | None:
        """The release (if any) that owns a Deployment / StatefulSet of this name: how a live object named in an
        intent ("ocudu-du") becomes a resource TossiANAF can change."""
        if not _NAME.match(workload):
            return None
        for kind in ("deployment", "statefulset"):
            rc, out = self.host.kubectl(["get", kind, "-A", "--field-selector", f"metadata.name={workload}", "-o",
                                         "json"], timeout=30)
            if rc != 0:
                continue
            for it in json.loads(out or "{}").get("items") or []:
                md = it.get("metadata") or {}
                ann = md.get("annotations") or {}
                rel, ns = ann.get("meta.helm.sh/release-name"), ann.get("meta.helm.sh/release-namespace")
                if rel and ns and (not namespaces or ns in namespaces):
                    meta = self._release(ns, rel)
                    if meta and KIND_PREFIX + meta["chart"] in self.kinds():
                        return ResourceRef(self.target, self.name, KIND_PREFIX + meta["chart"], rel, ns)
        return None

    def summary(self, kinds) -> JSON:
        out = {}
        for k in kinds:
            cat = self.catalog(self._chart_of(k)) or {}
            rows = []
            for r in self.list(k):
                rows.append({"release": r.ref.name, "namespace": r.ref.scope, "revision": r.version,
                             "values": {w: resolve.get(r.spec, w, None) for w in cat.get("writable") or []}})
            out[k] = rows
        return {"target": self.target, "adapter": self.name, "resources": out}

    # ---- rendering and the NF's own validation ----
    def _full_values(self, ref: ResourceRef, desired: dict) -> dict:
        """Live values with credentials + the change (never touching a credential: the desired spec carries masks)."""
        raw = self._raw_values(ref.scope, ref.name)
        cur = mask(raw, list((self.catalog(self._chart_of(ref.kind)) or {}).get("secrets") or []))
        return merge(raw, _strip_masks(delta(cur, desired)))   # a masked credential stays as it is in Helm

    def render(self, ref: ResourceRef, desired: dict) -> dict:
        key = f"{ref.key()}#{digest(desired)}"
        if key in self._renders:
            return self._renders[key]
        import yaml
        chart_dir = self.charts.get(self._chart_of(ref.kind))
        values = self._full_values(ref, desired)
        rc, out = self.host.helm(["template", ref.name, chart_dir, "-n", ref.scope, "-f", "-"], timeout=60,
                                 stdin=yaml.safe_dump(values))
        res: dict = {"ok": rc == 0, "error": "", "workloads": {}, "configs": {}, "removed": []}
        if rc != 0:
            msg = re.findall(r"(?:execution error at[^:]*:\s*|Error:\s*)(.+)", out)
            res["error"] = (msg[-1] if msg else out[-400:]).strip()[:500]
        else:
            docs = [d for d in yaml.safe_load_all(out) if isinstance(d, dict)]
            cms = {d["metadata"]["name"]: d.get("data") or {} for d in docs if d.get("kind") == "ConfigMap"}
            for d in docs:
                if d.get("kind") in ("Deployment", "StatefulSet"):
                    tpl = (d.get("spec") or {}).get("template") or {}
                    vols = [(v.get("configMap") or {}).get("name")
                            for v in (tpl.get("spec") or {}).get("volumes") or []]
                    data = {c: cms.get(c, {}) for c in vols if c}
                    cont = ((tpl.get("spec") or {}).get("containers") or [{}])[0]
                    ann = (tpl.get("metadata") or {}).get("annotations") or {}
                    res["workloads"][d["metadata"]["name"]] = {
                        "kind": d["kind"], "image": cont.get("image"), "container": cont,
                        "pod": {"hostNetwork": bool((tpl.get("spec") or {}).get("hostNetwork")),
                                "networks": ann.get("k8s.v1.cni.cncf.io/networks", "")},
                        "replicas": (d.get("spec") or {}).get("replicas", 1), "configmaps": [c for c in vols if c],
                        "digest": digest({"tpl": tpl, "cm": data}), "template": tpl,
                        "labels": {**((tpl.get("metadata") or {}).get("labels") or {}),
                                   **((d.get("metadata") or {}).get("labels") or {})}}
            for cm, data in cms.items():
                for k, text in data.items():
                    res["configs"][f"{cm}/{k}"] = text
        self._renders[key] = res
        if len(self._renders) > 64:
            self._renders.pop(next(iter(self._renders)))
        return res

    def _config_items(self, ref: ResourceRef, r: dict) -> list[tuple[str, str, dict, str]]:
        """(workload, config path, catalog entry, text) for every declared config file in a render."""
        cat = self.catalog(self._chart_of(ref.kind)) or {}
        out = []
        for entry in cat.get("configs") or []:
            for w, wl in r["workloads"].items():
                for cm in wl["configmaps"]:
                    text = r["configs"].get(f"{cm}/{entry['configmap_key']}")
                    if text is not None:
                        out.append((w, f"{cm}/{entry['configmap_key']}", entry, text))
        return out

    def dryrun(self, ns: str, image: str, entry: dict, text: str) -> tuple[bool, str]:
        """The NF's own validator on a rendered config, in a short-lived pod of the NF's own image; deleted after."""
        import yaml
        for a, b in (entry.get("placeholders") or {}).items():
            text = text.replace(str(a), str(b))
        name = f"{TAG}-validate-{int(time.time() * 1000) % 10**9}"
        ns = VALIDATE_NS or ns
        path = f"/cfg/{entry['configmap_key']}"
        args = [str(a).replace("{file}", path) for a in entry.get("args") or []]
        objs = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": ns,
                 "labels": {LABEL + "validator": "true"}}, "data": {entry["configmap_key"]: text}},
                {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns,
                 "labels": {LABEL + "validator": "true"}},
                 "spec": {"restartPolicy": "Never", "activeDeadlineSeconds": VALIDATE_TIMEOUT_S,
                          "containers": [{"name": "validate", "image": image, "command": [entry["binary"], *args],
                                          "volumeMounts": [{"name": "cfg", "mountPath": "/cfg"}]}],
                          "volumes": [{"name": "cfg", "configMap": {"name": name}}]}}]
        try:
            rc, out = self.host.kubectl(["apply", "-f", "-"], stdin=yaml.safe_dump_all(objs), timeout=30)
            if rc != 0:
                raise ConnectionError(f"could not start the validator: {out[-300:]}")
            phase = ""
            deadline = time.time() + VALIDATE_TIMEOUT_S
            while time.time() < deadline:
                rc, phase = self.host.kubectl(["get", "pod", name, "-n", ns, "-o", "jsonpath={.status.phase}"],
                                              timeout=20)
                if phase in ("Succeeded", "Failed"):
                    break
                time.sleep(3)
            _, log = self.host.kubectl(["logs", name, "-n", ns, "--tail", "40"], timeout=20)
            if phase not in ("Succeeded", "Failed"):
                raise TimeoutError(f"the validator did not finish in {VALIDATE_TIMEOUT_S} s ({phase or 'no phase'})")
            return phase == "Succeeded", log[-1200:]
        finally:
            self.host.kubectl(["delete", "pod,configmap", name, "-n", ns, "--ignore-not-found", "--wait=false"],
                              timeout=30)

    def start_check(self, ns: str, image: str, entry: dict, text: str) -> tuple[bool, str]:
        """The NF STARTED on the config in a throwaway pod cut off from everything real (every address it would reach
        made unreachable: radio, F1 / CU, ZeroMQ peers, AMF), so its own configuration checks run as at a real start.
        Live 2026-10-18: `--dryrun` passed a DU config the DU rejected at start ("PUCCH F2 max payload must be at
        least 7 bits ... Invalid configuration detected"). -> (False when it rejected the config, its log)."""
        sc = entry.get("start_check") or {}
        cut = isolate(text)
        for a, b in (entry.get("placeholders") or {}).items():
            cut = cut.replace(str(a), str(b))
        args = [str(a).replace("{file}", f"/cfg/{entry['configmap_key']}") for a in sc.get("args") or ["-c", "{file}"]]
        log = self._run_pod(ns, image, entry["configmap_key"], cut, [entry["binary"], *args],
                            int(sc.get("seconds") or 25), until_done=False)
        bad = [m for m in sc.get("invalid") or [] if str(m).lower() in log.lower()]
        if bad:                          # the NF's own reason is the line(s) before its "invalid" verdict
            lines = [ln.strip() for ln in log.splitlines() if ln.strip() and not ln.startswith("[")]
            i = next((k for k, ln in enumerate(lines) if any(str(m).lower() in ln.lower() for m in bad)), len(lines))
            why = [ln for ln in lines[max(0, i - 3):i + 1] if "==" not in ln]
            return False, " ".join(why)[-600:] or log[-600:]
        return True, log[-1500:]

    def _run_pod(self, ns: str, image: str, key: str, text: str, command: list[str], wait_s: int,
                 until_done: bool = True) -> str:
        """A short-lived pod of the NF's own image on `text`; its log. until_done: TimeoutError when it does not finish;
        else it is stopped after wait_s (still running = it got past its start)."""
        import yaml
        name = f"{TAG}-validate-{int(time.time() * 1000) % 10**9}"
        ns = VALIDATE_NS or ns
        objs = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": ns,
                 "labels": {LABEL + "validator": "true"}}, "data": {key: text}},
                {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns,
                 "labels": {LABEL + "validator": "true"}},
                 "spec": {"restartPolicy": "Never", "activeDeadlineSeconds": max(wait_s + 30, VALIDATE_TIMEOUT_S),
                          "containers": [{"name": "validate", "image": image, "command": command,
                                          "volumeMounts": [{"name": "cfg", "mountPath": "/cfg"}]}],
                          "volumes": [{"name": "cfg", "configMap": {"name": name}}]}}]
        try:
            rc, out = self.host.kubectl(["apply", "-f", "-"], stdin=yaml.safe_dump_all(objs), timeout=30)
            if rc != 0:
                raise ConnectionError(f"could not start the validator: {out[-300:]}")
            phase, started = "", None
            deadline = time.time() + (VALIDATE_TIMEOUT_S if until_done else wait_s + 60)
            while time.time() < deadline:
                rc, phase = self.host.kubectl(["get", "pod", name, "-n", ns, "-o", "jsonpath={.status.phase}"],
                                              timeout=20)
                if phase in ("Succeeded", "Failed"):
                    break
                if phase == "Running":
                    started = started or time.time()
                    if not until_done and time.time() - started >= wait_s:
                        break
                time.sleep(3)
            _, log = self.host.kubectl(["logs", name, "-n", ns, "--tail", "60"], timeout=20)
            if until_done and phase not in ("Succeeded", "Failed"):
                raise TimeoutError(f"the validator did not finish in {VALIDATE_TIMEOUT_S} s ({phase or 'no phase'})")
            return f"[{phase or 'no phase'}]\n{log}"
        finally:
            self.host.kubectl(["delete", "pod,configmap", name, "-n", ns, "--ignore-not-found", "--wait=false"],
                              timeout=30)

    def validate_system(self, desired, current) -> list[JSON]:
        errs: list[JSON] = []
        for key, res in desired.items():
            ref = ResourceRef.parse(key)
            if res is None or current.get(key) is None:
                errs.append({"ref": key, "message": "creating or deleting a release is not supported yet: change its "
                                                    "values instead", "source": "system"})
                continue
            r = self.render(ref, res.spec)
            if not r["ok"]:
                errs.append({"ref": key, "message": f"the chart refuses these values: {r['error']}",
                             "source": "system"})
                continue
            for w, path, entry, text in self._config_items(ref, r):
                if entry.get("start_check"):
                    ok, log = self.start_check(ref.scope, r["workloads"][w]["image"], entry, text)
                    how = f"{entry['binary']} refuses to start on {path} (checked in a pod cut off from the network)"
                else:
                    ok, log = self.dryrun(ref.scope, r["workloads"][w]["image"], entry, text)
                    how = f"{entry['binary']} --dryrun rejects {path}"
                if not ok:
                    why = log if entry.get("start_check") else _last_error(log)
                    errs.append({"ref": key, "message": f"{how}: {why}", "source": "system"})
        return errs

    def validator_name(self) -> str:
        return "chart render + the NF's own --dryrun on every rendered config"

    def validate_refs(self, desired, current) -> list[JSON]:
        errs = []
        for key, res in desired.items():
            if res is not None and _secret_changed(current.get(key), res):
                errs.append({"ref": key, "message": "credentials in the values are not changed by TossiANAF",
                             "source": "schema"})
        return errs

    # ---- planning ----
    def _changed_workloads(self, ref: ResourceRef, desired: dict | None,
                           current: Resource | None) -> tuple[list[str], list[str], dict, dict]:
        cur = self.render(ref, current.spec) if current else {"ok": False, "workloads": {}}
        new = self.render(ref, desired) if desired is not None else {"ok": False, "workloads": {}}
        if not (cur.get("ok") and new.get("ok")):
            return [], [], cur, new
        restarts = [w for w, x in new["workloads"].items() if w in cur["workloads"]
                    and cur["workloads"][w]["digest"] != x["digest"]]
        removed = [w for w in cur["workloads"] if w not in new["workloads"]]
        added = [w for w in new["workloads"] if w not in cur["workloads"]]
        return sorted(restarts + added), sorted(removed), cur, new

    def impact(self, change: Change, desired, current) -> Impact:
        cat = self.catalog(self._chart_of(change.ref.kind)) or {}
        restarts, removed, _, _ = self._changed_workloads(change.ref, desired.spec if desired else None, current)
        dis = cat.get("disruption_on_restart", "brief") if restarts or removed else "none"
        notes = [f"{w} restarts with the new configuration" for w in restarts]
        notes += [f"{w} is removed (its facts are expected to go)" for w in removed]
        unreachable = [w for w, ok in self._radio.get(digest(desired.spec)[:16] if desired else "", {}).items()
                       if not ok and w in restarts]
        excused = list(removed)
        if unreachable:
            excused += list(cat.get("radio_facts") or [])
            notes += [f"{w}: its radio unit cannot be reached yet — cell and radio facts are not counted as harm"
                      for w in unreachable]
        return Impact(resources=[change.ref.key()], nfs=sorted(set(restarts) | set(removed)), restarts=restarts,
                      disruption=dis if dis in ("none", "brief", "sessions-dropped", "outage") else "brief",
                      est_duration_s=90 if restarts else 10, notes=notes, excused=excused,
                      disturbed=list(cat.get("disturbs") or []) if restarts or removed else [])

    def default_expectations(self, change: Change, desired) -> list[Expectation]:
        out = [Expectation(subject=f"adapter:{change.ref.key()}#/spec", predicate="eq", value=desired.spec,
                           within_s=60, hold_s=10, source="adapter-default")] if desired is not None else []
        cat = self.catalog(self._chart_of(change.ref.kind)) or {}
        restarts, _, _, new = self._changed_workloads(change.ref, desired.spec if desired else None,
                                                      self.read(change.ref))
        items = self._config_items(change.ref, new) if new.get("ok") else []
        kinds = {w: e["kind"] for w, _, e, _ in items}
        texts = {w: t for w, _, _, t in items}
        for w in restarts:
            # a workload without a config of its own (a soft UE) is checked by its role: the facts its agent really
            # publishes (live 2026-10-18: "nf-ready:ocudu-ue-2" never exists — the DU agent says du-ue:ocudu-ue-2)
            wl = (new.get("workloads") or {}).get(w) or {}
            labels = {**(((wl.get("template") or {}).get("metadata") or {}).get("labels") or {}),
                      **(wl.get("labels") or {})}
            role = f"component:{labels.get('app.kubernetes.io/component', '')}"
            expect = cat.get("expect") or {}
            if self._radio.get(digest(desired.spec)[:16] if desired else "", {}).get(w) is False:
                expect = {**expect, **(cat.get("expect_without_radio") or {})}
            tpls = list(expect.get(kinds.get(w, "")) or expect.get(role) or ["nf-ready:{name}"])
            extra = []
            if self._radio.get(digest(desired.spec)[:16] if desired else "", {}).get(w) is not False:
                # what a config SECTION adds to the proof (a 7.2 DU: its fronthaul really carries uplink — live
                # 2026-10-21 the change committed on 'cell ok' while every uplink frame was dropped on a MAC mismatch)
                try:
                    import yaml
                    sec = set((yaml.safe_load(texts.get(w, "")) or {}).keys())
                except Exception:  # noqa: BLE001
                    sec = set()
                for name, by_kind in (cat.get("expect_with_section") or {}).items():
                    if name in sec:
                        extra += list(by_kind.get(kinds.get(w, "")) or [])
            for tpl in tpls + extra:
                new_family = tpl in extra
                # {pci}: one fact per cell of the NEW config (the DU agent names cells by PCI: du-cell:2 — live
                # 2026-10-18 "du-cell:ocudu-du-2" never existed, so every DU change was rolled back)
                subs = [tpl.replace("{name}", w).replace("{pci}", p) for p in cell_pcis(texts.get(w, ""))] \
                    if "{pci}" in tpl else [tpl.replace("{name}", w)]
                out += [Expectation(subject=s, predicate="ok", within_s=int(cat.get("expect_within_s") or 300),
                                    hold_s=30, source="adapter-new-family" if new_family else "adapter-default")
                        for s in subs]
        return out

    def preconditions(self, change: Change, desired, current) -> list[Precondition]:
        """Host requirements of the NEW rendered config, measured now from the workload's running pod."""
        if desired is None:
            return []
        r = self.render(change.ref, desired.spec)
        if not r.get("ok"):
            return []
        out = []
        radio = self._radio.setdefault(digest(desired.spec)[:16], {})
        # only the workloads this change CHANGES: a release holds several (the CU and the DU), and a change of one does
        # not make the other's host requirements its own (live 2026-10-28: pointing the CU at the AMF planned the DU's
        # SR-IOV VFs first and asked to accept the DU's CPU risks)
        restarts, _gone, cur_r, _new_r = self._changed_workloads(change.ref, desired.spec, current)
        changed = set(restarts) if cur_r.get("ok") else None       # None: the release now cannot be rendered
        kinds = {w: entry.get("kind") for w, _p, entry, _t in self._config_items(change.ref, r)}
        du_changes = changed is None or any(kinds.get(w) == "ocudu-du" for w in changed)
        fix = self.sriov_fix(change.ref, desired.spec) if du_changes else None
        for w, path, entry, text in self._config_items(change.ref, r):
            if entry.get("kind") not in ("ocudu-du", "ocudu-cu"):
                continue
            if changed is not None and w not in changed:
                continue
            for p in _host_preconditions(w, entry["kind"], text, r["workloads"][w]["container"],
                                         pod=r["workloads"][w].get("pod")):
                kind = p.id.split(":")[1] if p.id.count(":") >= 2 else ""
                if kind == "vfio" and p.met is not True and fix is not None:
                    want = set(re.findall(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", p.detail + " " + text))
                    if not fix[2] or want & set(fix[2]):       # the VFs the config names are the recipe's
                        p.fix, p.needs_operator = fix[0], ""
                        p.expectation = Expectation(subject=f"adapter:{fix[0].ref.key()}#/spec", predicate="eq",
                                                    value=fix[1], within_s=0, hold_s=0, source="precondition")
                        p.detail = (p.detail + f" — TossiANAF sets up {fix[0].ref.name}'s VFs first").strip(" —")
                if kind == "ptp":
                    # the timing of the radio, not of the change: the DU is converted either way and the operator is
                    # told (operator 2026-10-20); the radio's facts are not harm while it cannot be reached
                    radio[w] = p.met is True
                    p.inform, p.needs_operator = True, ""
                    if p.met is not True:
                        p.detail = ("the radio unit cannot sync with this DU yet: " + (p.detail or "PTP not measured")
                                    + " — the DU is converted anyway; its cell comes on air once PTP runs "
                                      "(the operator runs ptp4l + phc2sys on the fronthaul port)")
                out.append(p)
        if fix is not None and not any(p.fix is fix[0] for p in out):
            # the VFs exist and are bound, but not as the recipe says (live 2026-10-21: the DU MAC corrected from
            # :33 to :55 — only the DU would have changed, the VFs kept :33 and dropped every uplink frame)
            out.append(Precondition(
                id=f"host:sriov:{fix[0].ref.name}", met=False, fix=fix[0],
                detail=f"{fix[0].ref.name}'s VFs differ from the DU's recipe: TossiANAF sets them first",
                expectation=Expectation(subject=f"adapter:{fix[0].ref.key()}#/spec", predicate="eq", value=fix[1],
                                        within_s=0, hold_s=0, source="precondition")))
        return out

    def sriov_fix(self, ref: ResourceRef, spec: dict) -> tuple[Change, dict, list[str]] | None:
        """The `host` adapter change that gives the PF in the values' SR-IOV recipe its VFs: (change, normalized spec,
        the VF PCI addresses it makes). None when the values hold no recipe with a port."""
        from TossiANAF_core.change.adapters import host as hostad
        from TossiANAF_core.change.model import Op, PatchOp
        sptr = ((self.catalog(self._chart_of(ref.kind)) or {}).get("fronthaul") or {}).get("sriov")
        sr = resolve.get(spec, sptr, None) if sptr else None
        if not isinstance(sr, dict) or not sr.get("pf") or sr.get("pf") == "auto" or not sr.get("vfs"):
            return None
        hr = ResourceRef(target=ref.target, adapter="host", kind=hostad.KIND, name=str(sr["pf"]))
        ha = self.server or hostad.HostAdapter(ref.target)
        want = ha.normalize(hostad.KIND, {"name": hr.name, "link": str(sr.get("link") or "up"),
                                          "mtu": int(sr.get("mtu") or 1500), "persist": sr.get("persist", True),
                                          "vfs": [{"driver": "vfio-pci", **v} for v in sr["vfs"]]})
        cur = ha.read(hr)
        if cur is not None and same(cur.spec, want):
            return None
        h = ha.probe(hr.name) or {}
        from TossiANAF_core import fronthaul
        pcis = [fronthaul.vf_pci(h["pci"], h["offset"], h["stride"], k) for k in range(len(want["vfs"]))] \
            if h.get("pci") and h.get("offset") is not None and h.get("stride") is not None else []
        ch = Change(hr, Op.CREATE, spec=want, reason=f"the DU's fronthaul VFs on {hr.name}") if cur is None else \
            Change(hr, Op.UPDATE, patch=[PatchOp("replace", f"/{k}", want[k]) for k in ("vfs", "mtu", "link",
                                                                                        "persist")],
                   reason=f"the DU's fronthaul VFs on {hr.name}")
        return ch, want, pcis

    # ---- what a failing workload says ----
    def evidence(self, ref: ResourceRef, workloads: list[str]) -> str:
        """The restarted workloads' own words (their log's errors, warnings, late / underflow / overflow lines)."""
        out = []
        for w in workloads[:4]:
            if not _NAME.match(w or ""):
                continue
            rc, log = self.host.kubectl(["logs", f"deployment/{w}", "-n", ref.scope, "--tail=300"], timeout=20)
            if rc != 0:
                continue
            lines = [ln.strip() for ln in log.splitlines() if ln.strip()]
            hot = [ln for ln in lines if re.search(r"error|warn|late|underflow|overflow|fail|invalid|unable|timeout|"
                                                    r"\bU{3,}|\bO{3,}|\bL{3,}", ln, re.I)]
            pick = (hot or lines)[-8:]
            if pick:
                out.append(f"{w}: " + " | ".join(ln[:220] for ln in pick))
        return "\n".join(out)

    # ---- devices only one workload can use ----
    def exclusive(self, change: Change, desired) -> list[tuple[str, str]]:
        """(radio, workload) for every radio the DESIRED configs use: one radio serves one DU (live 2026-10-18: "all
        of them" planned the one N310 on both DUs)."""
        if desired is None:
            return []
        r = self.render(change.ref, desired.spec)
        if not r.get("ok"):
            return []
        return [(c, w) for w, _, e, text in self._config_items(change.ref, r) if e.get("kind") == "ocudu-du"
                and r["workloads"][w].get("replicas", 1) for c in radio_claims(text)]

    def exclusive_in_use(self, claims: list[str], ns: str, exclude: set[str]) -> dict[str, list[str]]:
        """Running workloads outside the plan whose live config already uses one of these radios."""
        if not claims or not _NAME.match(ns or ""):
            return {}
        rc1, deps = self.host.kubectl(["get", "deployment", "-n", ns, "-o", "json"], timeout=30)
        rc2, cms = self.host.kubectl(["get", "configmap", "-n", ns, "-o", "json"], timeout=30)
        if rc1 != 0 or rc2 != 0:
            return {}
        data = {c["metadata"]["name"]: c.get("data") or {} for c in json.loads(cms or "{}").get("items") or []}
        busy: dict[str, list[str]] = {}
        for d in json.loads(deps or "{}").get("items") or []:
            name = d["metadata"]["name"]
            if name in exclude or not (d.get("spec") or {}).get("replicas", 1):
                continue
            vols = (((d.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
            for v in vols:
                for text in data.get((v.get("configMap") or {}).get("name") or "", {}).values():
                    for c in radio_claims(text):
                        if c in claims and name not in busy.get(c, []):
                            busy.setdefault(c, []).append(name)
        return busy

    # ---- writing ----
    def _write(self, ref: ResourceRef, spec: JSON | None, live: Resource | None, expect_version: str) -> ApplyResult:
        import yaml
        if spec is None or live is None:
            return ApplyResult(ok=False, detail="creating or deleting a release is not supported yet")
        meta = self._release(ref.scope, ref.name)
        if meta is None or meta["revision"] != expect_version:      # re-read just before writing
            raise VersionConflict(f"{ref.short()} moved (revision {meta and meta['revision']}, planned "
                                  f"{expect_version})", ref=ref.key())
        d = _strip_masks(delta(live.spec, spec))
        rc, out = self.host.helm(["upgrade", ref.name, self.charts[self._chart_of(ref.kind)], "-n", ref.scope,
                                  "--reuse-values", "-f", "-", "--wait=false"], stdin=yaml.safe_dump(d), timeout=180)
        if rc != 0:
            raise ApplyFailed(ref, f"helm upgrade: {out[-400:]}", transient=False)
        after = self._release(ref.scope, ref.name)
        restarts, _, _, _ = self._changed_workloads(ref, spec, live)
        return ApplyResult(ok=True, new_version=after["revision"] if after else "", restarted=restarts,
                           detail=f"helm upgrade -> revision {after and after['revision']}")

    def snapshot(self, ref: ResourceRef) -> Snapshot:
        live = self.guard_read(lambda: self.read(ref))
        return Snapshot(ref=ref, existed=live is not None, version=live.version if live else "",
                        spec=copy.deepcopy(live.spec) if live else None, taken_at=time.time())

    def restore(self, snap: Snapshot, expect_version: str | None, idem_key: str) -> ApplyResult:
        """`helm rollback` to the revision before the change: exact, credentials included. Conditional on the release
        still being at the revision this transaction wrote."""
        ref = snap.ref
        meta = self._release(ref.scope, ref.name)
        if meta is None:
            raise ApplyFailed(ref, "the release is gone: nothing to roll back", transient=False)
        live = self.read(ref)
        if live is not None and snap.spec is not None and live.spec == snap.spec:
            return ApplyResult(ok=True, new_version=meta["revision"], noop=True, detail="already as before")
        if expect_version is not None and meta["revision"] != expect_version:
            raise VersionConflict(f"{ref.short()} was changed by someone else after this change (revision "
                                  f"{meta['revision']}): not rolled back over it", ref=ref.key())
        rc, out = self.host.helm(["rollback", ref.name, snap.version, "-n", ref.scope, "--wait=false"], timeout=180)
        if rc != 0:
            raise ApplyFailed(ref, f"helm rollback: {out[-400:]}", transient=False)
        after = self._release(ref.scope, ref.name)
        return ApplyResult(ok=True, new_version=after["revision"] if after else "",
                           detail=f"helm rollback to revision {snap.version}")

    def observe(self, ref: ResourceRef) -> JSON:
        m = self._release(ref.scope, ref.name)
        return {"status": (m or {}).get("status"), "revision": (m or {}).get("revision")}


_URI = re.compile(r"tcp://(?!\*)([^:/\s,\"']+):(\d+)")
_IP4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_ADDR_KEY = re.compile(r"(^|_)(addr|addrs|address|addresses|host|hostname)$", re.I)


def isolate(text: str) -> str:
    """A config with every peer it would reach made unreachable: ZeroMQ peers -> localhost (nothing listens), IPv4
    addresses -> RFC 5737 test addresses, host names in address keys -> a test address. Its own checks still run;
    nothing real (a radio, the CU, the AMF, a soft UE) is ever contacted by a validator."""
    import yaml
    t = _URI.sub(lambda m: f"tcp://127.0.0.1:{m.group(2)}", text)
    ips = [ip for ip in dict.fromkeys(_IP4.findall(t)) if not ip.startswith("127.") and ip != "0.0.0.0"]
    for i, ip in enumerate(ips):
        t = re.sub(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", f"192.0.2.{10 + i % 200}", t)
    try:
        doc = yaml.safe_load(t)
    except Exception:  # noqa: BLE001
        return t

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, str) and _ADDR_KEY.search(str(k)) and not _IP4.fullmatch(v) and v not in ("*",) \
                        and not v.startswith("__") and not v.startswith("tcp://"):
                    o[k] = "192.0.2.250"
                else:
                    walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)
    if isinstance(doc, dict):
        walk(doc)
        return yaml.safe_dump(doc, sort_keys=False)
    return t


def cell_pcis(text: str) -> list[str]:
    """The PCIs of the cells an OCUDU DU config serves."""
    import yaml
    try:
        cfg = yaml.safe_load(text) or {}
    except Exception:  # noqa: BLE001
        return []
    cells = [cfg.get("cell_cfg") or {}] if isinstance(cfg, dict) else []
    if isinstance(cfg, dict):
        cells += [c.get("cell", c) for c in (cfg.get("cells") or []) if isinstance(c, dict)]
    return list(dict.fromkeys(str(c["pci"]) for c in cells if isinstance(c, dict) and str(c.get("pci", "")).isdigit()))


def radio_claims(text: str) -> list[str]:
    """The radio a DU config uses — its device address / serial (SDR) or its RU MACs (O-RAN 7.2): what no other DU
    may use at the same time. A ZeroMQ soft radio claims nothing."""
    import yaml

    from TossiANAF_core import ocudu
    try:
        cfg = yaml.safe_load(text) or {}
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(cfg, dict):
        return []
    sp = ocudu.du_split(cfg)
    out = []
    for k, v in (sp.get("device_args") or {}).items():
        v = str(v or "").strip()
        if k in ("addr", "mgmt_addr", "second_addr") and v and "://" not in v and "__" not in v:
            out.append(f"the radio at {v}")
        elif k in ("serial", "resource") and v:
            out.append(f"the radio {k} {v}")
    out += [f"the radio unit {str(c['ru_mac']).lower()}" for c in sp.get("ofh_cells") or [] if c.get("ru_mac")]
    return list(dict.fromkeys(out))


def _strip_masks(d):
    """A masked credential in a delta means 'unchanged': it never reaches Helm."""
    if isinstance(d, dict):
        return {k: _strip_masks(v) for k, v in d.items() if v != "<secret>"}
    return d


def _secret_changed(current: Resource | None, desired: Resource) -> bool:
    if current is None:
        return False
    for p in _secret_paths(current.spec):
        if resolve.get(desired.spec, p, None) != "<secret>":
            return True
    return False


def _last_error(log: str) -> str:
    lines = [ln.strip() for ln in (log or "").splitlines() if ln.strip()]
    bad = [ln for ln in lines if re.search(r"error|invalid|unknown|not|fail|must", ln, re.I)]
    return (bad[-1] if bad else lines[-1] if lines else "no output")[:300]


def _host_preconditions(workload: str, kind: str, text: str, container: dict,
                        pod: dict | None = None) -> list[Precondition]:
    """hostspec on the rendered config: one precondition per requirement, measured on the node the NEW pod will run
    on — from the host itself (the executor's host access): the pod being planned does not run yet, and exec into
    today's pod was the wrong view (live 2026-10-18: it ran in the wrong namespace and every check came back "not
    measurable"). The kubelet's CPU settings come from the API, else from the host. A requirement that cannot be
    measured stays unmet (fail closed); a recommendation (hostspec.ADVISORY) is the operator's risk to accept."""
    import yaml

    from TossiANAF_core import hostspec, ocudu, tools
    try:
        cfg = yaml.safe_load(text) or {}
    except Exception:  # noqa: BLE001
        return []
    if kind == "ocudu-du":
        split = ocudu.du_split(cfg)
        reqs = hostspec.du_requirements(split, cfg, container)
    else:
        reqs = hostspec.cu_requirements(cfg, container)
    if not reqs:
        return []
    new_pod = pod or {}                       # how the NEW pod is networked (from the render)
    own = re.compile(rf"^{re.escape(workload)}-[a-z0-9]{{6,10}}-[a-z0-9]{{5}}$")   # <deployment>-<rs>-<pod> only
    pods = [p for p in (tools.pods_in(os.getenv("TOSSIANAF_OCUDU_NS", "ocudu"))[0] or [])
            if own.match(str(p.get("name", "")))]
    pod = pods[0]["name"] if pods else None
    pj = json.loads(tools._kubectl(["get", "pod", pod, "-n", os.getenv("TOSSIANAF_OCUDU_NS", "ocudu"), "-o", "json"])
                    or "{}") if pod else {}
    node = hostspec.target_node(pj, "TOSSIANAF_OCUDU_DU_NODE")
    pcis = sorted({p for r in reqs if r["id"] == "vfio" for p in r.get("pcis") or []})
    reach = [f"{r['addr']}:{r['port']}" for r in reqs if r["id"] == "radio-reach"]
    pv = hostspec.host_view(pcis, reach)
    nv = hostspec.node_view(node)
    if nv.get("kubelet") is None:
        kc = hostspec.kubelet_from_host()
        if kc is not None:
            nv = {**nv, "kubelet": kc}
    new_pj = {**pj, "status": {**(pj.get("status") or {}), "qosClass": hostspec.qos_of([container or {}])}}
    out = []
    reach_req = {f"host:radio-reach:{workload}": r for r in reqs if r["id"] == "radio-reach"}
    for f in hostspec.evaluate(workload, reqs, nv, pv, new_pj):
        f = {**f, "evidence": str(f.get("evidence") or "").replace("from the DU pod", "from the node")}
        if f["id"].startswith("host:uhd-sockbuf:") and not new_pod.get("hostNetwork"):
            # a pod's own network namespace has no net.core.rmem_max: UHD gets the kernel's small default buffers
            # whatever the host is set to (live 2026-10-18: N310 at 61.44 Msps from a pod-network DU, cell never up)
            f = {**f, "status": "fail",
                 "evidence": "the new DU pod has its own network namespace, where UHD cannot get "
                 "the host's socket buffers (net.core.rmem_max does not exist there): a networked USRP at full rate "
                 "overflows — put the DU on the host network (pod.hostNetwork)"}
        met = {"ok": True, "fail": False}.get(f.get("status"))
        if f["id"] in reach_req and met is not True and (new_pod.get("hostNetwork") or new_pod.get("networks")):
            # the NEW pod is on the host network / a host NIC's network: what counts is whether the radio answers
            # there, not from today's pod
            from TossiANAF_core import node_tools
            from TossiANAF_core.change import site
            rq = reach_req[f["id"]]
            up = site.reach_from_host(lambda c: node_tools.node_exec(c, timeout=10), rq["addr"], rq["port"])
            if up is not None:
                met = up
                via = "the host network" if new_pod.get("hostNetwork") else f"network {new_pod.get('networks')}"
                f = {**f, "evidence": f"{rq['addr']}:{rq['port']} {'answers' if up else 'does NOT answer'} from the "
                                      f"host (the new pod runs on {via})"}
        out.append(Precondition(
            id=f["id"], met=met, detail=str(f.get("evidence") or "")[:400],
            expectation=Expectation(subject=f["id"], predicate="ok", within_s=0, hold_s=0, source="precondition"),
            needs_operator="" if met else str(f.get("evidence") or "")[:300],
            advisory=f["id"].split(":")[1] in hostspec.ADVISORY if f["id"].count(":") >= 2 else False))
    return out

