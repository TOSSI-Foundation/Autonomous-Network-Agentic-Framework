# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""TossiKB on this server (operator 2026-11-14: "if we deploy it ourselves, it connects in local mode with our stack
and agents, and only the stacks we watch"). From the NMS Knowledge base page (POST /api/deploy/kb/run):

  1. the pack list (packs.json) from the packs address: a Hugging Face dataset, https://huggingface.co/datasets/tossi/
     tossikb/resolve/<version>, unless the site names another (TOSSI_KB_PACKS_URL, or /etc/tossi/kb-packs-url);
  2. the packs this server needs: base, and each pack whose stacks it watches or deployed (all when it has none yet);
  3. each downloaded, its sha256 checked against the list, unpacked under /var/lib/tossi/kb;
  4. TossiKB started in namespace tossi-kb (its database, Qdrant, zoekt and the server), the database restored, the
     index pieces loaded;
  5. a key made on the server (never shown), the agents' TossiKB setting (Secret tossi-anaf-kb) set to Local with this
     server's TossiKB, and the agents that read it restarted.
Every step says what it does on the page; a failed one stops there and says why; a run again picks up (a pack already
downloaded with the right checksum is not fetched again).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import shlex
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request

import yaml

HF = "https://huggingface.co/datasets/tossi/tossikb/resolve"
SITE_URL_FILE = "/etc/tossi/kb-packs-url"
DATA = os.getenv("TOSSI_KB_DATA", "/var/lib/tossi/kb")
NS = "tossi-kb"
AGENTS_NS = os.getenv("TOSSIANAF_NAMESPACE", "tossi-anaf")
SECRET = "tossi-anaf-kb"
API_PORT = 16080
EMBED_URL = os.getenv("TOSSI_KB_EMBED_URL", f"http://tei-embed.{AGENTS_NS}/v1")
RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "defaults", "tossikb-packs.yaml")


def packs_url() -> str:
    """Where the packs are: the site's own address when it names one, else the Hugging Face dataset."""
    u = os.getenv("TOSSI_KB_PACKS_URL", "").strip()
    if not u and os.path.isfile(SITE_URL_FILE):
        u = open(SITE_URL_FILE).read().strip()
    return (u or HF).rstrip("/")


def version() -> str:
    try:
        with open(RULES) as f:
            return str(yaml.safe_load(f).get("version") or "v1")
    except OSError:
        return "v1"


def wanted(manifest: dict, stacks: set[str]) -> tuple[list[str], str]:
    """The packs this server loads, and why: base always; each pack one of whose stacks it runs; every pack when it
    runs none of them yet (a server's knowledge base is never empty)."""
    packs = manifest.get("packs") or {}
    always = [n for n, p in packs.items() if p.get("always")]
    mine = [n for n, p in packs.items() if not p.get("always") and stacks & set(p.get("stacks") or [])]
    if mine:
        return always + mine, f"for {', '.join(sorted(stacks & {s for n in mine for s in packs[n]['stacks']}))}"
    return always + [n for n, p in packs.items() if not p.get("always")], "every pack: this server runs no stack yet"


def manifest_yaml(image: str, db_password: str) -> str:
    """TossiKB's objects on this server (namespace tossi-kb): its database, Qdrant, zoekt and the server."""
    place = {"nodeSelector": {"node-role.kubernetes.io/control-plane": ""},
             "tolerations": [{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists",
                              "effect": "NoSchedule"}]}

    def dep(name: str, container: dict, vols: list[dict], port: int) -> list[dict]:
        return [{"apiVersion": "apps/v1", "kind": "Deployment",
                 "metadata": {"name": name, "namespace": NS, "labels": {"app": name}},
                 "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": name}},
                          "template": {"metadata": {"labels": {"app": name}},
                                       "spec": {**place, "containers": [{"name": name, **container}],
                                                "volumes": vols}}}},
                {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": NS},
                 "spec": {"selector": {"app": name}, "ports": [{"port": port, "targetPort": port}]}}]

    def host(name: str, path: str, ro: bool = False) -> tuple[dict, dict]:
        vol = name.replace("_", "-")      # a volume name is an RFC 1123 label (live 11-15: "kb_data" refused); the path stays
        return ({"name": vol, "hostPath": {"path": path, "type": "DirectoryOrCreate"}},
                {"name": vol, "mountPath": f"/{name}", "readOnly": ro})

    pg_v, pg_m = host("pgdata", f"{DATA}/postgres")
    rs_v, rs_m = host("restore", f"{DATA}/base", ro=True)
    qd_v, qd_m = host("qdrant", f"{DATA}/qdrant")
    kb_v, kb_m = host("kb_data", f"{DATA}/kb_data", ro=True)
    objs: list[dict] = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}},
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "tossikb-db", "namespace": NS},
         "stringData": {"POSTGRES_USER": "telco_kb", "POSTGRES_DB": "telco_kb", "POSTGRES_PASSWORD": db_password,
                        "TELCO_KB_PG_DSN": f"postgresql://telco_kb:{db_password}@kb-postgres:5432/telco_kb"}}]
    objs += dep("kb-postgres", {"image": "docker.io/library/postgres:17",
                                "envFrom": [{"secretRef": {"name": "tossikb-db"}}],
                                "env": [{"name": "PGDATA", "value": "/pgdata/data"}],
                                "volumeMounts": [{**pg_m, "mountPath": "/pgdata"}, rs_m],
                                "readinessProbe": {"exec": {"command": ["pg_isready", "-U", "telco_kb"]},
                                                   "periodSeconds": 5}},
                [pg_v, rs_v], 5432)
    objs += dep("kb-qdrant", {"image": "docker.io/qdrant/qdrant:v1.19.2", "volumeMounts": [{**qd_m, "mountPath": "/qdrant/storage"}],
                              "readinessProbe": {"httpGet": {"path": "/readyz", "port": 6333}, "periodSeconds": 5}},
                [qd_v], 6333)
    objs += dep("kb-zoekt", {"image": "docker.io/library/debian:bookworm-slim",
                             "command": ["/kb_data/toolchain/bin/zoekt-webserver", "-index", "/kb_data/zoekt",
                                         "-listen", ":6070", "-rpc"],
                             "volumeMounts": [kb_m]}, [kb_v], 6070)
    objs += dep("kb-api", {"image": image, "ports": [{"containerPort": API_PORT}],
                           "env": [{"name": "TELCO_KB_PG_DSN", "valueFrom": {"secretKeyRef": {"name": "tossikb-db",
                                                                                                "key": "TELCO_KB_PG_DSN"}}},
                                   {"name": "TELCO_KB_QDRANT_URL", "value": "http://kb-qdrant:6333"},
                                   {"name": "TELCO_KB_ZOEKT_URL", "value": "http://kb-zoekt:6070"},
                                   {"name": "TELCO_KB_EMBED_URL", "value": EMBED_URL},
                                   {"name": "TELCO_KB_EMBED_MODEL", "value": "BAAI/bge-m3"},
                                   {"name": "TELCO_KB_DATA", "value": "/kb_data"}],
                           "volumeMounts": [kb_m],
                           "readinessProbe": {"tcpSocket": {"port": API_PORT}, "periodSeconds": 5}},
                [kb_v], API_PORT)
    return "\n---\n".join(yaml.safe_dump(o, sort_keys=False) for o in objs)


class KbLocal:
    """One run at a time; its lines and state are what the NMS page shows."""

    def __init__(self, run, image_fn, stacks_fn, clock=time.time, fetch=None, data: str = DATA):
        self.run, self.image_fn, self.stacks_fn, self.clock = run, image_fn, stacks_fn, clock
        self.fetch = fetch or self._fetch
        self.data = data
        self.job: dict | None = None
        self._manifest: tuple[float, dict | None, str] = (0.0, None, "")

    # ---- what the page shows ----------------------------------------------------------------------------------- #
    def manifest(self, fresh: bool = False) -> tuple[dict | None, str]:
        """The pack list at the packs address (read at most every 5 min), or (None, why it could not be read)."""
        at, m, why = self._manifest
        if fresh or not m and self.clock() - at > 30 or self.clock() - at > 300:
            try:
                m, why = json.loads(self.fetch(f"{packs_url()}/{version()}/packs.json", None)), ""
            except Exception as e:  # noqa: BLE001
                m, why = None, f"the pack list at {packs_url()} could not be read ({type(e).__name__})"
            self._manifest = (self.clock(), m, why)
        return m, why

    def loaded(self) -> dict:
        try:
            with open(os.path.join(self.data, "state.json")) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def view(self) -> dict:
        m, why = self.manifest()
        stacks = set(self.stacks_fn() or [])
        names, reason = wanted(m, stacks) if m else ([], "")
        st = self.loaded()
        rc, out = self.run(f"kubectl -n {NS} get deploy kb-api -o jsonpath='{{.status.readyReplicas}}' 2>/dev/null", timeout=20)
        return {"source": packs_url(), "version": version(), "manifest_error": why, "stacks": sorted(stacks),
                "packs": [{"name": n, "about": p.get("about", ""), "bytes": p.get("bytes"), "pieces": p.get("pieces"),
                           "wanted": n in names, "loaded": n in (st.get("packs") or [])}
                          for n, p in ((m or {}).get("packs") or {}).items()],
                "why": reason, "running": rc == 0 and out.strip() not in ("", "0"), "loaded": st, "job": self.job}

    # ---- the run ----------------------------------------------------------------------------------------------- #
    def start(self, packs: list[str] | None = None, threads=None) -> tuple[int, dict]:
        """packs: the operator's choice on the page (base is always added); None: the packs for this server's stacks."""
        if self.job and self.job.get("state") == "running":
            return 409, {"ok": False, "why": "TossiKB is being set up now", "job": self.job}
        if packs is not None and not [p for p in packs if p != "base"]:
            return 400, {"ok": False, "why": "pick the 5G core pack, the RAN pack or both"}
        self.job = {"state": "running", "lines": [], "started": self.clock()}
        self._chosen = list(packs) if packs is not None else None
        (threads or threading.Thread)(target=self._go, daemon=True).start()
        return 200, {"ok": True, "job": self.job}

    def _say(self, line: str) -> None:
        self.job["lines"].append(f"{time.strftime('%H:%M:%S')} {line}")

    def _go(self) -> None:
        try:
            self.apply(self._say, getattr(self, "_chosen", None))
            self.job["state"] = "ok"
        except Exception as e:  # noqa: BLE001 — said on the page; nothing after the failed step was done
            self._say(f"stopped: {e}")
            self.job["state"] = "failed"
        self.job["ended"] = self.clock()

    def _sh(self, cmd: str, what: str, timeout: int = 600) -> str:
        rc, out = self.run(cmd, timeout=timeout)
        if rc != 0:
            raise RuntimeError(f"{what} failed: {(out or '').strip()[-300:]}")
        return out

    def _fetch(self, url: str, dest: str | None, say=None) -> bytes | str:
        """A file from the packs address: its bytes, or written to `dest` with progress every 10%."""
        req = urllib.request.Request(url, headers={"User-Agent": "tossi-deploy-agent"})
        with urllib.request.urlopen(req, timeout=60) as r:
            if dest is None:
                return r.read()
            total, got, step = int(r.headers.get("Content-Length") or 0), 0, 10
            with open(dest, "wb") as f:
                for b in iter(lambda: r.read(1 << 20), b""):
                    f.write(b)
                    got += len(b)
                    if say and total and got * 100 // total >= step:
                        say(f"  {os.path.basename(dest).removesuffix('.part')}: {got * 100 // total}%")
                        step += 10
            return dest

    def apply(self, say=print, chosen: list[str] | None = None) -> None:
        image = self.image_fn()
        if not image:
            raise RuntimeError("the release names no TossiKB image (release.yaml images.tossikb)")
        m, why = self.manifest(fresh=True)
        if not m:
            raise RuntimeError(why)
        stacks = set(self.stacks_fn() or [])
        names, reason = wanted(m, stacks)
        if chosen is not None:                            # the operator's own choice on the page; base always
            packs = m.get("packs") or {}
            names = [n for n, p in packs.items() if p.get("always")] + [n for n in packs if n in chosen
                                                                       and not packs[n].get("always")]
            reason = "chosen on the page"
        say(f"packs from {packs_url()} ({m.get('version')}): {', '.join(names)} ({reason})")
        packs_dir = os.path.join(self.data, "packs")
        os.makedirs(packs_dir, exist_ok=True)
        for n in names:                                   # download and check each
            p = m["packs"][n]
            dest = os.path.join(packs_dir, p["file"])
            if os.path.isfile(dest) and _sha256(dest) == p["sha256"]:
                say(f"{n}: already here, checksum right")
                continue
            say(f"{n}: downloading {p['bytes'] / 1e6:.0f} MB")
            self.fetch(f"{packs_url()}/{m['version']}/{p['file']}", dest + ".part", say)
            if _sha256(dest + ".part") != p["sha256"]:
                os.remove(dest + ".part")
                raise RuntimeError(f"{p['file']}: its checksum is not the one in the pack list: not used")
            os.replace(dest + ".part", dest)
            say(f"{n}: downloaded, checksum right")
        say("unpacking")                                  # base -> base/ + kb_data/toolchain/bin; packs -> kb_data/zoekt
        kb = os.path.join(self.data, "kb_data")
        for d in ("base", "points", os.path.join("kb_data", "zoekt"), os.path.join("kb_data", "toolchain", "bin")):
            os.makedirs(os.path.join(self.data, d), exist_ok=True)
        for n in names:
            with tarfile.open(os.path.join(packs_dir, m["packs"][n]["file"])) as t:
                for mem in t:
                    if not mem.isfile() or mem.name.startswith("/") or ".." in mem.name.split("/"):
                        continue                          # nothing outside its own folders
                    if mem.name.startswith("zoekt-bin/"):
                        to = os.path.join(kb, "toolchain", "bin", os.path.basename(mem.name))
                    elif mem.name.startswith("zoekt/"):
                        to = os.path.join(kb, mem.name)
                    elif mem.name == "points.jsonl.gz":
                        to = os.path.join(self.data, "points", f"{n}.jsonl.gz")
                    else:
                        to = os.path.join(self.data, "base", os.path.basename(mem.name))
                    os.makedirs(os.path.dirname(to), exist_ok=True)
                    with t.extractfile(mem) as src, open(to, "wb") as dst:
                        for b in iter(lambda: src.read(1 << 20), b""):
                            dst.write(b)
                    if mem.name.startswith("zoekt-bin/"):
                        os.chmod(to, 0o755)
        say("starting TossiKB: its database, index store, code search and server")
        pw_file = os.path.join(self.data, ".db-password")
        if not os.path.isfile(pw_file):
            with open(os.open(pw_file, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                f.write(hashlib.sha256(os.urandom(32)).hexdigest()[:32])
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            os.chmod(f.name, 0o600)
            f.write(manifest_yaml(image, open(pw_file).read().strip()))
        try:
            self._sh(f"kubectl apply -f {shlex.quote(f.name)}", "starting TossiKB")
        finally:
            os.remove(f.name)
        for d in ("kb-postgres", "kb-qdrant"):
            self._sh(f"kubectl -n {NS} rollout status deploy/{d} --timeout=300s", f"{d} becoming ready", 360)
        say("restoring the database")
        self._sh(f"kubectl -n {NS} exec deploy/kb-postgres -- pg_restore -U telco_kb -d telco_kb --no-owner --clean "
                 f"--if-exists /restore/telco_kb.dump || true", "the database restore", 1800)
        n_db = self._sh(f"kubectl -n {NS} exec deploy/kb-postgres -- psql -U telco_kb -d telco_kb -Atc "
                        "\"select count(*) from information_schema.tables where table_schema='public'\"", "reading the database")
        if not n_db.strip().isdigit() or int(n_db.strip()) == 0:
            raise RuntimeError("the database restore left no tables")
        say(f"database restored: {n_db.strip()} tables")
        say("loading the index pieces")
        qd = "http://" + self._sh(f"kubectl -n {NS} get svc kb-qdrant -o jsonpath='{{.spec.clusterIP}}'", "finding the index store").strip() + ":6333"
        with open(os.path.join(self.data, "base", "collection.json")) as f:
            coll = json.load(f)
        _http("DELETE", f"{qd}/collections/kb", None)
        _http("PUT", f"{qd}/collections/kb", {k: v for k, v in coll.items() if v})
        total = 0
        for n in names:
            pf = os.path.join(self.data, "points", f"{n}.jsonl.gz")
            if not os.path.isfile(pf):
                continue
            batch: list[dict] = []
            with gzip.open(pf, "rt") as f:
                for line in f:
                    batch.append(json.loads(line))
                    if len(batch) >= 256:
                        _http("PUT", f"{qd}/collections/kb/points?wait=true", {"points": batch})
                        total += len(batch)
                        batch = []
            if batch:
                _http("PUT", f"{qd}/collections/kb/points?wait=true", {"points": batch})
                total += len(batch)
            say(f"  {n}: index pieces loaded")
        count = json.loads(_http("GET", f"{qd}/collections/kb", None))["result"]["points_count"]
        say(f"index: {count} pieces (a piece in two packs once)")
        for d in ("kb-zoekt", "kb-api"):
            self._sh(f"kubectl -n {NS} rollout restart deploy/{d}", f"restarting {d}")
            self._sh(f"kubectl -n {NS} rollout status deploy/{d} --timeout=300s", f"{d} becoming ready", 360)
        say("making the agents' key (kept by the agents, never shown)")
        out = self._sh(f"kubectl -n {NS} exec deploy/kb-api -- python -m telco_kb.auth add tossi-agents-{int(self.clock())}",
                       "making the key")
        token = _token_of(out)
        if not token:
            raise RuntimeError("TossiKB made no key")
        env = tempfile.NamedTemporaryFile("w", delete=False)
        try:
            os.chmod(env.name, 0o600)
            env.write(f"TOSSIANAF_KB_MODE=local\nTOSSIANAF_KB_URL=http://kb-api.{NS}:{API_PORT}\nTOSSIANAF_KB_TOKEN={token}\n")
            env.close()
            self._sh(f"kubectl -n {AGENTS_NS} create secret generic {SECRET} --from-env-file={shlex.quote(env.name)} "
                     f"--dry-run=client -o yaml | kubectl apply -f -", "setting the agents to Local")
        finally:
            os.remove(env.name)
        say("the agents use it now: restarting the ones that read the knowledge-base setting")
        deps = self._sh(f"kubectl -n {AGENTS_NS} get deploy -o json", "reading the agents")
        for d in json.loads(deps).get("items") or []:
            spec = json.dumps(d["spec"]["template"]["spec"])
            if SECRET in spec and (d["spec"].get("replicas") or 0) > 0:
                self._sh(f"kubectl -n {AGENTS_NS} rollout restart deploy/{d['metadata']['name']}", "restarting an agent")
        with open(os.path.join(self.data, "state.json"), "w") as f:
            json.dump({"version": m.get("version"), "packs": names, "pieces": count, "at": self.clock(),
                       "source": packs_url()}, f)
        say(f"done: TossiKB runs on this server with {', '.join(n for n in names if not m['packs'][n].get('always'))} "
            f"knowledge; the agents are on Local")


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _http(method: str, url: str, body: dict | None) -> str:
    req = urllib.request.Request(url, json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        if method == "DELETE" and e.code == 404:
            return ""
        raise RuntimeError(f"{method} {url.split('/collections')[-1]}: {e.code} {e.read()[:200]!r}")


def _token_of(out: str) -> str:
    """The key `telco_kb.auth add` printed (its own line, "xkb_..."), never logged."""
    return next((w.strip() for w in (out or "").split() if w.strip().startswith("xkb_") and len(w.strip()) > 20), "")
