# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
senf_test.py — a sensing test from the NMS (operator 2026-11-28: the SenF counts nothing until an AF asks): the test AF
(tossi-senf tools/af, image senf-af) runs as a Kubernetes Job beside the SenF for a few minutes. It subscribes to
Nsenf_SensingService as one of the AFs the Sensing page authorized, over the core's TLS (the core CA), prints every
notification, and unsubscribes at the end. Only this Job is created or deleted; nothing else in the core changes.
"""
from __future__ import annotations

import re

JOB = "senf-test-af"
CA_SECRET = "5g-control-plane-ca"
SBI_PORT = 29545


def plan(body: dict, site: dict) -> dict:
    """The test's values from the NMS request and the SenF's site settings (senf.json): which AF, where, how long."""
    afs = [a for a in site.get("afs") or [] if "OBJECT_TRACKING" in (a.get("sensingTypes") or [])]
    if not afs:
        raise ValueError("no AF may ask the SenF for object tracking: add one on the Sensing page (type OBJECT_TRACKING), "
                         "then Deploy › TossiCore, so the SenF knows it")
    want = str(body.get("afId") or "").strip()
    af = next((a for a in afs if a["afId"] == want), None) if want else afs[0]
    if not af:
        raise ValueError(f"{want} is not an AF the SenF authorizes for object tracking ({', '.join(a['afId'] for a in afs)})")
    area = ((af.get("allowedAreas") or [{}])[0].get("targetArea") or (site.get("service_area") or [None])[0])
    if body.get("lat") is not None and body.get("lon") is not None:
        lat, lon, r = float(body["lat"]), float(body["lon"]), float(body.get("radius_m") or 600)
    elif area:
        lat, lon, r = float(area["point"]["lat"]), float(area["point"]["lon"]), float(area.get("uncertainty") or 600)
    elif body.get("gnb_lat") is not None and body.get("gnb_lon") is not None:
        # no area set anywhere: where the sensing gNB senses (its Ns Setup area, the NMS read it from the SenF)
        lat, lon, r = float(body["gnb_lat"]), float(body["gnb_lon"]), float(body.get("gnb_radius_m") or 3000)
    else:
        raise ValueError("no area to sense: give one, or set the SenF's service area on the Sensing page")
    minutes = int(body.get("minutes") or 3)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180 and 1 <= r <= 1_000_000):
        raise ValueError("the area is a point (latitude -90..90, longitude -180..180) and a radius of 1 m to 1000 km")
    if not 1 <= minutes <= 30:
        raise ValueError("a test runs 1 to 30 minutes")
    return {"af": af["afId"], "lat": lat, "lon": lon, "radius": r, "minutes": minutes, "interval": 2}


def job_yaml(p: dict, image: str, ns: str) -> str:
    """The Job: the AF listens on its pod's own address (the SenF sends the notifications there)."""
    args = [f"-senf=https://senf.{ns}.svc.cluster.local:{SBI_PORT}", "-cacert=/ca/ca.crt", "-listen=$(POD_IP):9000",
            f"-af={p['af']}", f"-lat={p['lat']}", f"-lon={p['lon']}", f"-radius={p['radius']}", "-mode=PERIODIC",
            f"-interval={p['interval']}", f"-delete-after={p['minutes']}m"]
    a = "\n".join(f"            - {x!r}".replace("'", '"') for x in args)
    return f"""apiVersion: batch/v1
kind: Job
metadata:
  name: {JOB}
  namespace: {ns}
  labels: {{app: {JOB}, app.kubernetes.io/part-of: tossi-core}}
spec:
  backoffLimit: 0
  activeDeadlineSeconds: {p['minutes'] * 60 + 120}
  ttlSecondsAfterFinished: 3600
  template:
    metadata:
      labels: {{app: {JOB}}}
    spec:
      restartPolicy: Never
      containers:
        - name: af
          image: {image}
          env:
            - name: POD_IP
              valueFrom: {{fieldRef: {{fieldPath: status.podIP}}}}
          args:
{a}
          volumeMounts:
            - {{name: ca, mountPath: /ca, readOnly: true}}
          resources:
            requests: {{cpu: 10m, memory: 16Mi}}
            limits: {{cpu: 200m, memory: 64Mi}}
      volumes:
        - name: ca
          secret: {{secretName: {CA_SECRET}, items: [{{key: ca.crt, path: ca.crt}}]}}
"""


_NOTE = re.compile(r"^(\d\d:\d\d:\d\d)\.\d+ notification \(([^)]*)\) corr=\S*( TERMINATED cause=\"([^\"]*)\")?(?: report=(\S+) objects=(\d+))?")
# "   0a1b2c3d  lat 28.610000 lon 77.230000 alt  120.0 m  +-5.0/3.0 m (95%)   40.0 km/h @090 deg  vert  0.0 km/h LEVEL"
_OBJ = re.compile(r"^\s+(\w{8})\s+lat ([-\d.]+) lon ([-\d.]+) alt\s+([-\d.]+) m"
                  r"(?:.*?\s([-\d.]+) km/h @(\d+) deg\s+vert\s+([-\d.]+) km/h\s*(\w*))?")


def read_log(text: str) -> dict:
    """The AF's output in a few fields: the subscription's answer, each notification (time, objects), the end."""
    out: dict = {"subscribed": None, "answer": "", "notifications": [], "ended": "", "errors": []}
    for line in (text or "").splitlines():
        if line.startswith("POST subscriptions -> "):
            code = line.split("-> ", 1)[1].split()[0]
            out["subscribed"] = code == "201"
            out["answer"] = line.split("-> ", 1)[1]
        elif m := _NOTE.match(line):
            out["notifications"].append({"at": m.group(1), "objects": int(m.group(6) or 0), "report": m.group(5) or "",
                                         "terminated": m.group(4) if m.group(3) else None, "positions": []})
        elif (m := _OBJ.match(line)) and out["notifications"]:
            pos = {"obj": m.group(1), "lat": float(m.group(2)), "lon": float(m.group(3)), "alt": float(m.group(4))}
            if m.group(5):                         # its speed (km/h), heading (degrees from north), vertical speed
                pos.update(speed_kmh=float(m.group(5)), heading_deg=int(m.group(6)), vspeed_kmh=float(m.group(7)),
                           vdir=m.group(8) or "")
            out["notifications"][-1]["positions"].append(pos)
        elif line.startswith("DELETE"):
            out["ended"] = "unsubscribed: " + line
        elif line.startswith("subscription ended by the SenF"):
            out["ended"] = "ended by the SenF"
        elif out["subscribed"] is False and line.strip() and not out["errors"]:
            out["errors"].append(line.strip()[:300])          # the SenF's problem details after a refused POST
        elif re.search(r"\b(dial|tls|x509|refused|no such host|Fatal)\b", line, re.I):
            out["errors"].append(line.strip()[:300])
    out["notifications"] = out["notifications"][-50:]
    return out
