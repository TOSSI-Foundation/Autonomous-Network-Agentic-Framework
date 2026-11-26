# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The agents read subscribers where the UDR reads them: its own configuration names the MongoDB (live 2026-10-29:
TossiCore's UDR serves from the NMS's MongoDB while the core's namespace keeps an old copy)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import checks, tools  # noqa: E402

UDR = """configuration:
  mongodb:
    authKeysDbName: authentication
    authUrl: mongodb://mongodb-0.mongodb.tossi-nms.svc.cluster.local:27017/?replicaSet=rs0
    name: tossi
    url: mongodb://mongodb-0.mongodb.tossi-nms.svc.cluster.local:27017/?replicaSet=rs0
"""


def _udr(monkeypatch, cfg):
    monkeypatch.setattr(tools, "configmap_data", lambda n: {"udr-run.sh": "#!/bin/sh\nudr -cfg x", "udrcfg.yaml": cfg}
                        if n == "udr" and cfg else None)
    monkeypatch.setattr(checks, "_UDR_DB", {"t": 0.0, "m": {}})


def test_subscriber_reads_go_to_the_database_the_udr_names(monkeypatch):
    _udr(monkeypatch, UDR)
    assert checks.udr_mongo_uri("auth").startswith("mongodb://mongodb-0.mongodb.tossi-nms.")
    assert checks.udr_mongo_uri("data") == checks.udr_mongo_uri("auth")
    assert checks._mongos() == ["data", ""]                       # the NMS's database first, then the core's own


def test_one_database_under_two_spellings_is_read_once(monkeypatch):
    _udr(monkeypatch, UDR.replace("mongodb-0.mongodb.tossi-nms.svc.cluster.local", "mongodb-headless"))
    monkeypatch.setattr(tools, "NS", "aether-5gc")
    monkeypatch.delenv("TOSSICORE_MONGO_URI", raising=False)
    assert checks._mongos() == ["data"]                            # mongodb-headless = mongodb-headless.aether-5gc


def test_no_udr_configuration_reads_the_cores_database(monkeypatch):
    _udr(monkeypatch, None)
    assert checks.udr_mongo_uri("data") is None and checks._mongos() == [""]
