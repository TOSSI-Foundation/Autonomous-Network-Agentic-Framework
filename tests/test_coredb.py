# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The core's databases are found by what they hold (live 2026-11-14: the agents read sdcore/sdcore_smf on a TossiCore
whose databases are tossi/tossi_smf: the SMF's sessions read as none)."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import coredb  # noqa: E402


class Client:
    def __init__(self, dbs: dict[str, list[str]]):
        self.dbs = dbs

    def list_database_names(self):
        return list(self.dbs)

    def __getitem__(self, name):
        colls = self.dbs[name]
        return type("Db", (), {"list_collection_names": lambda self: colls})()


TOSSICORE = Client({"admin": [], "config": [], "local": [], "nwdaf": ["x"], "tossi": ["NfProfile", "Subscriptions"],
                    "tossi_amf": ["amf.data.amfState"], "tossi_smf": ["smf.data.smContext", "counter"]})
SDCORE = Client({"admin": [], "sdcore": ["NfProfile"], "sdcore_smf": ["smf.data.smContext"],
                 "sdcore_amf": ["amf.data.amfState"]})


def test_tossicores_own_databases_are_found(monkeypatch):
    for k in ("TOSSICORE_MONGO_DB", "TOSSIANAF_SMF_DB", "TOSSIANAF_AMF_DB"):
        monkeypatch.delenv(k, raising=False)
    assert [coredb.db_for(TOSSICORE, k) for k in ("nrf", "smf", "amf")] == ["tossi", "tossi_smf", "tossi_amf"]


def test_another_core_is_found_by_what_it_holds_too(monkeypatch):
    for k in ("TOSSICORE_MONGO_DB", "TOSSIANAF_SMF_DB", "TOSSIANAF_AMF_DB"):
        monkeypatch.delenv(k, raising=False)
    assert [coredb.db_for(SDCORE, k) for k in ("nrf", "smf", "amf")] == ["sdcore", "sdcore_smf", "sdcore_amf"]


def test_a_named_database_that_does_not_exist_never_blinds_the_agents(monkeypatch):
    monkeypatch.setenv("TOSSIANAF_SMF_DB", "sdcore_smf")                 # a stale name from before the rename
    assert coredb.db_for(TOSSICORE, "smf") == "tossi_smf"
    monkeypatch.setenv("TOSSIANAF_SMF_DB", "tossi_smf")
    assert coredb.db_for(TOSSICORE, "smf") == "tossi_smf"


def test_nothing_holding_it_is_none_and_said_by_tossicores_name(monkeypatch):
    monkeypatch.delenv("TOSSIANAF_UDR_DB", raising=False)
    assert coredb.db_for(TOSSICORE, "udr") is None and coredb.default_name("udr") == "tossi"
