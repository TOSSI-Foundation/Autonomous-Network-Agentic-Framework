# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Where the core keeps each kind of data in MongoDB, found by what a database holds, never by a fixed name.

Operator 2026-11-14: the agents read SD-Core's database names (sdcore, sdcore_smf, sdcore_amf, even aether) after the
core became TossiCore, whose databases are tossi, tossi_smf and tossi_amf. Every fact read from them was blind: the
SMF's sessions read as none, so no agent knew which gNB a phone's downlink goes to.

Each kind is known by a collection only that database has. TossiCore's own name is tried first; a database named in
the environment is used only when it exists (a stale name never blinds the agents again).
"""
from __future__ import annotations

import os

# kind -> (the collection that identifies it, the setting that may name it, TossiCore's own names first)
KINDS = {
    "nrf": ("NfProfile", "TOSSICORE_MONGO_DB", ("tossi",)),
    "smf": ("smf.data.smContext", "TOSSIANAF_SMF_DB", ("tossi_smf",)),
    "amf": ("amf.data.amfState", "TOSSIANAF_AMF_DB", ("tossi_amf",)),
    "udr": ("subscriptionData.authenticationData.authenticationSubscription", "TOSSIANAF_UDR_DB", ("tossi",)),
}
SYSTEM = ("admin", "config", "local")


def db_for(client, kind: str) -> str | None:
    """The database holding this kind of data, or None when no database here holds it."""
    coll, env, own = KINDS[kind]
    names = [n for n in client.list_database_names() if n not in SYSTEM]
    named = os.getenv(env, "").strip()
    if named in names:
        return named
    for n in [x for x in own if x in names] + [x for x in names if x not in own]:
        try:
            if coll in client[n].list_collection_names():
                return n
        except Exception:  # noqa: BLE001 — a database this user may not read: the next one
            continue
    return None


def default_name(kind: str) -> str:
    """TossiCore's own name for this kind (said when nothing holds it)."""
    return KINDS[kind][2][0]
