# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
pfcp.py — the PFCP (3GPP TS 29.244) vocabulary the agents read in NF logs: what a Cause value MEANS (§8.2.1) and the
words the NFs use for "the SMF side and the UPF hold no PFCP association". Spec facts, never what to do about them.
"""
from __future__ import annotations

import re

# TS 29.244 §8.2.1, Table 8.2.1-1
CAUSES = {1: "Request accepted", 2: "More Usage Report to send", 64: "Request rejected (reason not specified)",
          65: "Session context not found", 66: "Mandatory IE missing", 67: "Conditional IE missing",
          68: "Invalid length", 69: "Mandatory IE incorrect", 70: "Invalid Forwarding Policy",
          71: "Invalid F-TEID allocation option", 72: "No established PFCP Association",
          73: "Rule creation/modification Failure", 74: "PFCP entity in congestion", 75: "No resources available",
          76: "Service not supported", 77: "System failure", 78: "Redirection Requested",
          79: "All dynamic addresses are occupied"}


def cause(code) -> str:
    """'No established PFCP Association' for 72; the code itself when it is not a known value."""
    try:
        return CAUSES.get(int(code), f"cause {code}")
    except (TypeError, ValueError):
        return str(code)


# the NFs' own words for "no PFCP association": the SMF's 'UPF not associated in DataPath' / 'upf not associate with
# smf', its datapath errors, and PFCP cause 72 however it is printed ('rejected with cause [72]')
NOT_ASSOCIATED = re.compile(r"UPF not associated?|upf not associate|datapath not found|data ?path error|"
                            r"no established pfcp association|rejected with cause \[72\]", re.I)
