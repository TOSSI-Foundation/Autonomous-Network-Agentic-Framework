# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""cu_agent — the TossiANAF agent for the OCUDU CU (CU-CP + CU-UP: `ocu`, or `ocucp` / `ocuup`).

Same skeleton as every TossiANAF agent (`server.run(DOMAIN)`). It perceives the CU from its real KPIs (Remote-Control
JSON metrics), its declared endpoints (config) checked against the kernel (SCTP associations, owned addresses),
its logs and its pod; it diagnoses with the 3GPP + OCUDU skills; and it heals its OWN faults in the `ocudu`
namespace (it is an executor there). Host faults go to infra-agent; core faults stay with the core agents.
"""
