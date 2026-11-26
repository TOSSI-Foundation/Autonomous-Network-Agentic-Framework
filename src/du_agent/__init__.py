# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""du_agent — the TossiANAF agent for the OCUDU DU (`odu`: one binary, every split by config — split 8 over
ZeroMQ or a USRP, O-RAN split 7.2 Open Fronthaul, split 6 / FAPI).

Same skeleton as every TossiANAF agent (`server.run(DOMAIN)`). It perceives the DU from its real KPIs (Remote-Control
JSON metrics, plus the split-8 radio log line), its declared endpoints checked against the kernel, its logs, its
pod, and the HOST it runs on against what its split needs (hugepages, CPU pinning/isolation, CPU manager, governor,
radio NIC, VFs, UHD buffers, radio reachability, PTP). It heals its OWN faults in the `ocudu` namespace; host
faults are owned by infra-agent, which heals them live or tells the operator.
"""
