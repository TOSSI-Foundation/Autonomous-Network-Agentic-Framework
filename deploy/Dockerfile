# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Build from the tossi-anaf/ folder (the agents repo root):
#   docker build -f deploy/Dockerfile -t tossi-anaf-agents:0.1 .
FROM python:3.12-slim

# base A2A SDK + A2A-T SDK (both on PyPI) + agent runtime deps
RUN pip install --no-cache-dir \
      a2a-sdk a2a-t-sdk "workflow-exec-engine==0.1.0" uvicorn httpx starlette sse-starlette python-dotenv \
      "kubernetes>=29" openai jsonschema protobuf grpcio pydantic \
      "pymilvus>=2.4,<2.6" loguru

# kubectl (reliable pod exec: mongosh / bessctl) + util-linux (nsenter — the INFRA agent uses it to
# reach the host node for crictl / kubelet ops; harmless/unused in the namespace-scoped agents).
# the kubectl of the image's own CPU (amd64 or arm64: Docker sets TARGETARCH; the DGX Spark is arm64, 12-14)
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates util-linux \
    && curl -sSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/v1.24.17/bin/linux/${TARGETARCH}/kubectl" \
    && chmod +x /usr/local/bin/kubectl \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

# read-only MongoDB client: the CP agent reads replica-set state / counts directly over the network
# (its service account has no pods/exec, and perception must not need exec). Separate layer = cache-friendly.
RUN pip install --no-cache-dir "pymongo>=4.6,<5" "drain3>=0.9.11"

# the OCUDU agents read the CU/DU's JSON metrics and send remote commands over OCUDU's Remote-Control WebSocket
RUN pip install --no-cache-dir "websocket-client>=1.7,<2"

# inject TossiANAF's structured Task-T scenarios (slot schema + template + catalog) into the a2a_t SDK,
# so our actionable ops (e.g. upf-scale) are first-class, slot-validated A2A-T Task-T
COPY deploy/inject_taskt.py /tmp/inject_taskt.py
RUN python /tmp/inject_taskt.py

# the agents + reused sample common/
COPY src /opt/app/src
COPY env.example /opt/app/.env

ENV PYTHONPATH=/opt/app/src
WORKDIR /opt/app
# AGENT_MODULE = tossicore_cp_agent | tossicore_upf_agent | master_agent
ENV AGENT_MODULE=tossicore_cp_agent
ENTRYPOINT ["sh","-c","exec python -m ${AGENT_MODULE}"]
