# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# OCUDU (TOSSI-Foundation/OCUDU-RAN) for the ocudu-split chart. Same build as OCUDU-RAN's docker/Dockerfile —
# UHD + DPDK, every split binary — plus ZeroMQ, which the split-8 ZMQ radio and dev's Sionna channel link against
# but OCUDU-RAN's build stage does not install, and without its SBOM stages. Build context = an OCUDU-RAN checkout:
#   git clone -b dev https://github.com/TOSSI-Foundation/OCUDU-RAN.git && git -C OCUDU-RAN checkout a91a0f8e5
#   docker build -f deploy/ocudu/images/ocudu/Dockerfile --build-arg MARCH=<cpu> -t ocudu/ocudu:dev-a91a0f8e5 OCUDU-RAN
# MARCH: "native" when building on the machine that runs it, else the oldest CPU it must run on (e.g. x86-64-v3).
# Derived from OCUDU-RAN docker/Dockerfile (SPDX-License-Identifier: BSD-3-Clause-Open-MPI, Software Radio Systems).

ARG OS_VERSION=24.04
ARG UHD_VERSION=4.7.0.0
ARG DPDK_VERSION=24.11.2
ARG MARCH=native
ARG NUM_JOBS=""

FROM ubuntu:$OS_VERSION AS builder-base
ADD . /src
RUN /src/docker/scripts/install_dependencies.sh build && \
    /src/docker/scripts/install_uhd_dependencies.sh build && \
    /src/docker/scripts/install_dpdk_dependencies.sh build && \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git clang libzmq3-dev && \
    rm -rf /var/lib/apt/lists/*

FROM builder-base AS builder-rohc
ARG MARCH
ARG NUM_JOBS
RUN /src/docker/scripts/install_rohc_dependencies.sh build
RUN /src/docker/scripts/build_rohc.sh ${MARCH} ${NUM_JOBS}

FROM builder-base AS builder
ARG UHD_VERSION
ARG DPDK_VERSION
ARG MARCH
ARG NUM_JOBS
COPY --from=builder-rohc /opt/rohc /opt/rohc
RUN /src/docker/scripts/build_uhd.sh "${UHD_VERSION}" ${MARCH} ${NUM_JOBS} && \
    /src/docker/scripts/build_dpdk.sh "${DPDK_VERSION}" ${MARCH} ${NUM_JOBS}
# OCUDU fix: the standalone CU apps (ocu / ocucp / ocuup) never hand the remote-control metrics gateway to their
# CU-CP / CU-UP units (gnb and odu do), so any config with metrics.enable_json kills them at start: "Invalid remote
# server gateway for sending JSON metrics". Added only where missing; the build fails if it cannot be applied.
RUN cd /src && for f in apps/cu/cu.cpp apps/cu_cp/cu_cp.cpp apps/cu_up/cu_up.cpp; do \
      grep -q 'remote_metrics_gateway' "$f" || \
        sed -E -i 's#^( *)(o_cucp_deps|o_cuup_unit_deps)\.metrics_notifier( *)= &metrics_notifier_forwarder;#&\n\1\2.remote_metrics_gateway = remote_server_gateway;#' "$f"; \
      grep -q 'remote_metrics_gateway = remote_server_gateway' "$f" || { echo "CU metrics-gateway fix did not apply: $f"; exit 1; }; \
    done
ARG COMPILER=gcc
ARG EXTRA_CMAKE_ARGS=""
ENV ROHC_DIR=/opt/rohc
ENV UHD_DIR=/opt/uhd/${UHD_VERSION}
ENV DPDK_DIR=/opt/dpdk/${DPDK_VERSION}
RUN if [ -z "$NUM_JOBS" ]; then NUM_JOBS=$(nproc); fi && \
    /src/docker/scripts/builder.sh -c ${COMPILER} -m "-j${NUM_JOBS} ocu odu odu_split_8 odu_split_7_2 gnb gnb_split_8 gnb_split_7_2 ru_emulator" \
    -DBUILD_TESTING=False -DENABLE_UHD=On -DENABLE_DPDK=On -DENABLE_ZEROMQ=On -DMARCH=${MARCH} -DCMAKE_INSTALL_PREFIX=/opt/ocudu \
    ${EXTRA_CMAKE_ARGS} /src
# install the binaries only: OCUDU-RAN's `make install` builds every target, and dev's FAPI L1 (odu_low) links a
# prebuilt xSM library made for DPDK 25.11 (librte_eal.so.26) + libhugetlbfs — the FAPI split is not built here
RUN mkdir -p /opt/ocudu/bin && \
    install -m 755 /src/build/apps/cu/ocu             /opt/ocudu/bin/ocu           && \
    install -m 755 /src/build/apps/du/odu             /opt/ocudu/bin/odu           && \
    install -m 755 /src/build/apps/du_split_8/odu     /opt/ocudu/bin/odu_split_8   && \
    install -m 755 /src/build/apps/du_split_7_2/odu   /opt/ocudu/bin/odu_split_7_2 && \
    install -m 755 /src/build/apps/gnb/gnb            /opt/ocudu/bin/gnb           && \
    install -m 755 /src/build/apps/gnb_split_8/gnb    /opt/ocudu/bin/gnb_split_8   && \
    install -m 755 /src/build/apps/gnb_split_7_2/gnb  /opt/ocudu/bin/gnb_split_7_2

FROM ubuntu:$OS_VERSION
ARG UHD_VERSION
ARG DPDK_VERSION
COPY --from=builder /opt/rohc                 /opt/rohc
COPY --from=builder /opt/uhd/${UHD_VERSION}   /opt/uhd/${UHD_VERSION}
COPY --from=builder /opt/dpdk/${DPDK_VERSION} /opt/dpdk/${DPDK_VERSION}
COPY --from=builder /opt/ocudu                /usr/local
ADD docker/scripts/install_rohc_dependencies.sh /usr/local/etc/install_rohc_dependencies.sh
ADD docker/scripts/install_uhd_dependencies.sh  /usr/local/etc/install_uhd_dependencies.sh
ADD docker/scripts/install_dpdk_dependencies.sh /usr/local/etc/install_dpdk_dependencies.sh
ADD docker/scripts/install_dependencies.sh      /usr/local/etc/install_ocudu_dependencies.sh
ENV LD_LIBRARY_PATH=/opt/rohc/lib/:/opt/uhd/${UHD_VERSION}/lib/:/opt/uhd/${UHD_VERSION}/lib/x86_64-linux-gnu/:/opt/uhd/${UHD_VERSION}/lib/aarch64-linux-gnu/:/opt/dpdk/${DPDK_VERSION}/lib/:/opt/dpdk/${DPDK_VERSION}/lib/x86_64-linux-gnu/:/opt/dpdk/${DPDK_VERSION}/lib/aarch64-linux-gnu/
ENV PATH=$PATH:/opt/uhd/${UHD_VERSION}/bin/:/opt/dpdk/${DPDK_VERSION}/bin/
RUN /usr/local/etc/install_ocudu_dependencies.sh run && \
    /usr/local/etc/install_rohc_dependencies.sh run && \
    /usr/local/etc/install_uhd_dependencies.sh run && \
    /usr/local/etc/install_dpdk_dependencies.sh run && \
    DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libzmq5 curl ntpdate && \
    apt-get autoremove -y && apt-get clean && rm -rf /var/lib/apt/lists/*
# fail the build, not the pod, if a binary misses a runtime library
RUN for b in /usr/local/bin/ocu /usr/local/bin/odu /usr/local/bin/odu_split_8 /usr/local/bin/odu_split_7_2 \
             /usr/local/bin/gnb; do ldd "$b" | grep "not found" && { echo "missing libraries: $b"; exit 1; }; done; \
    ldd /usr/local/bin/odu | grep -q libzmq || { echo "odu built without ZeroMQ"; exit 1; }
