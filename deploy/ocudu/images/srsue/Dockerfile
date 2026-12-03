# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# srsUE (srsRAN_4G) with the ZeroMQ radio only — the soft UE for OCUDU split-8 tests without hardware.
#   docker build -t srsue:23.11 deploy/ocudu/images/srsue
# AUTO_DETECT_ISA=ON tunes the build to the build machine's CPU (fast, but the image then needs a CPU with the same
# instruction sets); OFF builds a portable image.
ARG OS_VERSION=22.04

FROM ubuntu:${OS_VERSION} AS build
ARG SRSRAN_4G_REF=release_23_11
ARG AUTO_DETECT_ISA=ON
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential cmake git ca-certificates pkg-config \
        libfftw3-dev libmbedtls-dev libboost-program-options-dev libconfig++-dev libsctp-dev libzmq3-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${SRSRAN_4G_REF} https://github.com/srsran/srsRAN_4G.git /src
WORKDIR /src/build
RUN cmake .. -DCMAKE_BUILD_TYPE=Release \
        -DENABLE_SRSENB=OFF -DENABLE_SRSEPC=OFF -DENABLE_SRSUE=ON \
        -DENABLE_UHD=OFF -DENABLE_BLADERF=OFF -DENABLE_SOAPYSDR=OFF -DENABLE_ZEROMQ=ON -DENABLE_RF_PLUGINS=OFF \
        -DAUTO_DETECT_ISA=${AUTO_DETECT_ISA} -DENABLE_WERROR=OFF \
    && make -j"$(nproc)" srsue

FROM ubuntu:${OS_VERSION}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libfftw3-single3 libmbedcrypto7 libboost-program-options1.74.0 libconfig++9v5 libsctp1 libzmq5 \
        iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/srsue/src/srsue /usr/local/bin/srsue
ENTRYPOINT ["srsue"]
