# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# The TossiKB server (the team's telco-kb REST API) as one self-contained image: its libraries AND its code, so any
# server runs it from the image alone (on five the code is mounted from disk). The knowledge itself is not in here: it
# comes as packs (build_packs.py), loaded on the server by the deploy agent (deploy_agent/kb_local.py).
#   docker build -f Dockerfile -t <registry>/tossikb:<version> <telco-kb source folder>
FROM python:3.10-slim
COPY deploy/kb-api/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --no-deps -r /tmp/requirements.lock \
 && useradd --uid 1000 --create-home kb
WORKDIR /telco-kb
COPY telco_kb telco_kb
COPY migrations migrations
COPY *.yaml ./
USER kb
ENV PYTHONPATH=/telco-kb PYTHONUNBUFFERED=1 TELCO_KB_DATA=/kb_data
EXPOSE 16080
CMD ["python", "-m", "telco_kb.serve", "rest", "--host", "0.0.0.0", "--port", "16080"]
