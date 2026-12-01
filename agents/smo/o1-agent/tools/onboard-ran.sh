#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# Onboards a RAN's Kubernetes cluster for the O1 integration agent. Run it ONCE, by the RAN's administrator, with
# cluster-admin rights (kubectl as admin):
#
#   ./onboard-ran.sh <api-server-url> [namespace]       e.g.  ./onboard-ran.sh https://192.168.1.117:6443
#
# It makes a namespace (default tossi-o1), an account that can work ONLY in that namespace, and prints a kubeconfig for that
# account on stdout. Paste it into the agent's "add a RAN" form. The account can: create, change and delete Deployments and
# Services, and read Pods, their log and their health API, in that one namespace. It cannot read Secrets, touch other
# namespaces, or do anything cluster-wide. Revoke it any time:  kubectl delete namespace tossi-o1
set -euo pipefail
server=${1:?"the API server's address, as the agent's server reaches it, e.g. https://192.168.1.117:6443"}
ns=${2:-tossi-o1}
sa=o1-agent

kubectl get ns "$ns" >/dev/null 2>&1 || kubectl create ns "$ns" >&2
kubectl -n "$ns" apply -f - >&2 <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: $sa}
---
apiVersion: v1
kind: Secret
metadata:
  name: $sa-token
  annotations: {kubernetes.io/service-account.name: $sa}
type: kubernetes.io/service-account-token
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $sa}
rules:
  - {apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]}
  - {apiGroups: [""], resources: ["services"], verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]}
  - {apiGroups: [""], resources: ["pods"], verbs: ["get", "list", "watch"]}
  - {apiGroups: [""], resources: ["pods/log", "pods/proxy"], verbs: ["get"]}
  - {apiGroups: [""], resources: ["events"], verbs: ["get", "list"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $sa}
subjects: [{kind: ServiceAccount, name: $sa}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $sa}
EOF

for _ in $(seq 1 20); do
  token=$(kubectl -n "$ns" get secret "$sa-token" -o jsonpath='{.data.token}' 2>/dev/null | base64 -d) && [ -n "$token" ] && break
  sleep 1
done
[ -n "${token:-}" ] || { echo "the account's token was not made" >&2; exit 1; }
ca=$(kubectl -n "$ns" get secret "$sa-token" -o jsonpath='{.data.ca\.crt}')
cat <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: ran
    cluster: {server: "$server", certificate-authority-data: $ca}
users:
  - name: $sa
    user: {token: $token}
contexts:
  - name: ran
    context: {cluster: ran, user: $sa, namespace: $ns}
current-context: ran
EOF
