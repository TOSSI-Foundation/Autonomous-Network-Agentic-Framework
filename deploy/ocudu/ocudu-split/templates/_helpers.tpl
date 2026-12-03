{{/* SPDX-FileCopyrightText: 2026 TOSSI Foundation */}}
{{/* SPDX-License-Identifier: Apache-2.0 */}}
{{- define "ocudu.labels" -}}
app.kubernetes.io/part-of: ocudu
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{/* The CU's N2 / N3 address: its RAN-network address, else the pod's own IP (filled in when it starts). */}}
{{- define "ocudu.ranAddr" -}}
{{- if eq .Values.ranNetwork.type "multus" -}}
{{- regexReplaceAll "/.*$" (required "ranNetwork.multus.address is required when ranNetwork.type=multus" .Values.ranNetwork.multus.address) "" -}}
{{- else if eq .Values.ranNetwork.type "none" -}}
__POD_IP__
{{- else -}}
{{- fail (printf "ranNetwork.type must be none or multus, not %q" .Values.ranNetwork.type) -}}
{{- end -}}
{{- end }}

{{/* The CU's N2 address: the RAN network's unless ranNetwork.n2=pod (then the pod network, like F1). */}}
{{- define "ocudu.n2Addr" -}}
{{- if and (eq .Values.ranNetwork.type "multus") (eq (default "ran" .Values.ranNetwork.n2) "ran") -}}
{{- include "ocudu.ranAddr" . -}}
{{- else if has (default "ran" .Values.ranNetwork.n2) (list "ran" "pod") -}}
__POD_IP__
{{- else -}}
{{- fail (printf "ranNetwork.n2 must be ran or pod, not %q" .Values.ranNetwork.n2) -}}
{{- end -}}
{{- end }}

{{- define "ocudu.ranNad" -}}
{{- default (printf "%s-ran" .Values.cu.name) .Values.ranNetwork.multus.existing -}}
{{- end }}

{{- define "ocudu.svcHost" -}}
{{- printf "%s.%s.svc" .name .ns -}}
{{- end }}

{{- define "ocudu.plmn" -}}
{{- $p := toString .Values.plmn -}}
{{- if not (regexMatch "^[0-9]{5,6}$" $p) -}}
{{- fail (printf "plmn must be a quoted 5-6 digit string such as \"00101\", got %q" $p) -}}
{{- end -}}
{{- $p -}}
{{- end }}

{{/* Start an NF: fill the pod's own IP into its config, keep the result at the path the TossiANAF agent reads, run. */}}
{{- define "ocudu.start" -}}
- /bin/sh
- -c
- sed "s/__POD_IP__/${POD_IP}/g" /etc/ocudu/{{ .file }} > /tmp/{{ .file }} && exec {{ .binary }} -c /tmp/{{ .file }}
{{- end }}

{{- define "ocudu.podIPEnv" -}}
- name: POD_IP
  valueFrom: {fieldRef: {fieldPath: status.podIP}}
{{- end }}
