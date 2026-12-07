{{/* Names and labels. */}}
{{- define "mcp-gateway-guard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "mcp-gateway-guard.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "mcp-gateway-guard.labels" -}}
{{ include "mcp-gateway-guard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* The image: repository@digest when a digest is set, else repository:tag. */}}
{{- define "mcp-gateway-guard.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}

{{/* The Secret holding the bearer token. Exactly one of the two auth options. */}}
{{- define "mcp-gateway-guard.secretName" -}}
{{- if and .Values.auth.existingSecret .Values.auth.token -}}
{{- fail "set auth.existingSecret or auth.token, not both" -}}
{{- else if .Values.auth.existingSecret -}}
{{ .Values.auth.existingSecret }}
{{- else if .Values.auth.token -}}
{{ include "mcp-gateway-guard.fullname" . }}-auth
{{- else -}}
{{- fail "the gateway needs a bearer token: set auth.existingSecret (a Secret you manage) or auth.token" -}}
{{- end -}}
{{- end -}}

{{- define "mcp-gateway-guard.secretKey" -}}
{{- if .Values.auth.existingSecret -}}{{ .Values.auth.existingSecretKey }}{{- else -}}token{{- end -}}
{{- end -}}

{{- define "mcp-gateway-guard.configMapName" -}}
{{- .Values.config.existingConfigMap | default (printf "%s-config" (include "mcp-gateway-guard.fullname" .)) -}}
{{- end -}}
