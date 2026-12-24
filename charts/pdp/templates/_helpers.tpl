{{/*
Selector labels
*/}}
{{- define "pdp.selectorLabels" -}}
app: permitio-pdp
{{- end }}

{{/*
Common labels
*/}}
{{- define "pdp.labels" -}}
{{ include "pdp.selectorLabels" . }}
{{- with .Values.labels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Fail on API key settings that contradict each other or that a template would misread
*/}}
{{- define "pdp.validateApiKeySource" -}}
{{- $userProvidedSecret := .Values.pdp.userProvidedSecret | default false -}}
{{- if not (kindIs "bool" $userProvidedSecret) -}}
{{- fail (printf "pdp.userProvidedSecret must be true or false, got the %s %q. A quoted \"false\" counts as set and would drop PDP_API_KEY." (kindOf $userProvidedSecret) (toString $userProvidedSecret)) -}}
{{- end -}}
{{- if and $userProvidedSecret .Values.pdp.existingApiKeySecret -}}
{{- fail "pdp.userProvidedSecret and pdp.existingApiKeySecret cannot both be set: existingApiKeySecret makes the chart read PDP_API_KEY from that Secret, userProvidedSecret makes it read no Secret at all. Unset one of them." -}}
{{- end -}}
{{- end }}

{{/*
Fail on pod settings that a template would misread rather than render
*/}}
{{- define "pdp.validatePodValues" -}}
{{- $automount := .Values.pdp.automountServiceAccountToken -}}
{{- if not (or (kindIs "invalid" $automount) (kindIs "bool" $automount)) -}}
{{- fail (printf "pdp.automountServiceAccountToken must be true or false, got the %s %q. A quoted \"false\" would be ignored and leave the token mounted." (kindOf $automount) (toString $automount)) -}}
{{- end -}}
{{- $grace := .Values.pdp.terminationGracePeriodSeconds -}}
{{- if not (kindIs "invalid" $grace) -}}
{{- $isNumber := or (kindIs "int" $grace) (kindIs "int64" $grace) (kindIs "float64" $grace) -}}
{{- if not (and $isNumber (ge (float64 $grace) 0.0) (eq (float64 $grace) (floor $grace))) -}}
{{- fail (printf "pdp.terminationGracePeriodSeconds must be a whole number of seconds, 0 or more, got the %s %q." (kindOf $grace) (toString $grace)) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
"true" when the offline backup's volume can be mounted by several pods at once
*/}}
{{- define "pdp.offlineBackupIsShared" -}}
{{- $persistence := (.Values.offlineMode | default dict).persistence | default dict -}}
{{- has "ReadWriteMany" ($persistence.accessModes | default list) -}}
{{- end }}

{{/*
"true" when pdp.pdpEnvs sets how many failed health checks the PDP's policy process may have in a row
*/}}
{{- define "pdp.setsFailureThreshold" -}}
{{- $set := false -}}
{{- range .Values.pdp.pdpEnvs -}}
{{- if eq .name "PDP_HORIZON_HEALTH_CHECK_FAILURE_THRESHOLD" -}}{{- $set = true -}}{{- end -}}
{{- end -}}
{{- $set -}}
{{- end }}

{{/*
Fail on offline mode settings that contradict each other or that a template would misread
*/}}
{{- define "pdp.validateOfflineMode" -}}
{{- $offlineMode := .Values.offlineMode | default dict -}}
{{- $persistence := $offlineMode.persistence | default dict -}}
{{- range $name, $value := dict "offlineMode.enabled" $offlineMode.enabled "offlineMode.persistence.enabled" $persistence.enabled -}}
{{- if not (or (kindIs "invalid" $value) (kindIs "bool" $value)) -}}
{{- fail (printf "%s must be true or false, got the %s %q. A quoted \"false\" would turn it on." $name (kindOf $value) (toString $value)) -}}
{{- end -}}
{{- end -}}
{{- if and $persistence.enabled (not $offlineMode.enabled) -}}
{{- fail "offlineMode.persistence.enabled needs offlineMode.enabled: without offline mode the PDP writes no backup to keep." -}}
{{- end -}}
{{- if $offlineMode.enabled -}}
{{- range .Values.pdp.pdpEnvs -}}
{{- if has .name (list "PDP_ENABLE_OFFLINE_MODE" "PDP_OFFLINE_MODE_BACKUP_DIR") -}}
{{- fail (printf "pdp.pdpEnvs sets %s, which offlineMode.enabled takes care of: the chart turns offline mode on and mounts a volume at the default backup directory. Remove it from pdp.pdpEnvs." .name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $persistence.enabled -}}
{{- if and (gt (.Values.pdp.replicas | int) 1) (ne (include "pdp.offlineBackupIsShared" .) "true") -}}
{{- fail (printf "offlineMode.persistence keeps one backup, and pdp.replicas is %d. Set pdp.replicas to 1, or turn offlineMode.persistence.enabled off, so that each replica keeps its own backup for the life of its pod. Replicas can share a volume only if its claim was created with ReadWriteMany: the access modes of an existing claim cannot be changed." (.Values.pdp.replicas | int)) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Get the secret name for the API key
*/}}
{{- define "pdp.secretName" -}}
{{- if .Values.pdp.existingApiKeySecret -}}
{{- .Values.pdp.existingApiKeySecret.name -}}
{{- else -}}
permitio-pdp-secret
{{- end -}}
{{- end }}

{{/*
Get the secret key for the API key
*/}}
{{- define "pdp.secretKey" -}}
{{- if .Values.pdp.existingApiKeySecret -}}
{{- .Values.pdp.existingApiKeySecret.key -}}
{{- else -}}
ApiKey
{{- end -}}
{{- end }}
