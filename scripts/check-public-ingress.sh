#!/usr/bin/env bash
# Fail unless exactly one running container exposes the public Veriforge/MergeVet
# Traefik routers and its labels route both hosts correctly. Duplicate ingress
# stacks make HTML and hashed bundles alternate between builds, stranding
# clients on the boot fallback.
set -euo pipefail
label_key_valid() {
  case "$1" in
    ''|*[!A-Za-z0-9._/-]*) return 1 ;;
  esac
  return 0
}
label_for() {
  local id="$1" key="$2" value keys k lkey
  if ! label_key_valid "$key"; then
    return 1
  fi
  if ! value=$(docker inspect "$id" --format "{{index .Config.Labels \"$key\"}}"); then
    return 1
  fi
  if [ "$value" != "<no value>" ]; then
    printf '%s' "$value"
    return 0
  fi
  if ! keys=$(docker inspect "$id" --format '{{range $k, $v := .Config.Labels}}{{printf "%s\n" $k}}{{end}}'); then
    return 1
  fi
  lkey=$(lower_ascii "$key")
  value=""
  while IFS= read -r k; do
    if [ -z "$k" ]; then
      continue
    fi
    if [ "$(lower_ascii "$k")" = "$lkey" ]; then
      if ! label_key_valid "$k"; then
        return 1
      fi
      if ! value=$(docker inspect "$id" --format "{{index .Config.Labels \"$k\"}}"); then
        return 1
      fi
      if [ "$value" = "<no value>" ]; then
        value=""
      fi
      break
    fi
  done <<< "$keys"
  printf '%s' "$value"
}
sanitize() {
  local value="$1"
  value=${value//$'\n'/\\n}
  value=${value//$'\r'/\\r}
  value=${value//$'\t'/\\t}
  value=$(printf '%s' "$value" | LC_ALL=C tr -cd '\040-\176')
  printf '%s' "${value:0:240}"
}
normalize_ws() {
  local value
  value=$(printf '%s' "$1" | tr -s '[:space:]' ' ')
  value=${value# }
  value=${value% }
  printf '%s' "$value"
}
if ! running=$(docker ps -q); then
  echo "FAIL: docker ps failed" >&2
  exit 1
fi
if [ -z "$running" ]; then
  echo "FAIL: docker ps returned no running containers" >&2
  exit 1
fi
expected_rule_keys=(
  "traefik.http.routers.veriforge-https.rule"
  "traefik.http.routers.veriforge-http.rule"
  "traefik.http.routers.veriforge-legacy-https.rule"
  "traefik.http.routers.veriforge-legacy-http.rule"
  "traefik.http.routers.veriforge-legacy-auth-https.rule"
  "traefik.http.routers.veriforge-legacy-auth-http.rule"
)
lower_ascii() {
  printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'
}
rule_byte_len() {
  printf '%s' "$1" | wc -c | tr -d '[:space:]'
}
claims_public_hosts() {
  local rule_lower
  rule_lower=$(lower_ascii "$1")
  if [[ "$rule_lower" =~ (^|[^a-z0-9.-])veriforge\.sieralabs\.com\.?($|[^a-z0-9.-]) ]]; then
    return 0
  fi
  if [[ "$rule_lower" =~ (^|[^a-z0-9.-])mergevet\.com\.?($|[^a-z0-9.-]) ]]; then
    return 0
  fi
  return 1
}
rule_skip_ws() {
  local ch
  while [ "$PARSE_POS" -lt "$PARSE_LEN" ]; do
    ch="${RULE_TEXT:$PARSE_POS:1}"
    case "$ch" in
      ' '|$'\t'|$'\n'|$'\r') PARSE_POS=$((PARSE_POS + 1)) ;;
      *) break ;;
    esac
  done
}
rule_parse_literal() {
  local q ch nxt lit rest consumed
  rule_skip_ws
  q="${RULE_TEXT:$PARSE_POS:1}"
  case "$q" in
    '`')
      PARSE_POS=$((PARSE_POS + 1))
      rest="${RULE_TEXT:$PARSE_POS}"
      case "$rest" in
        *'`'*)
          PARSE_LITERAL="${rest%%'`'*}"
          consumed=$(( ${#PARSE_LITERAL} + 1 ))
          PARSE_POS=$((PARSE_POS + consumed))
          return 0
          ;;
        *)
          PARSE_OK=0
          return 1
          ;;
      esac
      ;;
    '"')
      PARSE_POS=$((PARSE_POS + 1))
      lit=""
      while [ "$PARSE_POS" -lt "$PARSE_LEN" ]; do
        ch="${RULE_TEXT:$PARSE_POS:1}"
        if [ "$ch" = '\' ]; then
          nxt="${RULE_TEXT:$((PARSE_POS + 1)):1}"
          if [ -z "$nxt" ]; then
            PARSE_OK=0
            return 1
          fi
          lit="${lit}\\${nxt}"
          PARSE_POS=$((PARSE_POS + 2))
          continue
        fi
        if [ "$ch" = '"' ]; then
          PARSE_POS=$((PARSE_POS + 1))
          PARSE_LITERAL="$lit"
          return 0
        fi
        lit="${lit}${ch}"
        PARSE_POS=$((PARSE_POS + 1))
      done
      PARSE_OK=0
      return 1
      ;;
    *)
      PARSE_OK=0
      return 1
      ;;
  esac
}
rule_parse_matcher() {
  local start name ch args=0 all_literal=1
  rule_skip_ws
  start=$PARSE_POS
  while [ "$PARSE_POS" -lt "$PARSE_LEN" ]; do
    ch="${RULE_TEXT:$PARSE_POS:1}"
    case "$ch" in
      [a-z0-9_]) PARSE_POS=$((PARSE_POS + 1)) ;;
      *) break ;;
    esac
  done
  name="${RULE_TEXT:$start:$((PARSE_POS - start))}"
  if [ -z "$name" ] || [ "${RULE_TEXT:$PARSE_POS:1}" != '(' ]; then
    PARSE_OK=0
    PARSE_SCOPED=0
    return 0
  fi
  PARSE_POS=$((PARSE_POS + 1))
  while :; do
    rule_skip_ws
    ch="${RULE_TEXT:$PARSE_POS:1}"
    if [ "$ch" = ')' ]; then
      PARSE_POS=$((PARSE_POS + 1))
      break
    fi
    if ! rule_parse_literal; then
      PARSE_SCOPED=0
      return 0
    fi
    args=$((args + 1))
    if [ -z "$PARSE_LITERAL" ]; then
      all_literal=0
    fi
    case "$PARSE_LITERAL" in
      *'*'*|*'\'*) all_literal=0 ;;
    esac
    rule_skip_ws
    ch="${RULE_TEXT:$PARSE_POS:1}"
    if [ "$ch" = ',' ]; then
      PARSE_POS=$((PARSE_POS + 1))
      continue
    fi
    if [ "$ch" = ')' ]; then
      PARSE_POS=$((PARSE_POS + 1))
      break
    fi
    PARSE_OK=0
    PARSE_SCOPED=0
    return 0
  done
  if [ "$name" = "host" ] && [ "$all_literal" -eq 1 ] && [ "$args" -gt 0 ]; then
    PARSE_SCOPED=1
  else
    PARSE_SCOPED=0
  fi
}
rule_parse_unary() {
  local ch
  PARSE_DEPTH=$((PARSE_DEPTH + 1))
  if [ "$PARSE_DEPTH" -gt 64 ]; then
    PARSE_DEPTH=$((PARSE_DEPTH - 1))
    PARSE_OK=0
    PARSE_SCOPED=0
    return 0
  fi
  rule_skip_ws
  ch="${RULE_TEXT:$PARSE_POS:1}"
  case "$ch" in
    '!')
      PARSE_POS=$((PARSE_POS + 1))
      rule_parse_unary
      PARSE_SCOPED=0
      PARSE_DEPTH=$((PARSE_DEPTH - 1))
      return 0
      ;;
    '(')
      PARSE_POS=$((PARSE_POS + 1))
      rule_parse_or
      rule_skip_ws
      if [ "${RULE_TEXT:$PARSE_POS:1}" = ')' ]; then
        PARSE_POS=$((PARSE_POS + 1))
      else
        PARSE_OK=0
        PARSE_SCOPED=0
      fi
      PARSE_DEPTH=$((PARSE_DEPTH - 1))
      return 0
      ;;
  esac
  rule_parse_matcher
  PARSE_DEPTH=$((PARSE_DEPTH - 1))
}
rule_parse_and() {
  local left
  rule_parse_unary
  left=$PARSE_SCOPED
  while :; do
    rule_skip_ws
    if [ "${RULE_TEXT:$PARSE_POS:2}" != '&&' ]; then
      break
    fi
    PARSE_POS=$((PARSE_POS + 2))
    rule_parse_unary
    if [ "$left" -eq 1 ] || [ "$PARSE_SCOPED" -eq 1 ]; then
      left=1
    else
      left=0
    fi
  done
  PARSE_SCOPED=$left
}
rule_parse_or() {
  local left
  rule_parse_and
  left=$PARSE_SCOPED
  while :; do
    rule_skip_ws
    if [ "${RULE_TEXT:$PARSE_POS:2}" != '||' ]; then
      break
    fi
    PARSE_POS=$((PARSE_POS + 2))
    rule_parse_and
    if [ "$left" -eq 1 ] && [ "$PARSE_SCOPED" -eq 1 ]; then
      left=1
    else
      left=0
    fi
  done
  PARSE_SCOPED=$left
}
rule_is_definitely_host_scoped() {
  RULE_TEXT=$(lower_ascii "$1")
  PARSE_POS=0
  PARSE_LEN=${#RULE_TEXT}
  PARSE_OK=1
  PARSE_SCOPED=0
  PARSE_DEPTH=0
  PARSE_LITERAL=""
  rule_parse_or
  rule_skip_ws
  if [ "$PARSE_OK" -ne 1 ] || [ "$PARSE_POS" -ne "$PARSE_LEN" ]; then
    return 1
  fi
  if [ "$PARSE_SCOPED" -eq 1 ]; then
    return 0
  fi
  return 1
}
tcp_rule_is_definitely_host_scoped() {
  local rule_lower
  rule_lower=$(lower_ascii "$1")
  case "$rule_lower" in
    *'*'*) return 1 ;;
  esac
  if [[ "$rule_lower" =~ ^[[:space:]]*hostsni\([[:space:]]*\`[^\`]+\`[[:space:]]*(,[[:space:]]*\`[^\`]+\`[[:space:]]*)*\)[[:space:]]*$ ]]; then
    return 0
  fi
  return 1
}
uint_ge() {
  local a="$1" b="$2"
  if [ "${#a}" -ne "${#b}" ]; then
    if [ "${#a}" -gt "${#b}" ]; then
      return 0
    fi
    return 1
  fi
  [[ ! "$a" < "$b" ]]
}
router_public_entrypoints() {
  local id="$1" router="$2" proto="${3:-http}" eps="" ep result=""
  local -a ep_list=()
  if ! eps=$(label_for "$id" "traefik.${proto}.routers.${router}.entrypoints"); then
    return 1
  fi
  eps=$(printf '%s' "$eps" | tr -d '[:space:]')
  if [ -z "$eps" ]; then
    printf 'http,https'
    return 0
  fi
  IFS=',' read -r -a ep_list <<< "$eps"
  for ep in "${ep_list[@]}"; do
    case "$ep" in
      http|https) result="${result},${ep}" ;;
    esac
  done
  printf '%s' "${result#,}"
}
router_effective_priority() {
  local id="$1" router="$2" rule_val="$3" p sign="+"
  if ! p=$(label_for "$id" "traefik.http.routers.${router}.priority"); then
    return 1
  fi
  p=$(printf '%s' "$p" | tr -d '[:space:]')
  if [ -z "$p" ]; then
    rule_byte_len "$rule_val"
    return 0
  fi
  if [[ "$p" =~ ^[+-]?[0-9]+$ ]]; then
    case "$p" in
      -*) sign="-" ;;
    esac
    p=$(printf '%s' "$p" | sed -E 's/^[+-]?0*//')
    if [ -z "$p" ]; then
      rule_byte_len "$rule_val"
    elif [ "$sign" = "-" ]; then
      printf -- '-%s' "$p"
    else
      printf '%s' "$p"
    fi
    return 0
  fi
  printf '99999999999999999999'
  return 0
}
holder_count=0
holder_ids=""
while IFS= read -r id; do
  if [ -z "$id" ]; then
    continue
  fi
  if ! label_keys=$(docker inspect "$id" --format '{{range $k, $v := .Config.Labels}}{{printf "%s\n" $k}}{{end}}'); then
    echo "FAIL: docker inspect failed listing labels for container ${id}" >&2
    exit 1
  fi
  claims=0
  while IFS= read -r key; do
    case "$(lower_ascii "$key")" in
      traefik.http.routers.*.rule|traefik.tcp.routers.*.rule)
        if ! value=$(label_for "$id" "$key"); then
          echo "FAIL: docker inspect failed for container ${id} label $(sanitize "$key")" >&2
          exit 1
        fi
        if claims_public_hosts "$value"; then
          claims=1
        fi
        ;;
    esac
  done <<< "$label_keys"
  for key in "${expected_rule_keys[@]}"; do
    if ! value=$(label_for "$id" "$key"); then
      echo "FAIL: docker inspect failed for container ${id} label $(sanitize "$key")" >&2
      exit 1
    fi
    if [ -n "$value" ]; then
      claims=1
      break
    fi
  done
  if [ "$claims" -eq 1 ]; then
    holder_count=$((holder_count + 1))
    holder_ids="${holder_ids}${id}"$'\n'
  fi
done <<< "$running"
if [ "$holder_count" -ne 1 ]; then
  echo "FAIL: ${holder_count} containers claim public Veriforge/MergeVet routers (expected 1):" >&2
  while IFS= read -r id; do
    if [ -z "$id" ]; then
      continue
    fi
    docker inspect "$id" --format '  {{.Name}}' | sed 's|^  /|  |' >&2
  done <<< "$holder_ids"
  exit 1
fi
holder="${holder_ids%%$'\n'*}"
name=$(docker inspect "$holder" --format "{{.Name}}" | sed "s|^/||")
failed=0
require_list_exact() {
  local key="$1" expected="$2" value normalized
  if ! value=$(label_for "$holder" "$key"); then
    echo "FAIL: docker inspect failed for ${name} label $(sanitize "$key")" >&2
    failed=1
    return
  fi
  normalized=$(printf '%s' "$value" | tr -d '[:space:]')
  if [ "$normalized" != "$expected" ]; then
    echo "FAIL: ${name} label $(sanitize "$key") must list $(sanitize "$expected") (got: $(sanitize "$value"))" >&2
    failed=1
  fi
}
require_exact() {
  local key="$1" expected="$2" value
  if ! value=$(label_for "$holder" "$key"); then
    echo "FAIL: docker inspect failed for ${name} label $(sanitize "$key")" >&2
    failed=1
    return
  fi
  if [ "$value" != "$expected" ]; then
    echo "FAIL: ${name} label $(sanitize "$key") must equal $(sanitize "$expected") (got: $(sanitize "$value"))" >&2
    failed=1
  fi
}
require_rule() {
  local key="$1" expected="$2" value
  if ! value=$(label_for "$holder" "$key"); then
    echo "FAIL: docker inspect failed for ${name} label $(sanitize "$key")" >&2
    failed=1
    return
  fi
  if [ "$(normalize_ws "$value")" != "$expected" ]; then
    echo "FAIL: ${name} label $(sanitize "$key") must equal $(sanitize "$expected") (got: $(sanitize "$value"))" >&2
    failed=1
  fi
}
require_priority_below() {
  local key="$1" rule_key="$2" limit="$3" value rule_val rule_len
  if ! value=$(label_for "$holder" "$key"); then
    echo "FAIL: docker inspect failed for ${name} label $(sanitize "$key")" >&2
    failed=1
    return
  fi
  if ! rule_val=$(label_for "$holder" "$rule_key"); then
    echo "FAIL: docker inspect failed for ${name} label ${rule_key}" >&2
    failed=1
    return
  fi
  value=$(printf '%s' "$value" | tr -d '[:space:]')
  if [ -z "$value" ] || [[ "$value" =~ ^[+-]?0+$ ]]; then
    rule_len=$(rule_byte_len "$rule_val")
    if uint_ge "$rule_len" "$limit"; then
      echo "FAIL: ${name} label $(sanitize "$key") has no explicit priority and default rule-length priority ${rule_len} is not below ${limit}" >&2
      failed=1
    fi
    return
  fi
  if ! [[ "$value" =~ ^[1-9][0-9]*$ ]] || uint_ge "$value" "$limit"; then
    echo "FAIL: ${name} label $(sanitize "$key") must be a priority below ${limit} so the redirect routers win (got: $(sanitize "$value"))" >&2
    failed=1
  fi
}
dual_host_rule='Host(`veriforge.sieralabs.com`) || Host(`mergevet.com`)'
legacy_rule='Host(`veriforge.sieralabs.com`) && !PathPrefix(`/v1/`) && !Path(`/v1`) && !Path(`/healthz`)'
auth_rule='Host(`veriforge.sieralabs.com`) && (Path(`/v1/auth/github/start`) || Path(`/v1/auth/github/callback`))'
require_rule "traefik.http.routers.veriforge-https.rule" "$dual_host_rule"
require_rule "traefik.http.routers.veriforge-http.rule" "$dual_host_rule"
require_rule "traefik.http.routers.veriforge-legacy-https.rule" "$legacy_rule"
require_rule "traefik.http.routers.veriforge-legacy-http.rule" "$legacy_rule"
require_rule "traefik.http.routers.veriforge-legacy-auth-https.rule" "$auth_rule"
require_rule "traefik.http.routers.veriforge-legacy-auth-http.rule" "$auth_rule"
require_priority_below "traefik.http.routers.veriforge-https.priority" "traefik.http.routers.veriforge-https.rule" 100
require_priority_below "traefik.http.routers.veriforge-http.priority" "traefik.http.routers.veriforge-http.rule" 100
if ! holder_http_rule=$(label_for "$holder" "traefik.http.routers.veriforge-http.rule"); then
  echo "FAIL: docker inspect failed for ${name} label traefik.http.routers.veriforge-http.rule" >&2
  exit 1
fi
if ! holder_https_rule=$(label_for "$holder" "traefik.http.routers.veriforge-https.rule"); then
  echo "FAIL: docker inspect failed for ${name} label traefik.http.routers.veriforge-https.rule" >&2
  exit 1
fi
if ! prio_http=$(router_effective_priority "$holder" "veriforge-http" "$holder_http_rule"); then
  echo "FAIL: docker inspect failed for ${name} label traefik.http.routers.veriforge-http.priority" >&2
  exit 1
fi
if ! prio_https=$(router_effective_priority "$holder" "veriforge-https" "$holder_https_rule"); then
  echo "FAIL: docker inspect failed for ${name} label traefik.http.routers.veriforge-https.priority" >&2
  exit 1
fi
check_host_independent_overlap() {
  local id="$1" display="$2" enable enable_trim keys key key_lower router_name rule_val eps ep p limit
  local -a ep_list=()
  if ! enable=$(label_for "$id" "traefik.enable"); then
    echo "FAIL: docker inspect failed for ${display} label traefik.enable" >&2
    failed=1
    return
  fi
  enable_trim=$(printf '%s' "$enable" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  case "$(lower_ascii "$enable_trim")" in
    false|0|f) return ;;
  esac
  if ! keys=$(docker inspect "$id" --format '{{range $k, $v := .Config.Labels}}{{printf "%s\n" $k}}{{end}}'); then
    echo "FAIL: docker inspect failed listing labels for ${display}" >&2
    failed=1
    return
  fi
  while IFS= read -r key; do
    key_lower=$(lower_ascii "$key")
    case "$key_lower" in
      traefik.http.routers.*.rule)
        router_name=${key_lower#traefik.http.routers.}
        router_name=${router_name%.rule}
        if ! rule_val=$(label_for "$id" "$key"); then
          echo "FAIL: docker inspect failed for ${display} label $(sanitize "$key")" >&2
          failed=1
          continue
        fi
        if claims_public_hosts "$rule_val" || rule_is_definitely_host_scoped "$rule_val"; then
          continue
        fi
        if ! eps=$(router_public_entrypoints "$id" "$router_name" http); then
          echo "FAIL: docker inspect failed for ${display} label traefik.http.routers.${router_name}.entrypoints" >&2
          failed=1
          continue
        fi
        if [ -z "$eps" ]; then
          continue
        fi
        if ! p=$(router_effective_priority "$id" "$router_name" "$rule_val"); then
          echo "FAIL: docker inspect failed for ${display} label traefik.http.routers.${router_name}.priority" >&2
          failed=1
          continue
        fi
        case "$p" in
          -*) continue ;;
        esac
        IFS=',' read -r -a ep_list <<< "$eps"
        for ep in "${ep_list[@]}"; do
          case "$ep" in
            http) limit="$prio_http" ;;
            https) limit="$prio_https" ;;
            *) continue ;;
          esac
          if uint_ge "$p" "$limit"; then
            echo "FAIL: ${display} has overlapping router '$(sanitize "$router_name")' (no literal Host match) on entrypoint ${ep} with priority ${p} >= ${limit}: $(sanitize "$rule_val")" >&2
            failed=1
            break
          fi
        done
        ;;
      traefik.tcp.routers.*.rule)
        router_name=${key_lower#traefik.tcp.routers.}
        router_name=${router_name%.rule}
        if ! rule_val=$(label_for "$id" "$key"); then
          echo "FAIL: docker inspect failed for ${display} label $(sanitize "$key")" >&2
          failed=1
          continue
        fi
        if claims_public_hosts "$rule_val" || tcp_rule_is_definitely_host_scoped "$rule_val"; then
          continue
        fi
        if ! eps=$(router_public_entrypoints "$id" "$router_name" tcp); then
          echo "FAIL: docker inspect failed for ${display} label traefik.tcp.routers.${router_name}.entrypoints" >&2
          failed=1
          continue
        fi
        if [ -z "$eps" ]; then
          continue
        fi
        echo "FAIL: ${display} has TCP router '$(sanitize "$router_name")' on public entrypoint(s) ${eps} not scoped to a literal HostSNI: $(sanitize "$rule_val")" >&2
        failed=1
        ;;
      *) continue ;;
    esac
  done <<< "$keys"
}
while IFS= read -r id; do
  if [ -z "$id" ]; then
    continue
  fi
  if [ "$id" = "$holder" ]; then
    check_host_independent_overlap "$id" "$name"
  else
    check_host_independent_overlap "$id" "container ${id}"
  fi
done <<< "$running"
if ! label_keys=$(docker inspect "$holder" --format '{{range $k, $v := .Config.Labels}}{{printf "%s\n" $k}}{{end}}'); then
  echo "FAIL: docker inspect failed listing labels for ${name}" >&2
  failed=1
else
  while IFS= read -r key; do
    key_lower=$(lower_ascii "$key")
    case "$key_lower" in
      traefik.*)
        if [ "$key" != "$key_lower" ]; then
          echo "FAIL: ${name} has non-lowercase Traefik label key: $(sanitize "$key")" >&2
          failed=1
        fi
        ;;
    esac
    case "$key_lower" in
      traefik.http.routers.*.rule|traefik.tcp.routers.*.rule)
        router_name=${key_lower#traefik.http.routers.}
        if [ "$router_name" = "$key_lower" ]; then
          router_name="tcp-${key_lower#traefik.tcp.routers.}"
        fi
        router_name=${router_name%.rule}
        case "$router_name" in
          veriforge-http|veriforge-https|veriforge-legacy-http|veriforge-legacy-https|veriforge-legacy-auth-http|veriforge-legacy-auth-https) ;;
          *)
            if ! other_rule=$(label_for "$holder" "$key"); then
              echo "FAIL: docker inspect failed for ${name} label $(sanitize "$key")" >&2
              failed=1
              continue
            fi
            if claims_public_hosts "$other_rule"; then
              echo "FAIL: ${name} has unexpected router '$(sanitize "$router_name")' claiming a public host: $(sanitize "$other_rule")" >&2
              failed=1
            fi
            ;;
        esac
        ;;
    esac
  done <<< "$label_keys"
fi
require_exact "traefik.enable" 'true'
require_exact "traefik.docker.network" 'coolify'
require_exact "traefik.http.routers.veriforge-https.entrypoints" 'https'
require_exact "traefik.http.routers.veriforge-http.entrypoints" 'http'
require_exact "traefik.http.routers.veriforge-legacy-https.entrypoints" 'https'
require_exact "traefik.http.routers.veriforge-legacy-http.entrypoints" 'http'
require_exact "traefik.http.routers.veriforge-legacy-auth-https.entrypoints" 'https'
require_exact "traefik.http.routers.veriforge-legacy-auth-http.entrypoints" 'http'
require_exact "traefik.http.services.veriforge-dashboard.loadbalancer.server.port" '8081'
require_exact "traefik.http.routers.veriforge-https.service" 'veriforge-dashboard'
require_exact "traefik.http.routers.veriforge-http.service" 'veriforge-dashboard'
require_exact "traefik.http.routers.veriforge-legacy-https.service" 'veriforge-dashboard'
require_exact "traefik.http.routers.veriforge-legacy-http.service" 'veriforge-dashboard'
require_exact "traefik.http.routers.veriforge-legacy-auth-https.service" 'veriforge-dashboard'
require_exact "traefik.http.routers.veriforge-legacy-auth-http.service" 'veriforge-dashboard'
require_exact "traefik.http.routers.veriforge-https.middlewares" 'veriforge-cloudflare,veriforge-gzip'
require_exact "traefik.http.routers.veriforge-http.middlewares" 'veriforge-cloudflare,veriforge-redirect'
require_exact "traefik.http.routers.veriforge-legacy-https.middlewares" 'veriforge-cloudflare,veriforge-legacy-redirect'
require_exact "traefik.http.routers.veriforge-legacy-http.middlewares" 'veriforge-cloudflare,veriforge-legacy-redirect'
require_exact "traefik.http.routers.veriforge-legacy-auth-https.middlewares" 'veriforge-cloudflare,veriforge-legacy-redirect'
require_exact "traefik.http.routers.veriforge-legacy-auth-http.middlewares" 'veriforge-cloudflare,veriforge-legacy-redirect'
require_exact "traefik.http.routers.veriforge-https.tls" 'true'
require_exact "traefik.http.routers.veriforge-https.tls.certresolver" 'letsencrypt'
require_exact "traefik.http.routers.veriforge-legacy-https.tls" 'true'
require_exact "traefik.http.routers.veriforge-legacy-https.tls.certresolver" 'letsencrypt'
require_exact "traefik.http.routers.veriforge-legacy-auth-https.tls" 'true'
require_exact "traefik.http.routers.veriforge-legacy-auth-https.tls.certresolver" 'letsencrypt'
require_exact "traefik.http.routers.veriforge-legacy-https.priority" '100'
require_exact "traefik.http.routers.veriforge-legacy-http.priority" '100'
require_exact "traefik.http.routers.veriforge-legacy-auth-https.priority" '110'
require_exact "traefik.http.routers.veriforge-legacy-auth-http.priority" '110'
require_exact "traefik.http.middlewares.veriforge-redirect.redirectscheme.scheme" 'https'
require_exact "traefik.http.middlewares.veriforge-gzip.compress" 'true'
cloudflare_ranges='173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32'
require_list_exact "traefik.http.middlewares.veriforge-cloudflare.ipallowlist.sourcerange" "$cloudflare_ranges"
require_exact "traefik.http.middlewares.veriforge-legacy-redirect.redirectregex.regex" '(?i)^https?://veriforge\.sieralabs\.com\.?(?::[0-9]+)?(?:/(.*))?(?:(\?.*))?$'
require_exact "traefik.http.middlewares.veriforge-legacy-redirect.redirectregex.replacement" 'https://mergevet.com/$1$2'
require_exact "traefik.http.middlewares.veriforge-legacy-redirect.redirectregex.permanent" 'true'
if [ "$failed" -ne 0 ]; then
  exit 1
fi
if ! running_after=$(docker ps -q); then
  echo "FAIL: docker ps failed" >&2
  exit 1
fi
before_ids=$(printf '%s\n' "$running" | sed '/^$/d' | sort)
after_ids=$(printf '%s\n' "$running_after" | sed '/^$/d' | sort)
if [ "$before_ids" != "$after_ids" ]; then
  echo "FAIL: running container set changed during the check; rerun" >&2
  exit 1
fi
echo "OK: single public ingress holder: ${name} (mergevet.com + veriforge.sieralabs.com; old-host pages and GitHub OAuth browser endpoints 301 to mergevet.com, other /v1/* and /healthz kept)"
