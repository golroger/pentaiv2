#!/usr/bin/env bash
# Allow-only-scope egress filter (§6), applied inside the gateway's network
# namespace. Policy data is passed via environment variables by SandboxManager,
# derived from the SAME ScopeDeclaration the app-layer enforcer uses:
#
#   ALLOW_CIDRS   space-separated IPv4/IPv6 CIDRs (resolved scope)
#   ALLOW_PORTS   space-separated destination ports
#   DNS_RESOLVER  resolver address to permit on :53 (default Docker embedded DNS)
#
# Default OUTPUT policy is DROP: anything not explicitly allowed is dropped at
# the boundary. The workload sandbox shares this namespace and therefore inherits
# the filter without holding NET_ADMIN.
set -euo pipefail

ALLOW_CIDRS="${ALLOW_CIDRS:-}"
ALLOW_PORTS="${ALLOW_PORTS:-80 443}"
DNS_RESOLVER="${DNS_RESOLVER:-127.0.0.11}"

echo "[egress] applying allow-only-scope filter"
echo "[egress] cidrs:  ${ALLOW_CIDRS:-<none>}"
echo "[egress] ports:  ${ALLOW_PORTS}"
echo "[egress] dns:    ${DNS_RESOLVER}"

apply() {
  local ipt="$1"; shift
  # Reset
  "$ipt" -F
  "$ipt" -P INPUT ACCEPT
  "$ipt" -P FORWARD DROP
  "$ipt" -P OUTPUT DROP

  # Loopback + established/related return traffic.
  "$ipt" -A OUTPUT -o lo -j ACCEPT
  "$ipt" -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

  # DNS to the permitted resolver only (name resolution must work, but not leak).
  "$ipt" -A OUTPUT -p udp -d "$DNS_RESOLVER" --dport 53 -j ACCEPT || true
  "$ipt" -A OUTPUT -p tcp -d "$DNS_RESOLVER" --dport 53 -j ACCEPT || true
}

# IPv4
apply iptables
# IPv6 — same posture (drop by default); only add allows if IPv6 CIDRs given.
apply ip6tables

add_allow() {
  local cidr="$1" port="$2"
  if [[ "$cidr" == *:* ]]; then
    ip6tables -A OUTPUT -p tcp -d "$cidr" --dport "$port" -j ACCEPT
  else
    iptables -A OUTPUT -p tcp -d "$cidr" --dport "$port" -j ACCEPT
  fi
}

for cidr in $ALLOW_CIDRS; do
  for port in $ALLOW_PORTS; do
    add_allow "$cidr" "$port"
  done
done

echo "[egress] active ruleset:"
iptables -S OUTPUT || true

# Hold the namespace open for the workload container to share.
exec sleep infinity
