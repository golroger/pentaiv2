# PentAI v2 egress gateway image (§6).
#
# This is the ONLY container granted NET_ADMIN. It owns a network namespace and
# installs an allow-only-scope iptables filter; the workload sandbox joins this
# namespace (docker run --network container:<gateway>) so it inherits the
# filtered network WITHOUT holding NET_ADMIN itself. Even if the LLM writes
# curl/nmap at an out-of-scope host, the packet dies here at the boundary.
FROM alpine:3.20

RUN apk add --no-cache iptables ip6tables bash

COPY apply_egress.sh /usr/local/bin/apply_egress.sh
RUN chmod +x /usr/local/bin/apply_egress.sh

# The egress rule script is generated per-session and passed as env/args by
# SandboxManager (see pentai.sandbox.egress). The entrypoint applies it, then
# holds the namespace open.
ENTRYPOINT ["/usr/local/bin/apply_egress.sh"]
