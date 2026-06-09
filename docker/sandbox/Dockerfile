# PentAI v2 hardened sandbox base image (§6).
#
# Ships the common pentest toolchain so install_package is the exception, not the
# norm. Code execution (run_python / run_bash) happens via `docker exec` into a
# warm container started from this image. The container is run with
# --cap-drop ALL, --security-opt no-new-privileges, userns-remap, resource
# limits, a read-only root, and a writable /work + capability volume — those are
# applied at run time by SandboxManager, not baked here.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PYTHONUNBUFFERED=1

# Core pentest toolchain + python + network utilities.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        hydra \
        sqlmap \
        curl \
        wget \
        dnsutils \
        netcat-openbsd \
        openssl \
        ca-certificates \
        git \
        python3 \
        python3-pip \
        python3-venv \
        seclists \
    && rm -rf /var/lib/apt/lists/*

# Common python libraries the agent reaches for, pre-installed so the network
# egress filter is rarely exercised by pip.
RUN pip3 install --no-cache-dir \
        httpx \
        requests \
        beautifulsoup4 \
        lxml \
        paramiko \
        cryptography

# Unprivileged in-container identity. With userns-remap this maps to an
# unprivileged host UID; install_package still needs root for apt, which is
# handled by exec'ing apt as root inside the user-namespaced container.
RUN useradd --create-home --shell /bin/bash agent \
    && mkdir -p /work \
    && chown agent:agent /work

WORKDIR /work
USER agent

# Keep the container warm; SandboxManager exec's commands into it.
CMD ["sleep", "infinity"]
