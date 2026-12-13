# ==============================================================================
# Zone 4: Hardened Semi-Trusted Agent Sandbox Container
# Phase 1 (task-1-infra-sandbox) — Read-only rootfs, non-root, no capabilities
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SAFE_OUTPUT_DIR=/tmp/outputs

# Install minimal runtime utilities for Phase 1 connectivity/isolation verification
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Create dedicated non-root user and group (UID/GID 10001)
RUN groupadd --gid 10001 agentuser && \
    useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash agentuser

WORKDIR /app

# Install Python dependencies as root before dropping privileges
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt && \
    chown -R 10001:10001 /app

# Drop to non-root user
USER 10001:10001

# Initialize /tmp/outputs inside the tmpfs mount without spawning extra subshells
# (Replaced by agent_core.py in Phase 2: task-2-core-agent)
CMD ["python3", "-c", "import os, signal; os.makedirs('/tmp/outputs', exist_ok=True); print('[agent] Hardened sandbox ready (/tmp/outputs initialized).', flush=True); signal.pause()"]
