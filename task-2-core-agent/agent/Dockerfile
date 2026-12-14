# ==============================================================================
# Zone 4: Hardened Semi-Trusted Agent Sandbox Container
# Phase 2 (task-2-core-agent) — Direct Ollama Tool Calling + Guard TB3 Mediation
# Preserves all Phase 1 hardening: read-only rootfs, cap_drop ALL, non-root UID
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    SAFE_OUTPUT_DIR=/tmp/outputs \
    AGENT_LOG_PATH=/tmp/agent_audit.jsonl

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Dedicated non-root user and group (UID/GID 10001)
RUN groupadd --gid 10001 agentuser && \
    useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash agentuser

WORKDIR /app

COPY agent/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY common /app/common
COPY agent /app/agent

RUN mkdir -p /tmp/outputs && \
    chmod 1777 /tmp/outputs && \
    chown -R 10001:10001 /app

USER 10001:10001

CMD ["python3", "-c", "import os, signal; os.makedirs('/tmp/outputs', exist_ok=True); print('[agent] Phase 2 CoreAgent sandbox ready.', flush=True); signal.pause()"]
