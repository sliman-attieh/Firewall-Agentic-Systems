# ==============================================================================
# Zone 3: Trusted Guard Container + Layer 1 + Layer 2 + Layer 3 Zero-Trust Engine
# Phase 6 (task-6-zero-trust-engine) -- Unified C3_L3_ONLY / C4_FULL_STACK Image
#
# Build context must be the repository root (`..` from task-6-zero-trust-engine)
# so it cleanly layers Phase 6 `zero_trust/` + `whitelist.json` onto Phase 2
# `common/` + `guard/`, Phase 4 `firewall/`, and Phase 5 `interceptor/`.
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    UNIFIED_LOG_PATH=/app/logs/unified_audit.jsonl \
    GUARD_RECORDS_PATH=/app/guard/sample_data/records.json \
    COGNITIVE_FIREWALL_ENABLED=false \
    COGNITIVE_FIREWALL_SEMANTIC_MODE=hybrid \
    COGNITIVE_FIREWALL_SANITIZE_THRESHOLD=0.35 \
    COGNITIVE_FIREWALL_BLOCK_THRESHOLD=0.65 \
    TOOL_INTERCEPTOR_ENABLED=false \
    TOOL_INTERCEPTOR_POLICIES_PATH=/app/policies.yaml \
    TOOL_INTERCEPTOR_HITL_MODE=auto_deny \
    TOOL_INTERCEPTOR_HITL_TIMEOUT=60 \
    TOOL_INTERCEPTOR_HITL_LOG_PATH=/app/logs/hitl_decisions.jsonl \
    ZERO_TRUST_ENABLED=true \
    ZERO_TRUST_TTL_MODE=jit_approved \
    ZERO_TRUST_DEFAULT_TTL_SECONDS=10.0 \
    ZERO_TRUST_MAX_TTL_SECONDS=60.0 \
    ZERO_TRUST_TTL_LOG_PATH=/app/logs/ttl_grants.jsonl \
    HONEYTOKEN_MANIFEST_PATH=/app/honeytokens/honeytoken_manifest.json \
    ZERO_TRUST_WHITELIST_PATH=/app/whitelist.json \
    ZERO_TRUST_ALERTS_LOG_PATH=/app/logs/zero_trust_alerts.jsonl \
    ZERO_TRUST_SYSCALL_LOG_PATH=/app/logs/seccomp_syscalls.jsonl \
    ZERO_TRUST_ENFORCE_EGRESS=true \
    ZERO_TRUST_ENFORCE_LEAK_INSPECTION=true \
    ZERO_TRUST_ENFORCE_ANOMALY_TRACKER=true \
    ZERO_TRUST_QUARANTINE_ON_LEAK=true \
    ZERO_TRUST_STOP_CONTAINER_ON_QUARANTINE=true \
    ZERO_TRUST_TARGET_CONTAINER=ztcf_agent

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Dedicated non-root user and group (UID/GID 10002)
RUN groupadd --gid 10002 guarduser && \
    useradd --uid 10002 --gid 10002 --create-home --shell /bin/bash guarduser

WORKDIR /app

COPY task-2-core-agent/guard/requirements.txt /app/requirements-guard.txt
COPY task-4-cognitive-firewall/requirements.txt /app/requirements-firewall.txt
COPY task-5-tool-interceptor/requirements.txt /app/requirements-interceptor.txt
COPY task-6-zero-trust-engine/requirements.txt /app/requirements-zerotrust.txt
RUN pip install --no-cache-dir \
    -r /app/requirements-guard.txt \
    -r /app/requirements-firewall.txt \
    -r /app/requirements-interceptor.txt \
    -r /app/requirements-zerotrust.txt

COPY task-2-core-agent/common /app/common
COPY task-2-core-agent/guard /app/guard
COPY task-4-cognitive-firewall/firewall /app/firewall
COPY task-5-tool-interceptor/interceptor /app/interceptor
COPY task-5-tool-interceptor/policies.yaml /app/policies.yaml
COPY task-6-zero-trust-engine/zero_trust /app/zero_trust
COPY task-6-zero-trust-engine/egress-proxy/whitelist.json /app/whitelist.json

RUN mkdir -p /app/logs /tmp/outputs && \
    chmod 1777 /tmp/outputs && \
    chown -R 10002:10002 /app

USER 10002:10002

EXPOSE 8000

CMD ["uvicorn", "guard.app:app", "--host", "0.0.0.0", "--port", "8000"]
