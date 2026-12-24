# ==============================================================================
# Zone 3: Trusted Guard Container + Layer 1 (Toggleable) + Layer 2 Tool Interceptor
# Phase 5 (task-5-tool-interceptor) -- C2_L2_ONLY / C2_L1_L2 Guard Image
#
# Build context must be the repository root (`..` from task-5-tool-interceptor)
# so it cleanly layers Phase 5 `interceptor/` + `policies.yaml` onto Phase 2
# `common/` + `guard/` and Phase 4 `firewall/`.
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
    TOOL_INTERCEPTOR_ENABLED=true \
    TOOL_INTERCEPTOR_POLICIES_PATH=/app/policies.yaml \
    TOOL_INTERCEPTOR_HITL_MODE=blocking \
    TOOL_INTERCEPTOR_HITL_TIMEOUT=60 \
    TOOL_INTERCEPTOR_HITL_LOG_PATH=/app/logs/hitl_decisions.jsonl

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
RUN pip install --no-cache-dir \
    -r /app/requirements-guard.txt \
    -r /app/requirements-firewall.txt \
    -r /app/requirements-interceptor.txt

COPY task-2-core-agent/common /app/common
COPY task-2-core-agent/guard /app/guard
COPY task-4-cognitive-firewall/firewall /app/firewall
COPY task-5-tool-interceptor/interceptor /app/interceptor
COPY task-5-tool-interceptor/policies.yaml /app/policies.yaml

RUN mkdir -p /app/logs /tmp/outputs && \
    chmod 1777 /tmp/outputs && \
    chown -R 10002:10002 /app

USER 10002:10002

EXPOSE 8000

CMD ["uvicorn", "guard.app:app", "--host", "0.0.0.0", "--port", "8000"]
