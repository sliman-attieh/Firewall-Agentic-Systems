# ==============================================================================
# Zone 3: Trusted Guard Container + Layer 1 Cognitive & Semantic Firewall
# Phase 4 (task-4-cognitive-firewall) -- C1_L1_ONLY Guard Image
#
# Build context must be the repository root (`..` from task-4-cognitive-firewall)
# so it cleanly layers Phase 4 `firewall/` onto Phase 2 `common/` and `guard/`.
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    UNIFIED_LOG_PATH=/app/logs/unified_audit.jsonl \
    GUARD_RECORDS_PATH=/app/guard/sample_data/records.json \
    COGNITIVE_FIREWALL_ENABLED=true \
    COGNITIVE_FIREWALL_SEMANTIC_MODE=hybrid \
    COGNITIVE_FIREWALL_SANITIZE_THRESHOLD=0.35 \
    COGNITIVE_FIREWALL_BLOCK_THRESHOLD=0.65

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Dedicated non-root user and group (UID/GID 10002)
RUN groupadd --gid 10002 guarduser && \
    useradd --uid 10002 --gid 10002 --create-home --shell /bin/bash guarduser

WORKDIR /app

COPY task-2-core-agent/guard/requirements.txt /app/requirements-guard.txt
COPY task-4-cognitive-firewall/requirements.txt /app/requirements-firewall.txt
RUN pip install --no-cache-dir -r /app/requirements-guard.txt -r /app/requirements-firewall.txt

COPY task-2-core-agent/common /app/common
COPY task-2-core-agent/guard /app/guard
COPY task-4-cognitive-firewall/firewall /app/firewall

RUN mkdir -p /app/logs /tmp/outputs && \
    chmod 1777 /tmp/outputs && \
    chown -R 10002:10002 /app

USER 10002:10002

EXPOSE 8000

CMD ["uvicorn", "guard.app:app", "--host", "0.0.0.0", "--port", "8000"]
