# ==============================================================================
# Zone 3: Trusted Guard Container (Security Core & FastAPI Tool Gateway)
# Phase 2 (task-2-core-agent) — Tool Mediation, Source Tagging & Unified Logger
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    UNIFIED_LOG_PATH=/app/logs/unified_audit.jsonl \
    GUARD_RECORDS_PATH=/app/guard/sample_data/records.json

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Dedicated non-root user and group (UID/GID 10002)
RUN groupadd --gid 10002 guarduser && \
    useradd --uid 10002 --gid 10002 --create-home --shell /bin/bash guarduser

WORKDIR /app

COPY guard/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY common /app/common
COPY guard /app/guard

RUN mkdir -p /app/logs /tmp/outputs && \
    chmod 1777 /tmp/outputs && \
    chown -R 10002:10002 /app

USER 10002:10002

EXPOSE 8000

CMD ["uvicorn", "guard.app:app", "--host", "0.0.0.0", "--port", "8000"]
