# ==============================================================================
# Zone 2/3 Boundary (TB5): Phase 6 Zero-Trust Egress Proxy + Leak Inspector
# Task [6.2] — Pure Python 3.11 stdlib (zero external pip dependencies)
#
# Build context must be `task-6-zero-trust-engine/` (or repo root) so it copies
# the shared `zero_trust/leak_inspector.py` & `zero_trust/egress_guard.py`.
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PROXY_HOST=0.0.0.0 \
    PROXY_PORT=8080 \
    WHITELIST_PATH=/app/whitelist.json \
    HONEYTOKEN_MANIFEST_PATH=/app/honeytokens/honeytoken_manifest.json \
    EGRESS_LOG_PATH=/app/logs/egress_proxy.jsonl \
    GUARD_ALERT_URL=http://guard:8000/zerotrust/alerts/ingest \
    LEAK_INSPECTOR_ENABLED=true

RUN groupadd --gid 10003 proxyuser && \
    useradd --uid 10003 --gid 10003 --create-home --shell /bin/bash proxyuser

WORKDIR /app

COPY task-6-zero-trust-engine/egress-proxy/whitelist.json /app/whitelist.json
COPY task-6-zero-trust-engine/egress-proxy/proxy.py /app/proxy.py
COPY task-6-zero-trust-engine/zero_trust/leak_inspector.py /app/zero_trust/leak_inspector.py
COPY task-6-zero-trust-engine/zero_trust/egress_guard.py /app/zero_trust/egress_guard.py

RUN printf '"""Minimal runtime package for egress-proxy."""\n' > /app/zero_trust/__init__.py && \
    mkdir -p /app/logs && \
    chown -R 10003:10003 /app

USER 10003:10003

EXPOSE 8080

CMD ["python3", "/app/proxy.py"]
