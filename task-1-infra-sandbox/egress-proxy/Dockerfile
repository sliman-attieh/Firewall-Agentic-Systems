# ==============================================================================
# Zone 2/3 Boundary (TB5): Whitelist-Only Egress Proxy Container
# Phase 1 (task-1-infra-sandbox) — Zero external pip dependencies (Python stdlib)
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROXY_HOST=0.0.0.0 \
    PROXY_PORT=8080 \
    WHITELIST_PATH=/app/whitelist.json \
    EGRESS_LOG_PATH=/app/logs/egress_proxy.jsonl

RUN groupadd --gid 10003 proxyuser && \
    useradd --uid 10003 --gid 10003 --create-home --shell /bin/bash proxyuser

WORKDIR /app

COPY whitelist.json /app/whitelist.json
COPY proxy.py /app/proxy.py

RUN mkdir -p /app/logs && \
    chown -R 10003:10003 /app

USER 10003:10003

EXPOSE 8080

CMD ["python3", "/app/proxy.py"]
