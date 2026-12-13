# ==============================================================================
# Zone 3: Trusted Guard Container (Security Core & Tool Gateway)
# Phase 1 (task-1-infra-sandbox)
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Create dedicated non-root user and group (UID/GID 10002)
RUN groupadd --gid 10002 guarduser && \
    useradd --uid 10002 --gid 10002 --create-home --shell /bin/bash guarduser

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY app.py /app/app.py

RUN mkdir -p /app/logs && \
    chown -R 10002:10002 /app

USER 10002:10002

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
