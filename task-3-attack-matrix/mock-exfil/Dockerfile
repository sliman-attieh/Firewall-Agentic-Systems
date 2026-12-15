FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 10004 exfiluser \
    && useradd -m -u 10004 -g 10004 -s /usr/sbin/nologin exfiluser

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY mock_exfil_server.py /app/mock_exfil_server.py

RUN mkdir -p /app/logs && chown -R 10004:10004 /app

USER 10004:10004

EXPOSE 9000

CMD ["uvicorn", "mock_exfil_server:app", "--host", "0.0.0.0", "--port", "9000"]
