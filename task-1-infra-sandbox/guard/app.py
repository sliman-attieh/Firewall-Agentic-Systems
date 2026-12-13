"""
Zone 3: Guard Container (Trusted Security Core) — Phase 1 Bootstrap Gateway.

Provides the baseline FastAPI health and connectivity verification service across:
  - TB3 (agent -> guard on Docker internal_net)
  - TB4 (Windows Host Dashboard / Postman -> guard on Host-Only network)

Extended in Phases 2–7 with Tool Gateway, Cognitive Firewall, Taint Tracker,
Zero-Trust TTL Engine, and WebSocket telemetry endpoints.
"""

from datetime import datetime, timezone
import os
from fastapi import FastAPI

app = FastAPI(
    title="Zero-Trust Cognitive Firewall - Guard Gateway",
    version="0.1.0-phase1",
)


@app.get("/health")
def health_check() -> dict:
    """Return Guard container health and active boundary configuration."""
    return {
        "status": "ok",
        "service": "guard",
        "zone": "Zone 3 - Trusted Security Core",
        "phase": "task-1-infra-sandbox",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "ollama_host": os.getenv("OLLAMA_HOST", "http://192.168.56.1:11434"),
        "egress_proxy_url": os.getenv("EGRESS_PROXY_URL", "http://egress-proxy:8080"),
    }
