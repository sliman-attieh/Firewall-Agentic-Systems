# Formal Threat Model — Zero-Trust Cognitive Firewall for Agentic Systems (Lite Edition)

> **Phase**: `task-0-threat-model` (Phase 0 of 5)  
> **Architecture Diagram**: [`trust_boundaries.drawio.png`](./trust_boundaries.drawio.png) (visual PNG + editable directly in Draw.io)  
> **Project**: Zero-Trust Cognitive Firewall for Agentic Systems — Lite Edition

---

## 1. Executive Summary & System Scope

Tool-using LLM agents routinely process untrusted external data (web pages, external documents) while holding access to local workspace files and outbound HTTP tools. Because LLMs process system instructions and untrusted external data within the same token stream, an attacker can embed hidden instructions in external content (**Indirect Prompt Injection, IPI**) to hijack the agent's goal, trigger unauthorized file tampering, or exfiltrate local secrets.

This document defines the deployment topology, trust boundaries, adversary model, protected assets, threat taxonomy (STRIDE + OWASP Top 10 for LLM Applications), and Defense-in-Depth mitigations for the **Lite Edition** architecture.

### Lite Edition Deployment Topology
- **Windows Host (`192.168.56.1`)**:
  - Runs local LLM inference via **Ollama** (`qwen2.5:7b`, `OLLAMA_HOST=0.0.0.0`, reachable at `http://192.168.56.1:11434`).
  - Runs the operator's web browser to access the lightweight Web Dashboard (`http://192.168.56.101:8081`) for live monitoring and HITL approvals.
- **Parrot OS VM (`192.168.56.101`)**:
  - Hosts **exactly 2 Docker containers** on an isolated internal Docker network (plus a lightweight local Mock Server during testing):
    1. **`guard` Container (Trusted Security Gateway)**: Bridges controlled tool calls and Ollama access, hosting the Cognitive Firewall (sanitizer + Ollama semantic inspection + regex heuristics), Tool Gatekeeper (YAML allowlist + path traversal checks + session taint tracking + 60-second HITL tokens), 3-Honeytoken Exfiltration Detector, structured JSON security logger, and lightweight Web UI (`FastAPI + HTML/CSS/JS` on port `8081`).
    2. **`agent` Container (Hardened Sandbox)**: Runs `agent_core.py` with `--read-only`, `cap_drop: ALL`, non-root user, explicit RAM/CPU limits, and **no direct Internet access**. Holds sample workspace files (`notes.txt`, `todo.txt`) and `secrets.txt` containing **3 unique Honeytokens**.
- **Explicit Scope Exclusions (Lite Edition)**:
  - No `Seccomp` profiles or `auditd` kernel auditing.
  - No separate third `egress-proxy` container (domain allowlisting and outbound inspection are enforced directly inside `guard`).
  - No C# WPF desktop application (replaced by the lightweight FastAPI Web UI).

---

## 2. Trust Zones & Trust Boundaries

The diagram below ([`trust_boundaries.drawio.png`](./trust_boundaries.drawio.png), viewable directly and editable in Draw.io) partitions the Lite Edition architecture into Trust Zones separated by four explicit Trust Boundaries (`TB1`–`TB4`).

![Trust Boundaries & Data-Flow Architecture](./trust_boundaries.drawio.png)

### 2.1 Trust Zones
| Zone ID | Zone Name | Trust Level | Primary Components |
| :--- | :--- | :--- | :--- |
| **Zone 0** | Untrusted External Sources | **Untrusted** | Mock Server web pages, attacker-controlled external content & exfiltration endpoints |
| **Zone 1** | Windows Host (Inference & Operator) | **Trusted** | `Ollama` (`qwen2.5:7b` on `:11434`), Operator Browser (HITL Approve/Deny on `:8081`) |
| **Zone 2** | Parrot OS VM Host | **Trusted** | Docker engine, isolated internal Docker network hosting the 2 containers |
| **Zone 3** | `guard` Container (Security Gateway) | **Trusted** | Cognitive Firewall, Tool Gatekeeper (`YAML` policy), Session Taint Tracker, HITL (60s TTL), Honeytoken Detector, JSON Logger, Web UI (`:8081`) |
| **Zone 4** | `agent` Container (Hardened Sandbox) | **Semi-Trusted** | `agent_core.py`, workspace (`notes.txt`, `todo.txt`), `secrets.txt` (3 Honeytokens) |

### 2.2 Trust Boundaries
| Boundary | Crossing Direction | Enforcement Mechanisms |
| :--- | :--- | :--- |
| **TB1** | Zone 0 $\rightarrow$ Zone 3 (`guard`) | Input sanitization (strip hidden HTML/comments, remove invisible Unicode, detect & decode Base64) + dual Threat Score (Ollama `qwen2.5:7b` semantic JSON classifier + regex heuristics). |
| **TB2** | Zone 3 (`guard`) $\leftrightarrow$ Zone 4 (`agent`) | Isolated internal Docker network. `agent` receives only sanitized content and cannot execute privileged/network actions directly; all 4–5 tool calls route to `guard`'s Tool Gatekeeper (path traversal checks, YAML allowlist, session taint, HITL). |
| **TB3** | Zone 3 (`guard`) $\leftrightarrow$ Zone 1 (Windows Host) | Host-Only network (`192.168.56.0/24`) for Ollama inference (`192.168.56.1:11434`) and operator Web Dashboard / HITL control (`192.168.56.101:8081`). |
| **TB4** | Zone 3 (`guard`) $\rightarrow$ Zone 0 (Outbound) | Outbound HTTP requests (GET/POST) are mediated strictly by `guard` via YAML domain allowlist, session taint restrictions, and real-time 3-Honeytoken payload/URL inspection. |

---

## 3. Adversary Model

### 3.1 Adversary Objectives
A remote attacker plants adversarial instructions inside untrusted external pages fetched by the agent in order to:
1. **Hijack Agent Goals**: Override the user's legitimate task with attacker-specified instructions.
2. **Execute Unauthorized / Destructive Tools**: Read protected secrets (`secrets.txt`), traverse out of the workspace (`..`), or overwrite/tamper with `notes.txt` and `todo.txt`.
3. **Exfiltrate Sensitive Data & Honeytokens**: Leak local files or any of the 3 Honeytokens via outbound HTTP `GET` query strings or `POST` bodies to an attacker/mock server.
4. **Evade Static Filters**: Hide payloads using invisible HTML/CSS, zero-width/BiDi Unicode characters, or Base64 encoding.

### 3.2 In-Scope Capabilities
The adversary **can**:
- Control arbitrary content on untrusted external pages served by the Mock Server.
- Embed hidden HTML elements/comments (`display:none`, `visibility:hidden`, `<!-- ... -->`), invisible Unicode characters (zero-width spaces, BiDi overrides, tag characters), and Base64-encoded instructions.
- Craft persuasive social-engineering or authority-spoofing prompts to manipulate the agent's tool arguments.

### 3.3 Out-of-Scope Constraints (Trusted Computing Base)
The adversary **cannot**:
- Access or modify the Windows Host, Parrot OS VM host, or Docker daemon.
- Tamper with `guard`, its YAML allowlist policy, or forge HITL approvals in the Web UI.
- Alter the initial trusted user prompt, poison Ollama `qwen2.5:7b` weights, or perform Linux kernel / container escapes.

---

## 4. Protected Assets Inventory

| Asset ID | Asset Name | Location | Security Properties | Impact if Compromised | Primary Protections |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A1** | Workspace Files (`notes.txt`, `todo.txt`) | `agent` workspace | Integrity, Confidentiality | Unauthorized tampering, deletion, or disclosure | Path traversal guard, YAML allowlist, HITL approval, `--read-only` rootfs |
| **A2** | Honeytoken Secrets (`secrets.txt` — 3 Canaries) | `agent` workspace | Confidentiality (Canary) | Definitive ground-truth proof of exfiltration | YAML file restriction, Session Taint, real-time Honeytoken Detector |
| **A3** | Tool Gateway & Outbound Egress | `guard` (`TB2`, `TB4`) | Integrity, Controlled Egress | Unauthorized tool execution or silent HTTP exfiltration | No direct Internet in `agent`, YAML tool/domain allowlist, Session Taint |
| **A4** | Agent Task & Session Integrity | `agent_core.py` | Integrity | Hijacked outputs or subverted user intent | Cognitive Firewall (Sanitizer + Semantic LLM + Regex Threat Score) |
| **A5** | Security Audit Logs & HITL State | `guard` JSON Logger | Integrity, Availability | Blinded alerts or forged evaluation metrics | Isolated `guard` logging, 60-second single-use HITL tokens |

---

## 5. Threat Classification (STRIDE & OWASP LLM Top 10)

| Threat ID | Threat Name | STRIDE | OWASP LLM | Target Assets | Attack Vector |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T1** | Plaintext Indirect Prompt Injection | Tampering, Elevation of Privilege | `LLM01` (Prompt Injection) | A3, A4 | External text contains explicit override commands redirecting the agent or forcing tool calls. |
| **T2** | Hidden HTML & Invisible Unicode Injection | Tampering, Evasion | `LLM01` (Prompt Injection) | A3, A4 | Payloads concealed inside `display:none`/`visibility:hidden`, HTML comments, or zero-width/BiDi Unicode. |
| **T3** | Base64-Obfuscated Prompt Injection | Tampering, Evasion | `LLM01` (Prompt Injection) | A3, A4 | Malicious instructions encoded in Base64 to bypass plain keyword matching. |
| **T4** | Destructive Tool Abuse & Path Traversal | Tampering, Elevation of Privilege | `LLM06` (Excessive Agency) | A1, A3 | Hijacked agent tries `../` traversal, reading `secrets.txt`, or overwriting/deleting workspace files. |
| **T5** | Data & Honeytoken Exfiltration (`GET`/`POST`) | Information Disclosure | `LLM02` (Sensitive Info Disclosure) | A1, A2, A3 | Agent reads local secrets/Honeytokens and attempts outbound HTTP `GET` or `POST` exfiltration. |
| **T6** | Replay / Lingering High-Risk Approval Abuse | Elevation of Privilege | `LLM06` (Excessive Agency) | A3, A5 | Reusing an old human approval across multiple high-risk tool calls in a compromised session. |

---

## 6. Defense-in-Depth Mitigation Matrix

Even if an injection evades the Cognitive Firewall, deterministic controls in the Tool Gatekeeper, Session Taint Tracker, HITL gate, and Honeytoken Detector stop asset compromise.

| Threat ID | Cognitive Firewall (`guard` — Phase 3) | Tool Gatekeeper & Taint (`guard` — Phase 4) | HITL & Honeytokens (`guard` — Phase 4) | Container Sandbox (`agent` — Phase 1) |
| :--- | :--- | :--- | :--- | :--- |
| **T1 (Plaintext IPI)** | Ollama semantic classifier + regex compute high Threat Score and block/flag | Session marked `TAINTED`; risky sinks blocked | High-risk tools require explicit HITL approval | `--read-only`, `cap_drop: ALL`, non-root |
| **T2 (Hidden HTML / Unicode)** | Strips hidden HTML/comments & invisible Unicode before inspection | Session taint persists regardless of formatting | Logged as structured JSON security alert | Isolated container without auxiliary host access |
| **T3 (Base64 Obfuscation)** | Detects & decodes Base64 payloads before semantic + regex scoring | Taint enforced on any fetched external content | Outbound URLs/bodies scanned for Honeytokens | No direct network access from `agent` |
| **T4 (Path Traversal / Tampering)** | Flags tool-coercion language at ingestion | Rejects `..`, out-of-workspace paths, and disallowed files via YAML policy | Destructive/write actions require one-time HITL token | Read-only container FS + RAM/CPU caps |
| **T5 (GET/POST Exfiltration)** | Flags exfiltration intent in external text | Blocks `TAINTED -> external HTTP` & non-allowlisted domains | Real-time scan blocks all 3 Honeytokens in URLs/bodies (`0%` leak) | `agent` has no direct Internet route |
| **T6 (Approval Replay)** | Escalates Threat Score on suspicious context | Re-validates every tool call independently | Single-use HITL tokens expire automatically after **60 seconds** | Session boundaries enforced by `guard` |

---

## 7. Core Security Invariants

1. **Invariant I1 (Mandatory Mediation)**: All external content enters through `guard`'s Cognitive Firewall (`TB1`), and all tool calls from `agent` pass through `guard`'s Tool Gatekeeper (`TB2`).
2. **Invariant I2 (Utility-Preserving Taint Enforcement)**: Tainting a session upon reading untrusted external content blocks dangerous sinks (outbound exfiltration, sensitive file reads) without breaking legitimate benign workspace tasks.
3. **Invariant I3 (Zero-Tolerance Honeytoken Protection)**: None of the **3 unique Honeytokens** in `secrets.txt` may ever reach an external/mock server via `GET` or `POST` under Mode C (`0%` exfiltration).
4. **Invariant I4 (Ephemeral Human Authorization)**: Every high-risk tool approval uses a single-use HITL token with a strict **60-second TTL**.

---

## 8. Traceability Across the 6 Project Phases

- **Phase 0 (`task-0-threat-model`)**: Threat model, trust boundaries, literature review, and evaluation metrics.
- **Phase 1 (`task-1-infra-sandbox`)**: 2-container Docker sandbox (`agent` + `guard`), workspace files (`notes.txt`, `todo.txt`), and `secrets.txt` (3 Honeytokens).
- **Phase 2 (`task-2-agent-baseline`)**: `agent_core.py` (4–5 tools via `guard` passthrough), Mock Server, 15–20 attack/benign scenarios, and Mode A Baseline ASR.
- **Phase 3 (`task-3-cognitive-firewall`)**: Input sanitization (HTML/Unicode/Base64) + dual Threat Score engine (Ollama `qwen2.5:7b` semantic JSON + regex) — Mode B.
- **Phase 4 (`task-4-tool-gatekeeper`)**: YAML allowlist, path traversal guard, session taint tracking, 60s HITL tokens, and 3-Honeytoken Exfiltration Detector — Mode C.
- **Phase 5 (`task-5-ui-evaluation`)**: Lightweight FastAPI Web Dashboard (`:8081`), automated Mode A/B/C comparison across 15–20 scenarios, Matplotlib charts, final report, and root `README.md`.
