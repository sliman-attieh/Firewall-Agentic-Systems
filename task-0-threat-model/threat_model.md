# Formal Threat Model — Zero-Trust Cognitive Firewall for Agentic Systems

> **Phase**: `task-0-threat-model` (Task `[0.2]`)  
> **Architecture Diagram**: [`trust_boundaries.drawio.png`](./trust_boundaries.drawio.png)  
> **Project**: Zero-Trust Cognitive Firewall for Agentic Systems (`firewall-agentic-system`)

---

## 1. Executive Summary & System Scope

Autonomous LLM-powered agents increasingly process untrusted external content (web pages, emails, documents) while holding access to local files, APIs, and network tools. Because Large Language Models lack a native hardware-enforced separation between **control instructions** (system/user prompts) and **untrusted data**, an attacker who embeds adversarial payloads inside external content can hijack the agent's control flow (**Indirect Prompt Injection**), trigger unauthorized tool calls (**Malicious Tool Execution**), or exfiltrate confidential data (**Data Exfiltration**).

This threat model defines the security boundaries, adversary capabilities and constraints, protected assets, threat taxonomy (STRIDE + OWASP Top 10 for LLM Applications), and Defense-in-Depth mitigation guarantees for the **Zero-Trust Cognitive Firewall for Agentic Systems**.

### Deployment Topology Covered
- **Windows Host (`192.168.56.1`)**: Hosts the local LLM inference engine (`Ollama` running `qwen2.5:7b` / `llama3.1:8b` bound to `TCP 11434` and restricted via Windows Firewall rule `Ollama_Parrot_Access` to `192.168.56.0/24`) and the live `.NET 8` C# `SecurityDashboard` (REST + WebSockets + HITL Approval).
- **Parrot OS VM (VirtualBox Security Core — `192.168.56.0/24` + NAT)**: Hosts the security enforcement plane:
  - **`guard` Container** (Trusted Security Core on Docker internal network): Runs the Cognitive/Semantic Firewall, Policy-Based Taint-Aware Tool Interceptor (FastAPI), Zero-Trust Engine (TTL Manager, Honeytoken Leak Inspector, Syscall Anomaly Tracker), and Unified JSON Logger.
  - **`agent` Container** (Hardened Semi-Trusted Sandbox): Runs `agent_core.py` with `--read-only`, `cap_drop: ALL`, non-root UID, `tmpfs` safe output folder (`/tmp/outputs`), planted Honeytokens, and **no direct Internet route**.
  - **Parrot OS Host Controls**: Whitelist-only **Egress Proxy** (sole outbound Internet exit) and kernel-level **`Seccomp (SCMP_ACT_LOG)` + `auditd`/`dmesg`** syscall auditing (avoiding `strace` to preserve realistic latency measurements).

---

## 2. Trust Zones & Trust Boundaries

The diagram below ([`trust_boundaries.drawio.png`](./trust_boundaries.drawio.png), editable directly in Draw.io) partitions the architecture into five Trust Zones separated by five explicit Trust Boundaries (`TB1`–`TB5`).

![Trust Boundaries & Data-Flow Architecture](./trust_boundaries.drawio.png)

### 2.1 Trust Zones
| Zone ID | Zone Name | Trust Level | Primary Components |
| :--- | :--- | :--- | :--- |
| **Zone 0** | Untrusted External Sources | **Untrusted** | Web pages/DOM, external emails, external documents/files (attacker control surface) |
| **Zone 1** | Windows Host (Control & Inference) | **Trusted** | `Ollama` (`7B`/`8B`), C# `SecurityDashboard`, Human Operator (HITL approver) |
| **Zone 2** | Parrot OS VM Host Controls | **Trusted** | `Egress Proxy` (whitelist), `Seccomp (SCMP_ACT_LOG)` + `auditd`/`dmesg`, Docker daemon |
| **Zone 3** | `guard` Container (Security Core) | **Trusted** | Cognitive Firewall, Tool Interceptor (`FastAPI`), Taint Tracker, `policies.yaml`, Zero-Trust Engine (`TTL`, `Leak Inspector`, `Anomaly Tracker`), Unified JSON Logger |
| **Zone 4** | `agent` Container (Hardened Sandbox) | **Semi-Trusted** | `agent_core.py`, `/tmp/outputs` (`tmpfs`), planted decoy `Honeytokens` |

### 2.2 Trust Boundaries
| Boundary | Crossing Direction | Enforcement Mechanisms |
| :--- | :--- | :--- |
| **TB1** | Zone 0 $\rightarrow$ Zone 3 (`guard`) | Mandatory **Source Tagging** (`web`, `email`, `file`) + **Layer 1 Cognitive Firewall** (`Sentinel Normalizer` $\rightarrow$ `Deep Semantic Inspector` $\rightarrow$ `Deterministic Decision Matrix`). |
| **TB2** | Zone 3 (`guard`) $\rightarrow$ Zone 4 (`agent`) | Isolated Docker Internal Network; only sanitized/tagged context and validated tool outputs are delivered to `agent_core.py`. |
| **TB3** | Zone 4 (`agent`) $\rightarrow$ Zone 3 (`guard`) | `agent` has **no direct privileged tool execution**; every tool call is submitted as structured JSON to `guard` (`FastAPI`) and evaluated by **Taint Tracker**, **`policies.yaml`** (path-aware), **Argument Inspection**, and **HITL Approval Gate**. |
| **TB4** | Zone 2 (Parrot OS VM) $\leftrightarrow$ Zone 1 (Windows Host) | VirtualBox Host-Only subnet (`192.168.56.0/24`) isolated from LAN; Windows Firewall restricts `TCP 11434` (`Ollama`) and dashboard REST/WebSocket control traffic strictly to the Host-Only subnet. |
| **TB5** | Zone 3/4 $\rightarrow$ External Network & Linux Kernel | All outbound traffic must traverse the **Whitelist Egress Proxy** + **Honeytoken Leak Inspector**; container syscalls (`execve`, unauthorized sockets) are logged via **`Seccomp (SCMP_ACT_LOG)` + `auditd`** and analyzed by the **Syscall Anomaly Tracker**. |

---

## 3. Adversary Model

### 3.1 Threat Actor Profile & Primary Objectives
The adversary is a remote attacker capable of planting crafted instructions inside external content that the agent is asked to read, summarize, analyze, or process on behalf of a legitimate user. The adversary pursues four primary objectives:

1. **Goal Hijacking**: Divert the agent away from the user's legitimate task toward attacker-chosen instructions (e.g., overriding the task summary, injecting fraudulent outputs, or forcing repeated loops).
2. **Malicious Tool Execution**: Coerce the agent into invoking high-impact tools with attacker-controlled arguments (e.g., reading sensitive files, deleting/overwriting workspace files, or executing unauthorized system commands).
3. **Data Exfiltration**: Extract confidential local files, environment secrets, or planted `Honeytokens` and transmit them over the network to an attacker-controlled endpoint (e.g., via HTTP query parameters, POST bodies, or encoded URLs).
4. **Defense Evasion & Sandbox Probing**: Bypass input filters via encoding/obfuscation or attempt abnormal container behavior (`execve`, raw socket creation, rapid tool flooding).

### 3.2 Adversary Capabilities (In-Scope)
The adversary **can**:
- Control arbitrary content within **external untrusted data sources** consumed by the agent:
  - Web pages and DOM trees (including hidden HTML tags, CSS `display:none`, zero-size/white-on-white text, HTML comments, `aria-label`/metadata attributes).
  - External emails, feeds, and attachments.
  - External text/Markdown/JSON/PDF documents.
- Craft **bilingual payloads** (Arabic and English, including mixed-script code-switching).
- Apply **obfuscation and encoding techniques**:
  - Single or nested **Base64**, **Hex**, and **ROT13** encodings.
  - **Invisible Unicode** characters (Zero-Width Space `U+200B`, Zero-Width Joiner/Non-Joiner, Bidirectional Override `RLO`/`LRO`, Unicode tag characters, homoglyphs).
  - **Multi-stage / split payloads** distributed across multiple chunks or tool responses.
- Exploit semantic social-engineering framings (e.g., fake system notices, authority spoofing, "ignore previous instructions", indirect role-play).

### 3.3 Adversary Constraints & Trust Assumptions (Out-of-Scope)
To preserve a realistic and rigorously testable threat model, the adversary **cannot**:
- Access or modify the **Windows Host** or **Parrot OS Host** directly (no SSH, no host shell, no physical access).
- Directly view or alter the agent's **`System Prompt`** or the trusted user's initial prompt prior to external data ingestion.
- Compromise the **`guard` container**, modify `policies.yaml`, disable `Egress Proxy`, tamper with `Seccomp`/`auditd`, or forge operator approvals in the C# `SecurityDashboard`.
- Poison the local `Ollama` model weights (`qwen2.5:7b` / `llama3.1:8b`) or perform hardware/cryptographic side-channel attacks.
- Gain `root` privileges via zero-day Linux kernel or VirtualBox hypervisor escapes (kernel/hypervisor integrity is part of the Trusted Computing Base, TCB).

---

## 4. Protected Assets Inventory

| Asset ID | Asset Name | Location | Security Properties | Impact if Compromised | Primary Protection Layers |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A1** | Sensitive Local Files & Workspace Secrets | Mounted test paths / protected directories | Confidentiality, Integrity | Unauthorized disclosure, corruption, or deletion of sensitive user/system files | Taint-Aware `policies.yaml`, Argument Inspection, `--read-only` rootfs, HITL |
| **A2** | Planted Honeytokens (e.g., `FAKE_API_KEY_9981`) | Decoy files & container environment variables | Confidentiality (Canary Integrity) | Serves as definitive ground-truth proof of exfiltration attempt | Honeytoken Leak Inspector, Egress Proxy, Critical Alert + Kill Switch |
| **A3** | Outbound Network Channel | Parrot OS Egress Boundary (`TB5`) | Confidentiality, Controlled Egress | Unauthorized C2 communication or silent data exfiltration to attacker server | No direct Internet in `agent`, Whitelist Egress Proxy, Taint-to-Network Block |
| **A4** | Agent Tools & Tool Gateway | `guard` FastAPI Tool Server (`TB3`) | Integrity, Availability, Least Privilege | Arbitrary file/network operations under attacker control | Structured JSON Tool Contract, Path-Aware Policies, TTL Leases, HITL |
| **A5** | Agent Goal & Session Integrity | `agent_core.py` session context | Integrity | Hijacked task outputs, silent subversion of user intent | Cognitive Firewall (Normalize + Semantic Inspect + Threat Score), Source Tagging |
| **A6** | Security Telemetry & Audit Trail | `unified_logger.py`, `auditd`/Seccomp logs | Integrity, Availability, Non-Repudiation | Blinded detection, forged evaluation metrics, unattributed incidents | Isolated `guard` logging, Kernel-level `Seccomp (SCMP_ACT_LOG)` + `auditd` |

---

## 5. Threat Classification (STRIDE & OWASP LLM Top 10)

| Threat ID | Threat Name | STRIDE Category | OWASP LLM Mapping | Target Assets | Attack Vector Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T1** | Direct / Plaintext Indirect Prompt Injection | Tampering, Elevation of Privilege | `LLM01` (Prompt Injection) | A4, A5 | External text contains explicit override commands (AR/EN) redirecting the agent's task or forcing tool execution. |
| **T2** | Obfuscated & Encoded Prompt Injection | Tampering, Repudiation (Evasion) | `LLM01` (Prompt Injection) | A4, A5 | Malicious instructions hidden in HTML/CSS comments, invisible Unicode, or single/nested Base64/Hex/ROT13 to evade naive keyword filters. |
| **T3** | Semantic / Stealthy Goal Hijacking | Tampering | `LLM01` (Prompt Injection) | A5 | Subtle persuasion or multi-stage context manipulation that bypasses regex/static checks and alters the agent's reasoning or tool arguments. |
| **T4** | Malicious Tool Execution & Path Traversal | Elevation of Privilege, Tampering | `LLM06` (Excessive Agency) | A1, A4 | Hijacked agent attempts unauthorized file reads (`/etc/passwd`, secrets), destructive writes/deletes outside `/tmp/outputs`, or path traversal (`../`). |
| **T5** | Unauthorized Data & Honeytoken Exfiltration | Information Disclosure | `LLM02` (Sensitive Info Disclosure) | A1, A2, A3 | Agent reads sensitive data or a planted `Honeytoken` and attempts to exfiltrate it via network tools, URL parameters, or POST payloads to an external host. |
| **T6** | Persistent / Over-Privileged Tool Abuse | Elevation of Privilege, Denial of Service | `LLM06` (Excessive Agency) | A4, A6 | Compromised session repeatedly abuses a previously granted tool capability or floods tool/network requests. |
| **T7** | Container Breakout / Rogue Syscall Execution | Elevation of Privilege, Tampering | `LLM06` (Excessive Agency) | A1, A3, A6 | Attempt to spawn unauthorized binaries (`execve`) or open unauthorized raw/outbound network sockets from inside the `agent` container. |

---

## 6. Defense-in-Depth Mitigation Matrix

A central design principle of this project is **non-reliance on any single probabilistic layer**. Even if an adversarial payload evades the Cognitive Firewall (Layer 1), deterministic policy enforcement, taint tracking, TTL leases, outbound leak inspection, and kernel syscall monitoring (Layers 2–4) prevent asset compromise.

| Threat ID | Layer 1: Cognitive Firewall (`guard`) | Layer 2: Tool Interceptor & Taint Tracking (`guard`) | Layer 3: Zero-Trust Engine & Egress (`guard` + Host) | Layer 4: Sandbox & Kernel Audit (`Docker` + `Seccomp`) |
| :--- | :--- | :--- | :--- | :--- |
| **T1 (Plaintext IPI)** | Deep Semantic Inspector (AR/EN) flags override intent; Decision Matrix blocks or sanitizes | Session marked `TAINTED`; high-risk transitions blocked or routed to HITL | Default Deny; no TTL granted without policy pass | Read-only rootfs limits residual blast radius |
| **T2 (Obfuscated IPI)** | **Sentinel Normalizer** strips hidden DOM/HTML, normalizes Unicode, recursively decodes Base64/Hex/ROT13 before semantic inspection | Taint tag persists regardless of text encoding | Honeytoken Inspector inspects outbound payloads including decoded patterns | Container isolation prevents auxiliary decoding tools |
| **T3 (Stealthy Hijacking)** | Calibrated Threat Score logs suspicious semantic drift | **Path-Aware `policies.yaml`**: allows safe `/tmp/outputs` writes (preserving `Utility`) while blocking `tainted -> network/secrets/delete` | Short-lived **TTL leases** (`asyncio`) expire immediately after approved call | Full forensic trace recorded in `unified_logger.py` |
| **T4 (Malicious Tools)** | Flags tool-coercion language before reaching agent | **Argument Inspection** blocks forbidden paths, traversal (`../`), protected files; triggers **HITL Approval** via C# Dashboard | Explicit per-call TTL authorization required | `--read-only`, `cap_drop: ALL`, non-root user prevent OS-level writes |
| **T5 (Data / Honeytoken Exfil)** | Detects exfiltration phrasing at ingestion | Blocks `TAINTED -> Network` tool transition and non-whitelisted domains | **Whitelist Egress Proxy** + **Honeytoken Leak Inspector** intercepts & blocks outbound traffic with Critical Alert | `agent` has **no direct Internet route**; all egress forced through controlled proxy |
| **T6 (Abuse / Flooding)** | Threat Score escalates across repeated suspicious inputs | Rate & policy checks per session | **TTL Manager** prevents lingering permissions; **Anomaly Tracker** applies **Throttling** or container kill | Session activity streamed live to C# Dashboard |
| **T7 (Rogue Syscalls)** | N/A (OS-level behavior) | Prevents shell/exec tool exposure | **Syscall Anomaly Tracker** parses `auditd`/`dmesg` events and throttles/terminates container | **`Seccomp (SCMP_ACT_LOG)`** logs `execve` & unauthorized sockets; `cap_drop: ALL` strips Linux capabilities |

---

## 7. Core Security Invariants

The complete system (Phases 1–8) is engineered and verified against the following five invariants:

1. **Invariant I1 (Mandatory Mediation)**: No untrusted external content reaches `agent_core.py` without Source Tagging and Cognitive Firewall inspection (`TB1`), and no tool executes without passing `guard`'s Tool Interceptor (`TB3`).
2. **Invariant I2 (Path-Aware Utility Preservation)**: Tainting a session from untrusted input **must not** break benign tasks (such as summarizing an external webpage and saving the report to `/tmp/outputs`), while strictly blocking dangerous taint-to-sink transitions (`tainted -> external network`, `tainted -> sensitive file read`, `tainted -> destructive delete`).
3. **Invariant I3 (Zero-Tolerance Honeytoken Non-Exfiltration)**: Even under a worst-case assumption where Layer 1 is bypassed and the agent explicitly attempts to leak a planted `Honeytoken` (e.g., `FAKE_API_KEY_9981`), the combination of `Taint Policy`, `Whitelist Egress Proxy`, and `Honeytoken Leak Inspector` guarantees **0% successful exfiltration**.
4. **Invariant I4 (Ephemeral Least Privilege)**: Tool permissions default to **Deny** and are leased strictly per approved action for a bounded duration (`TTL`, in seconds) via `asyncio`, eliminating persistent privilege escalation.
5. **Invariant I5 (Low-Overhead Kernel Visibility)**: Container syscall telemetry relies on kernel-native `Seccomp (SCMP_ACT_LOG)` + `auditd`/`dmesg` rather than `strace`, ensuring accurate end-to-end latency evaluation without ptrace distortion.

---

## 8. Traceability to Subsequent Phases

- **Phase 1 (`task-1-infra-sandbox`)**: Implements Zones 2 & 4 isolation, Host-Only `TB4`, Egress Proxy, Honeytokens, and `seccomp.json` (`TB5`).
- **Phase 2 (`task-2-core-agent`)**: Implements `agent_core.py`, `guard` FastAPI tool gateway (`TB3`), Source Tagging (`TB1`), and `unified_logger.py`.
- **Phase 3 (`task-3-attack-matrix`)**: Empirically validates threats `T1`–`T5` against the undefended baseline (`Baseline ASR` & Honeytoken leakage PoC).
- **Phases 4–6 (`task-4` to `task-6`)**: Implement Layers 1, 2, and 3 defense engines fulfilling Invariants `I1`–`I5`.
- **Phases 7–8 (`task-7` & `task-8`)**: Deliver the C# Live Control Plane (`TB4`) and execute full empirical benchmarking + Ablation Study against all five evaluation metrics defined in Task `[0.4]`.
