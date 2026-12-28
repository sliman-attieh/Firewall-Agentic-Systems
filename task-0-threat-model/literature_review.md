# Literature Review & Research Gap Analysis (Lite Edition)

> **Phase**: `task-0-threat-model` (Phase 0 of 5)  
> **BibTeX File**: [`references.bib`](./references.bib)  
> **Project**: Zero-Trust Cognitive Firewall for Agentic Systems — Lite Edition

---

## 1. Purpose & Selection Criteria

To ground our **Lite Edition** architecture in current academic research, we review **five foundational studies (2023–2026)** covering the core pillars of LLM agent security:
1. **Threat Formalization**: Indirect Prompt Injection (`Greshake et al., 2023`).
2. **Dynamic Evaluation & Utility–Security Trade-off**: Stateful tool-using agent benchmarking (`AgentDojo — Debenedetti et al., 2024`).
3. **Information-Flow & Policy Enforcement**: Separating control and data flows (`CaMeL — Debenedetti et al., 2025`).
4. **Zero-Trust Container Containment**: Practical agent isolation and egress policies (`Caging the Agents — Maiti, 2026`).
5. **Multi-Stage Cognitive Filtering**: Layered sanitization and semantic defense (`The Cognitive Firewall — Lan & Kaul, 2026`).

---

## 2. Concise Review of the Five Foundational Studies

### 1. Greshake et al. (ACM AISec 2023)
- **Title**: *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* (`arXiv:2302.12173`).
- **Contribution**: Formalized **Indirect Prompt Injection (IPI)**, showing that untrusted external content ingested by an LLM agent can hijack goals, trigger unauthorized tool calls, and exfiltrate private data.
- **Limitation / Gap**: Primarily a threat taxonomy and attack demonstration; does not provide an implemented multi-layer runtime defense or container isolation architecture.

### 2. Debenedetti et al. — AgentDojo (NeurIPS 2024)
- **Title**: *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (`arXiv:2406.13352`).
- **Contribution**: Established a dynamic benchmark for tool-using agents measuring both **Attack Success Rate (ASR)** and **Benign Utility**, demonstrating that stronger LLMs often follow injected instructions more reliably and that single-layer prompt defenses fail to preserve both security and utility.
- **Limitation / Gap**: Serves as an evaluation harness rather than a deployable Zero-Trust runtime with input sanitization, HITL approval tokens, and active exfiltration canaries.

### 3. Debenedetti et al. — CaMeL (2025)
- **Title**: *Defeating Prompt Injections by Design* (`arXiv:2503.18813`).
- **Contribution**: Introduced **CaMeL**, separating control flow (Privileged LLM) from untrusted data extraction (Quarantined LLM) using a custom Python interpreter that tracks data provenance and checks security policies before tool execution.
- **Limitation / Gap**: Imposes high architectural complexity (custom restricted interpreter and dual-LLM rewrite), lacks pre-ingestion de-obfuscation (hidden HTML, invisible Unicode, Base64 decoding), and provides no Docker sandbox or Honeytoken exfiltration detector.

### 4. Maiti — Caging the Agents (March 2026)
- **Title**: *Caging the Agents: A Zero Trust Security Architecture for Autonomous AI in Healthcare* (`arXiv:2603.17419`).
- **Contribution**: Deployed a Zero-Trust architecture for production agents combining sandboxed containers, credential isolation, network egress allowlists, and untrusted-content labeling. Notably, Section 8.1 concluded that static prompt-integrity rules are the most brittle layer.
- **Limitation / Gap**: Heavy cloud dependency (Kubernetes, `gVisor`, cloud LLM APIs), no pre-ingestion cognitive sanitizer/semantic classifier, no session taint tracking with interactive HITL approval tokens, and no Honeytoken leak detection.

### 5. Lan & Kaul — The Cognitive Firewall (March 2026)
- **Title**: *The Cognitive Firewall: Securing Browser-Based AI Agents Against Indirect Prompt Injection via Hybrid Edge-Cloud Defense* (`arXiv:2603.23791`).
- **Contribution**: Proposed a three-stage browser defense funnel (DOM/CSS heuristics $\rightarrow$ LLM semantic analyst $\rightarrow$ synchronous origin/verb guard), reducing ASR from `100%` to `<1%` while showing that edge-only filtering misses `86.9%` of semantic attacks.
- **Limitation / Gap**: Scoped solely to browser DOM/`fetch()` workflows rather than local filesystem/tool-using Docker agents; lacks Base64 decoding, session taint tracking, Honeytoken detection, and **interactive HITL approval** (explicitly noted as Future Work in Section 6.4).

---

## 3. Comparative Matrix: Literature vs. Proposed Lite Edition

> **Legend**: ✅ Supported | ⚠️ Partial / Limited | ❌ Not Supported

| Capability | Greshake (2023) | AgentDojo (2024) | CaMeL (2025) | Maiti (2026) | Lan & Kaul (2026) | **Proposed System (Lite)** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Input Sanitization (Hidden HTML, Invisible Unicode, Base64)** | ❌ | ❌ | ❌ | ❌ | ⚠️ (CSS/DOM only) | ✅ (HTML + Unicode + Base64) |
| **Hybrid Cognitive Firewall (Semantic LLM + Regex Threat Score)** | ❌ | ⚠️ (Benchmark) | ❌ | ⚠️ (Static rules) | ✅ | ✅ (Local `qwen2.5:7b` + Regex) |
| **Tool Gatekeeper (YAML Allowlist + Path Traversal Guard)** | ❌ | ❌ | ✅ (Custom DSL) | ⚠️ (Pod network) | ⚠️ (Browser origin) | ✅ (YAML policy + `..` block) |
| **Session Taint Tracking** | ❌ | ❌ | ✅ (Provenance) | ❌ | ❌ | ✅ (Lightweight session taint) |
| **Interactive HITL Approval (Time-Bounded Tokens)** | ❌ | ❌ | ❌ | ❌ | ❌ *(Future Work)* | ✅ (60s single-use tokens + Web UI) |
| **Active Honeytoken Exfiltration Detection** | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (3 Canaries in `secrets.txt`) |
| **Hardened Local Container Isolation** | ❌ | ❌ | ❌ | ✅ (Cloud K8s) | ❌ | ✅ (2-container Docker sandbox) |
| **100% Local & Lightweight Deployment** | ❌ | ⚠️ | ⚠️ | ❌ (Cloud APIs) | ⚠️ (Hybrid cloud) | ✅ (Windows Ollama + Parrot VM) |
| **Comparative Mode Evaluation (ASR, Utility, Latency)** | ❌ | ⚠️ (ASR/Utility) | ⚠️ (ASR/Utility) | ❌ | ⚠️ (ASR/FPR/Latency) | ✅ (Modes A / B / C + Matplotlib) |

---

## 4. Research Gap Synthesis & Project Contribution

The literature highlights **three practical gaps** that our Lite Edition directly addresses in a clean, reproducible 2-container architecture:
1. **Disconnect Between Cognitive Filtering and Tool-Level Zero-Trust**: Cognitive filters (`Lan & Kaul, 2026`) lack local filesystem/Docker tool mediation and session tainting, while Zero-Trust container frameworks (`Maiti, 2026`) rely on brittle static prompt rules and heavy cloud infrastructure.
2. **Missing Human-in-the-Loop & Canary Safeguards**: None of the reviewed systems combine lightweight **session taint tracking**, **60-second single-use HITL approval tokens**, and **3 planted Honeytokens** to catch exfiltration even if a cognitive classifier is bypassed.
3. **Need for a Simple, Local, Auditable Reference Implementation**: Replacing complex custom interpreters (`CaMeL`) and heavy cloud stacks with a **100% local setup** (Windows `Ollama qwen2.5:7b` + Parrot OS 2-container Docker sandbox + lightweight FastAPI Web UI) allows transparent empirical comparison across **Mode A (Baseline)**, **Mode B (Cognitive Firewall)**, and **Mode C (Full Zero-Trust)** on **15–20 scenarios** in Phase 5.
