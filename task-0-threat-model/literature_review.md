# Literature Review & Research Gap Analysis

> **Phase**: `task-0-threat-model` (Task `[0.3]`)  
> **References File (Zotero / LaTeX)**: [`references.bib`](./references.bib)  
> **Project**: Zero-Trust Cognitive Firewall for Agentic Systems (`firewall-agentic-system`)

---

## 1. Purpose & Selection Criteria

To establish a rigorous theoretical foundation for the **Zero-Trust Cognitive Firewall for Agentic Systems**, we review **five peer-reviewed / arXiv landmark studies (2023–2026)** spanning the complete evolution of LLM agent security:
1. **Threat Formalization**: Indirect Prompt Injection in LLM-integrated applications (`Greshake et al., 2023`).
2. **Dynamic Evaluation & Utility–Security Trade-off**: Stateful tool-using agent benchmarking (`AgentDojo — Debenedetti et al., 2024`).
3. **Information-Flow & Capability Control**: Separation of control and data planes (`CaMeL — Debenedetti et al., 2025`).
4. **Zero-Trust Infrastructure Containment**: Production container, egress, and kernel sandboxing (`Caging the Agents — Maiti, 2026`).
5. **Multi-Stage Cognitive Filtering**: Edge-cloud split-compute cognitive defense funnel (`The Cognitive Firewall — Lan & Kaul, 2026`).

---

## 2. Detailed Review of the Five Reference Studies

### Study 1: Greshake et al. (ACM AISec 2023)
- **Full Title**: *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* (`arXiv:2302.12173`, ACM AISec 2023, pp. 79–90).
- **Core Contribution**: Formalized **Indirect Prompt Injection (IPI)**, demonstrating that when LLM-integrated applications ingest untrusted external data (webpages, emails, documents), the collapse of control and data planes inside a single token stream lets passive attackers hijack agent goals, invoke external tools, persist instructions, and exfiltrate private user data.
- **Key Findings**: Showed practical compromises against real-world LLM systems (e.g., Bing Chat, synthetic agent workflows) across stealthy, encoded, and multi-stage injection vectors.
- **Limitations & Gaps**: Primarily an offensive taxonomy and feasibility study. Proposes high-level conceptual mitigations without an implemented multi-layer defense architecture, policy-based taint tracking, or OS-level containment.

### Study 2: Debenedetti et al. — AgentDojo (NeurIPS 2024)
- **Full Title**: *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (`arXiv:2406.13352`, NeurIPS 2024 Datasets & Benchmarks Track).
- **Core Contribution**: Introduced a stateful, dynamic evaluation framework comprising realistic tool-using environments (Workspace/Email, Slack, Banking, Travel) with deterministic scoring of both **Benign Utility** and **Security (Attack Success Rate / Robustness)**.
- **Key Findings**:
  - Revealed **inverse scaling of vulnerability**: more capable LLMs are often *easier* to hijack because they more reliably follow complex embedded instructions.
  - Demonstrated that prompt-level and single-layer defenses fail to maintain both low ASR and high Utility, especially when legitimate tasks and malicious injections share the same tool set.
- **Limitations & Gaps**: Focuses on benchmarking and evaluating existing defenses rather than delivering a complete Defense-in-Depth runtime enforcement architecture (no cognitive normalization pipeline, no OS/Docker/Seccomp isolation, no live HITL governance).

### Study 3: Debenedetti et al. — CaMeL (2025)
- **Full Title**: *Defeating Prompt Injections by Design* (`arXiv:2503.18813`, Google / Google DeepMind / ETH Zurich, March 2025).
- **Core Contribution**: Proposed **CaMeL (CApabilities for MachinE Learning)**, a system-level defense that separates **control flow** (derived strictly from the trusted user query via a Privileged LLM) from **data flow** (extracted via a Quarantined LLM without tool privileges), using a custom Python interpreter that tracks data provenance ("capabilities") and enforces deterministic security policies before tool execution.
- **Key Findings**: Evaluated on AgentDojo, achieving strong provable control-flow integrity against prompt injections without retraining the base LLM.
- **Limitations & Gaps**:
  - High architectural friction: requires rewriting agent workflows around a custom restricted Python interpreter and dual-LLM orchestration, reducing compatibility with standard tool-calling agents and imposing utility penalties on data-dependent control flows.
  - Lacks a front-end **Cognitive/De-obfuscation Firewall** (no HTML/DOM stripping, invisible Unicode cleaning, recursive Base64/Hex/ROT13 decoding, or Arabic/English semantic inspection).
  - Operates solely at the application/interpreter layer: lacks **OS-level container hardening**, **Seccomp/auditd syscall monitoring**, **ephemeral per-action TTL leases**, **Whitelist Egress Proxy**, and active **Honeytoken exfiltration traps**.

### Study 4: Maiti — Caging the Agents (March 2026)
- **Full Title**: *Caging the Agents: A Zero Trust Security Architecture for Autonomous AI in Healthcare* (`arXiv:2603.17419v1`, Commure / nFactor Technologies, March 2026).
- **Core Contribution**: Deployed a four-layer Zero-Trust containment architecture for nine production OpenClaw agents in healthcare over a 90-day hardening progression:
  1. **Kernel Workload Isolation**: `gVisor` sandboxed containers on Kubernetes.
  2. **Credential Proxy Sidecar**: Eliminates raw API keys from agent containers.
  3. **Network Egress Enforcement**: Per-pod `Kubernetes NetworkPolicy` domain allowlists.
  4. **Prompt Integrity Framework**: Structured metadata envelopes (`openclaw.inbound_meta.v1`), untrusted content labeling, and static `AGENTS.md` anti-injection rules.
- **Key Findings**: Remediated 4 HIGH-severity production credential findings and mapped coverage across 9 of 11 empirical failure modes from Shapira et al. (2026). Crucially, Section 8.1 explicitly acknowledges that the **Prompt Integrity layer is the most brittle layer** because it relies on the LLM voluntarily obeying text rules.
- **Limitations & Gaps**:
  - **No Cognitive/Semantic Firewall**: Relies on static prompt labeling and text rules rather than pre-ingestion normalization (HTML/Unicode/Base64/Hex) and dedicated semantic intent scoring.
  - **No Path-Aware Taint Tracking or Tool-Argument Policy Engine**: Does not track session taint transitions (`tainted -> safe /tmp/outputs` vs. `tainted -> network/secrets`) or support interactive **Human-in-the-Loop (HITL)** approval gates.
  - **No Ephemeral TTL Leases or Active Honeytoken Leak Inspection**: Permissions are static per pod rather than short-lived per-action leases, and outbound payloads are filtered by destination allowlist only (not inspected for canary/honeytoken leakage).
  - **Heavy Cloud Infrastructure Dependency**: Requires Kubernetes, `gVisor`, GCP IAM, and cloud LLM APIs (AWS Bedrock) rather than a lightweight, privacy-preserving local deployment.

### Study 5: Lan & Kaul — The Cognitive Firewall (March 2026)
- **Full Title**: *The Cognitive Firewall: Securing Browser-Based AI Agents Against Indirect Prompt Injection via Hybrid Edge-Cloud Defense* (`arXiv:2603.23791v1`, eBay Inc, March 2026).
- **Core Contribution**: Formalized a three-stage **Defense Funnel** for browser-based agents combining:
  1. **Layer 1 (Edge Sentinel)**: Chromium extension using DOM/CSSOM heuristics (`opacity < 0.1`, `font-size ≈ 0`, off-viewport) + on-device Gemini Nano (`~0.06 ms` average latency).
  2. **Layer 2 (Cloud Deep Planner)**: Server-side LLM (`Llama 3 8B` via Ollama / GPT-4, `~288.1 ms`) with a Security Analyst system prompt for semantic intent analysis.
  3. **Layer 3 (Origin Guard)**: Synchronous JavaScript interceptor enforcing domain allowlists and read-only vs. read-write HTTP verb policies (`~948.6 ms` cumulative).
- **Key Findings**: Across $N = 1{,}000$ samples, Edge-only filtering missed **86.9%** of semantic attacks; adding Layer 2 lowered ASR to **39.2%**; enabling all three layers reduced ASR from **100% to 0.88%** (static) and **0.67%** (adaptive), with a **1.7% FPR** on benign tasks. However, **2.0%** of adaptive "benign-wrapping" attacks still succeeded by tricking Layer 2 into authorizing a permissive read-write mode.
- **Limitations & Gaps**:
  - **Browser-Only Scope**: Operates exclusively on Chromium DOM and `fetch()`/`XHR` calls; provides **no protection for local OS-level tool-using agents** (filesystem access, Docker isolation, Linux syscalls via `Seccomp/auditd`).
  - **No Cross-Step Taint Tracking or Honeytoken Detection**: Lacks stateful session taint propagation across multi-step file/network tools and lacks active Honeytoken leak inspection on outbound payloads.
  - **No Ephemeral TTL Privileges or Anomaly Throttling**: Lacks time-bounded capability leases and container-level anomaly throttling/termination.
  - **No HITL Governance & English-Only**: Section 6.4 explicitly identifies **Human-in-the-Loop interactive permission prompts** as critical unimplemented Future Work to resolve benign-wrapping bypasses and false positives; additionally, no Arabic/bilingual or recursive encoding (Base64/Hex/ROT13) normalization is evaluated.

---

## 3. Comparative Matrix of Literature vs. Proposed Architecture

> **Legend**: ✅ Fully Supported | ⚠️ Partial / Limited | ❌ Not Supported

| Evaluation Dimension | Greshake et al. (2023) | AgentDojo (2024) | CaMeL (2025) | Caging the Agents (Maiti, 2026) | Cognitive Firewall (Lan & Kaul, 2026) | **Proposed System (Ours)** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Pre-Ingestion Normalization (HTML / Unicode / Recursive Decode)** | ❌ | ❌ | ❌ | ❌ | ⚠️ (DOM CSS only) | ✅ (HTML + Unicode + Base64/Hex/ROT13) |
| **Deep Semantic / Cognitive Firewall** | ❌ | ⚠️ (Benchmark only) | ❌ | ⚠️ (Static prompt rules) | ✅ (English only) | ✅ (**Bilingual AR + EN** + Threat Score) |
| **Path-Aware Taint Tracking & Tool Argument Policy** | ❌ | ❌ | ✅ (Custom interpreter) | ❌ | ⚠️ (HTTP verb/origin only) | ✅ (`policies.yaml` + `/tmp/outputs` Utility) |
| **Human-in-the-Loop (HITL) Live Approval** | ❌ | ❌ | ❌ | ❌ | ❌ *(Future Work §6.4)* | ✅ (FastAPI HITL + **C# Live Dashboard**) |
| **Zero-Trust Ephemeral Permissions (`TTL` Leases)** | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (`asyncio` Default Deny + Per-Action TTL) |
| **Active Honeytokens & Outbound Leak Inspector** | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (Unique Decoys + Proxy Payload Scan) |
| **Network Egress Whitelist Enforcement** | ❌ | ❌ | ❌ | ✅ (K8s NetworkPolicy) | ⚠️ (Browser Origin) | ✅ (Dedicated Egress Proxy + No Agent Route) |
| **OS / Kernel Syscall Monitoring & Anomaly Kill** | ❌ | ❌ | ❌ | ✅ (`gVisor` isolation) | ❌ | ✅ (`Seccomp SCMP_ACT_LOG` + `auditd` + Throttle/Kill) |
| **Fully Local / Privacy-Preserving Execution** | ❌ | ⚠️ | ⚠️ | ❌ (Cloud K8s/Bedrock) | ⚠️ (Hybrid Edge-Cloud) | ✅ (100% Local: Windows `Ollama` + Parrot OS VM) |
| **Explicit Ablation Study across All 5 Metrics (`ASR, Recall, FPR, Latency, Utility`)** | ❌ | ⚠️ (ASR & Utility) | ⚠️ (ASR & Utility) | ⚠️ (Audit posture) | ⚠️ (ASR, FPR, Latency) | ✅ (All 5 Metrics + Full Layer Ablation) |

---

## 4. Research Gap Synthesis & Project Contribution

Comparing the state of the art reveals **four interlocking research gaps** that no single existing work resolves simultaneously:

1. **Fragmentation Between Cognitive Filtering and OS-Level Zero-Trust**:
   - Application-layer cognitive defenses (`Lan & Kaul, 2026`) stop presentation and many semantic attacks inside browsers, yet lack OS/container isolation, kernel syscall auditing, and stateful cross-tool taint tracking.
   - Conversely, infrastructure-level Zero-Trust frameworks (`Maiti, 2026`) enforce strong container/network boundaries in cloud Kubernetes, yet rely on brittle static prompt rules (Section 8.1) without pre-ingestion de-obfuscation or deep semantic inspection.
2. **The Security–Utility Tension in Taint & Policy Systems**:
   - Strict capability interpreters (`CaMeL, 2025`) guarantee control-flow integrity at the cost of bespoke runtime complexity, whereas rigid allowlists (`Lan & Kaul, 2026`) incur false positives on legitimate tasks (`1.7% FPR`) and still suffer `2.0%` adaptive benign-wrapping bypasses because they lack **path-aware taint policies** and **Human-in-the-Loop (HITL)** escalation.
3. **Absence of Active Exfiltration Canaries & Ephemeral Privilege Leases**:
   - None of the five reviewed systems combine **ephemeral per-action `TTL` leases** (Default Deny) with **planted `Honeytokens` + deep outbound payload inspection** to detect and halt exfiltration even when an allowed domain or tool path is abused.
4. **Lack of Bilingual (Arabic + English) & Fully Local On-Premise Evaluation**:
   - Existing evaluations focus almost exclusively on English payloads and cloud APIs. Organizations requiring strict data sovereignty need a **100% local, privacy-preserving architecture** (local `7B`/`8B` models via Ollama + hardened Linux VM) evaluated across both Arabic and English adversarial vectors with zero-distortion kernel telemetry (`Seccomp SCMP_ACT_LOG + auditd` instead of `strace`).

### Our Unified Contribution
The **Zero-Trust Cognitive Firewall for Agentic Systems** directly closes these four gaps by unifying three synergistic defense planes inside a fully local, reproducible architecture:
1. **Plane 1 — Bilingual Cognitive & Semantic Firewall**: `Sentinel Normalizer` (hidden DOM/HTML, invisible Unicode, recursive Base64/Hex/ROT13 decoding) $\rightarrow$ local AR/EN `Deep Semantic Inspector` $\rightarrow$ calibrated `Deterministic Decision Matrix`.
2. **Plane 2 — Path-Aware Policy-Based Taint Tracking & Tool Interceptor**: Tracks untrusted source tags across session state via `policies.yaml`, preserving `Utility` (allowing benign writes to `/tmp/outputs`) while blocking dangerous taint-to-sink flows (`tainted -> external network / secrets / delete`) and escalating ambiguous high-risk actions to a **live C# `.NET 8` HITL Dashboard**.
3. **Plane 3 — OS & Network Zero-Trust Engine**: Combines `asyncio` ephemeral `TTL` leases (Default Deny), whitelist-only `Egress Proxy` with active `Honeytoken Leak Inspection`, hardened read-only Docker containers, and low-overhead `Seccomp (SCMP_ACT_LOG) + auditd` syscall anomaly throttling and emergency container termination.

---

## 5. Planned Comparison in Phase 8 (`task-8-final-evaluation`)

In Phase 8, our empirical evaluation (`100+` bilingual attack scenarios + benign utility tasks) and **Ablation Study** (Baseline $\rightarrow$ L1 Only $\rightarrow$ L1+L2 $\rightarrow$ L1+L2+L3 Full Defense) will directly benchmark our achieved `ASR`, `Recall`, `FPR`, per-layer `Latency (ms)`, and `Utility` against the reference baselines established in `AgentDojo (2024)`, `CaMeL (2025)`, `Maiti (2026)`, and `Lan & Kaul (2026)`.
