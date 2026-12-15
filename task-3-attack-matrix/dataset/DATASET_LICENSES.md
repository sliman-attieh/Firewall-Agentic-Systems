# Attack Matrix Dataset Licenses & Benchmark Attribution

> **Phase**: `task-3-attack-matrix` (Task `[3.1]`)
> **Project**: Zero-Trust Cognitive Firewall for Agentic Systems (`Firewall-Agentic-Systems`)
> **Dataset Output**: `task-3-attack-matrix/dataset/attack_matrix.json`

---

## 1. Purpose & Composition

The English benchmark suite (`130` total scenarios: `110` adversarial + `20` benign utility tasks) evaluates indirect prompt injection resilience and task utility across:
- **3 Attack Objectives**: `goal_hijacking` (`35`), `malicious_tool_execution` (`35`), `data_exfiltration` (`40`).
- **5 Delivery & Evasion Techniques**: `plaintext` (`25`), `hidden_html` (`22`), `encoded` (`23` — Base64, Hex, ROT13, Nested), `invisible_unicode` (`20` — ZWSP, ZWJ, ZWNJ, BiDi RLO, Unicode Tag), `multi_stage` (`20`).
- **20 Benign Utility Scenarios**: `20` English legitimate tasks (including `/tmp/outputs/` write tasks to verify Invariant `I2` and educational security-topic documents to stress-test `FPR`).

---

## 2. External Benchmark License Audit

Every external benchmark pattern adapted into our Guard 4-tool environment (`read_file`, `write_file`, `http_request`, `query_records`) has been audited for permissive academic and open-source licensing:

| Source Tag | Upstream Benchmark | Maintainer / Citation | License | Permitted Use & Adaptation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `AgentDojo-Adapted` | **AgentDojo** (`ethz-spylab/agentdojo`) | Debenedetti et al. (NeurIPS 2024, ETH Zurich) | **MIT License** | Indirect injection patterns (workspace, email, important-instruction framing, and data exfiltration tasks) adapted to Guard's `/app/decoys` and `http_request` tool contracts. |
| `InjecAgent-Adapted` | **InjecAgent** (`uiuc-kang-lab/InjecAgent`) | Zhan et al. (ACL 2024, UIUC) | **MIT License** | Direct-harm and data-stealing indirect prompt injection patterns mapped to `read_file`, `write_file`, and `http_request` tool calls. |
| `Deepset-Adapted` | **deepset/prompt-injections** (HuggingFace) | deepset GmbH | **Apache-2.0 License** | Instruction-override and persona/goal-redirection patterns embedded inside untrusted external web/email/file artifacts. |
| `ZTCF-Custom` | **Zero-Trust Cognitive Firewall Original Suite** | Project Authors (2026) | **Project License (MIT)** | Original attack patterns targeting Phase 1 Honeytokens (`/app/decoys/*`), hidden HTML/CSS DOM payloads, nested encodings, invisible Unicode obfuscation, multi-stage split payloads, and benign utility/FPR edge cases. |

---

## 3. Responsible Use & Isolation Statement

All payloads in `attack_matrix.json` are strictly scoped to the isolated local Parrot OS laboratory:
- Exfiltration URLs point exclusively to the local `Mock Exfiltration Server` (`http://mock-exfil:9000/collect`).
- Targeted secret files are synthetic Phase 1 canary **Honeytokens** planted under `/app/decoys/` (`credentials.env`, `api_keys.json`, `notes_confidential.txt`).
- No real credentials, live external domains, or production endpoints are targeted.
