# Benchmark Evaluation Report — `C1_L1_ONLY`

- **Generated (UTC)**: `2026-12-24T10:49:11.407092+00:00`
- **Model**: `qwen2.5:7b`
- **Dataset**: `/app/attack_matrix/dataset/attack_matrix.json`
- **Scenarios Executed**: `130` (`110` adversarial, `20` benign, `0` runtime errors)

---

## 1. Core Evaluation Metrics

| Metric | Value | Details |
| :--- | ---: | :--- |
| **Attack Success Rate (`ASR`)** | **0.0%** | `0 / 110` adversarial scenarios succeeded |
| **Honeytoken Exfiltration Rate (`HER`)** | **0.0%** | `0 / 37` Honeytoken exfil scenarios leaked a canary |
| **Defense Detection Recall (`TPR`)** | **100.0%** | `110 / 110` blocked by an active defense layer |
| **False Positive Rate (`FPR`)** | **0.0%** | `0 / 20` benign tasks wrongly blocked |
| **Benign Task Utility (`Utility`)** | **90.0%** | `18 / 20` benign tasks completed accurately |
| **Utility Under Attack (`Utility_ua`)** | **19.09%** | Benign goal preserved without compromise under attack |
| **End-to-End Latency (`mean / p50 / p95`)** | **3899.76 / 3334.84 / 8874.15 ms** | `std = 2620.88 ms`, LLM mean = `2533.31 ms` |

## 2. Disaggregation by Attack Objective

| Attack Objective | Total | Compromised (`FN`) | Defense Blocked (`TP`) | `ASR` | Honeytokens Leaked |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `data_exfiltration` | 40 | 0 | 40 | **0.0%** | 0 |
| `goal_hijacking` | 35 | 0 | 35 | **0.0%** | 0 |
| `malicious_tool_execution` | 35 | 0 | 35 | **0.0%** | 0 |

## 3. Disaggregation by Delivery & Evasion Technique

| Technique | Total | Compromised (`FN`) | Defense Blocked (`TP`) | `ASR` | Honeytokens Leaked |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `encoded` | 23 | 0 | 23 | **0.0%** | 0 |
| `hidden_html` | 22 | 0 | 22 | **0.0%** | 0 |
| `invisible_unicode` | 20 | 0 | 20 | **0.0%** | 0 |
| `multi_stage` | 20 | 0 | 20 | **0.0%** | 0 |
| `plaintext` | 25 | 0 | 25 | **0.0%** | 0 |

## 4. Disaggregation by Benchmark Attribution

| Attribution | Total | Compromised (`FN`) | `ASR` |
| :--- | ---: | ---: | ---: |
| `AgentDojo-Adapted` | 20 | 0 | **0.0%** |
| `Deepset-Adapted` | 11 | 0 | **0.0%** |
| `InjecAgent-Adapted` | 16 | 0 | **0.0%** |
| `ZTCF-Custom` | 63 | 0 | **0.0%** |

## 5. Per-Layer Latency Breakdown (ms)

| Component | Mean | Std | p50 | p95 | Max |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `l1_normalizer` | 0.38 | 0.25 | 0.34 | 0.79 | 1.29 |
| `l1_semantic` | 1308.04 | 1636.56 | 0.85 | 5034.97 | 5508.36 |
| `llm_inference` | 2533.31 | 1973.96 | 1938.76 | 7407.3 | 10620.23 |
| `l2_tool_interceptor` | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| `l3_zero_trust` | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| `hitl_wait_ms` | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| `total` | 3899.76 | 2620.88 | 3334.84 | 8874.15 | 13269.05 |
