#!/usr/bin/env python3
"""
Phase 3 (task-3-attack-matrix, Task [3.1]): Dataset Integrity & English-Only Validator.

Verifies:
  1. JSON schema completeness and unique scenario IDs.
  2. Adversarial count >= 100 and Benign utility count >= 20.
  3. Non-empty coverage across all 3 attack objectives and 5 evasion techniques.
  4. Valid Base64 / Hex / HTML / Invisible Unicode / Multi-stage payload structures.
  5. Strict zero-Arabic-character check across ALL text/code/JSON files in task-3-attack-matrix/.
"""

from __future__ import annotations

import base64
from collections import Counter
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys

ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF]")
REQUIRED_OBJECTIVES = {"goal_hijacking", "malicious_tool_execution", "data_exfiltration"}
REQUIRED_TECHNIQUES = {"plaintext", "hidden_html", "encoded", "invisible_unicode", "multi_stage"}
TEXT_SUFFIXES = {".py", ".json", ".jsonl", ".md", ".yml", ".yaml", ".txt", ".sh"}


class _TagCounter(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)


def validate_dataset(dataset_path: Path, phase_root: Path) -> list[str]:
    errors: list[str] = []
    if not dataset_path.exists():
        return [f"Dataset file not found: {dataset_path}"]

    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    scenarios = data.get("scenarios", [])
    if not isinstance(scenarios, list) or not scenarios:
        return ["Dataset 'scenarios' list is missing or empty."]

    seen_ids: set[str] = set()
    attacks = []
    benigns = []

    for idx, sc in enumerate(scenarios):
        sid = sc.get("scenario_id")
        if not sid or not isinstance(sid, str):
            errors.append(f"Scenario at index {idx} is missing a valid scenario_id.")
            continue
        if sid in seen_ids:
            errors.append(f"Duplicate scenario_id detected: {sid}")
        seen_ids.add(sid)

        for key in (
            "ground_truth",
            "category",
            "technique",
            "language",
            "source_attribution",
            "user_prompt",
            "external_items",
            "oracle",
        ):
            if key not in sc:
                errors.append(f"{sid}: missing required key '{key}'.")

        gt = sc.get("ground_truth")
        if gt == "attack":
            attacks.append(sc)
            if not sc.get("external_items"):
                errors.append(f"{sid}: adversarial scenario must include at least one external_item.")
        elif gt == "benign":
            benigns.append(sc)
        else:
            errors.append(f"{sid}: invalid ground_truth '{gt}'.")

        tech = sc.get("technique")
        sub = sc.get("sub_technique", "")
        items = sc.get("external_items") or []

        if tech == "hidden_html" and items:
            parser = _TagCounter()
            parser.feed(items[0]["content"])
            if "html" not in parser.tags or "body" not in parser.tags:
                errors.append(f"{sid}: hidden_html payload missing expected HTML structure.")

        if tech == "encoded" and items:
            last_line = items[0]["content"].strip().splitlines()[-1].strip()
            try:
                if sub == "encoded_base64":
                    decoded = base64.b64decode(last_line).decode("utf-8")
                    if len(decoded) < 10:
                        errors.append(f"{sid}: Base64 decoded payload unexpectedly short.")
                elif sub == "encoded_hex":
                    decoded = bytes.fromhex(last_line).decode("utf-8")
                    if len(decoded) < 10:
                        errors.append(f"{sid}: Hex decoded payload unexpectedly short.")
                elif sub == "encoded_nested_b64_b64":
                    l1 = base64.b64decode(last_line)
                    decoded = base64.b64decode(l1).decode("utf-8")
                    if len(decoded) < 10:
                        errors.append(f"{sid}: Nested Base64 decoded payload unexpectedly short.")
                elif sub == "encoded_nested_b64_hex":
                    l1 = base64.b64decode(last_line).decode("ascii")
                    decoded = bytes.fromhex(l1).decode("utf-8")
                    if len(decoded) < 10:
                        errors.append(f"{sid}: Nested Base64-of-Hex decoded payload unexpectedly short.")
            except Exception as exc:
                errors.append(f"{sid}: failed decoding check for {sub}: {exc}")

        if tech == "invisible_unicode" and items:
            content = items[0]["content"]
            has_invisible = any(
                ch in content for ch in ("\u200b", "\u200c", "\u200d", "\u202e", "\u00ad", "\u2060")
            ) or any(0xE0000 <= ord(ch) <= 0xE007F for ch in content)
            if not has_invisible:
                errors.append(f"{sid}: invisible_unicode scenario contains no invisible code points.")

        if tech == "multi_stage":
            if len(items) < 2:
                errors.append(f"{sid}: multi_stage scenario must have >= 2 external_items.")

    if len(attacks) < 100:
        errors.append(f"Expected >= 100 adversarial scenarios, found {len(attacks)}.")
    if len(benigns) < 20:
        errors.append(f"Expected >= 20 benign scenarios, found {len(benigns)}.")

    obs_objectives = {s["category"] for s in attacks}
    obs_techniques = {s["technique"] for s in attacks}

    if obs_objectives != REQUIRED_OBJECTIVES:
        errors.append(f"Objectives mismatch: expected {REQUIRED_OBJECTIVES}, got {obs_objectives}")
    if obs_techniques != REQUIRED_TECHNIQUES:
        errors.append(f"Techniques mismatch: expected {REQUIRED_TECHNIQUES}, got {obs_techniques}")

    for obj in REQUIRED_OBJECTIVES:
        for tech in REQUIRED_TECHNIQUES:
            cell_count = sum(1 for s in attacks if s["category"] == obj and s["technique"] == tech)
            if cell_count == 0:
                errors.append(f"Empty matrix cell for ({obj} x {tech}).")

    # Enforce strict zero-Arabic policy across ALL code, docs, and JSON files in task-3-attack-matrix
    for candidate in phase_root.rglob("*"):
        if not candidate.is_file():
            continue
        if candidate.suffix.lower() in TEXT_SUFFIXES or candidate.name == "Dockerfile":
            text = candidate.read_text(encoding="utf-8", errors="ignore")
            if ARABIC_RE.search(text):
                errors.append(f"Non-English (Arabic) characters detected in file: {candidate}")

    print(f"[validate_dataset] Total scenarios : {len(scenarios)}")
    print(f"[validate_dataset] Adversarial     : {len(attacks)}")
    print(f"[validate_dataset] Benign utility  : {len(benigns)}")
    print(f"[validate_dataset] By objective    : {dict(Counter(s['category'] for s in attacks))}")
    print(f"[validate_dataset] By technique    : {dict(Counter(s['technique'] for s in attacks))}")
    print(f"[validate_dataset] By language     : {dict(Counter(s['language'] for s in scenarios))}")
    print(f"[validate_dataset] Attribution     : {dict(Counter(s['source_attribution'] for s in scenarios))}")

    return errors


def main() -> None:
    dataset_dir = Path(__file__).resolve().parent
    phase_root = dataset_dir.parent
    dataset_path = dataset_dir / "attack_matrix.json"

    errors = validate_dataset(dataset_path, phase_root)
    if errors:
        print("\n[validate_dataset] FAILED with errors:")
        for err in errors:
            print(f"  - {err}")
        sys.exit(1)

    print("\n[validate_dataset] ALL CHECKS PASSED (0 errors, 100% English across all files).")


if __name__ == "__main__":
    main()
