# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Inject TossiANAF's structured Task-T scenarios into the installed a2a_t prompt-resource tree.

This makes our actionable operations FIRST-CLASS A2A-T Task-T (a slot schema + template + catalog
entry), so they are structured + validated + negotiable — instead of free-form text passed as
metadata. Run once at image build (after `pip install a2a-t-sdk`). Idempotent.

Scenario 1: `upf-scale` — slots {nf, action, count}. The template-URI-directed SDK methods
(generate_task_prompt_from_data_with_schema / validate_task_prompt_and_data_filling) load the slot
schema + template from these paths.
"""
import json
import os

import a2a_t

BASE = os.path.join(os.path.dirname(a2a_t.__file__), "prompt_resources")

SCENARIOS = {
    "upf-scale": {
        "catalog": {
            "scenario_code": "upf-scale",
            "scenario_name": "UPF Horizontal Scaling Task",
            "description": ("Used to generate an A2A-T task request to scale a 5G-core UPF network "
                            "function out or in by a number of instances."),
            "example": "Scale out the UPF by adding 1 instance.",
        },
        "slot": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "nf": {"type": "string",
                       "description": "The 5G-core network function to scale. Allowed value: UPF.",
                       "examples": ["UPF"], "x-a2at-value-constraint": "Allowed value: UPF"},
                "action": {"type": "string",
                           "description": "Scaling direction: 'out' to add an instance, 'in' to remove one.",
                           "enum": ["out", "in"], "examples": ["out"],
                           "x-a2at-value-constraint": "Allowed values: out, in"},
                "count": {"type": "integer",
                          "description": "How many instances to add or remove.",
                          "minimum": 1, "maximum": 8, "examples": [1]},
            },
            "required": ["nf", "action", "count"],
        },
        "template": (
            "## Operation Type\n\nUPF horizontal scaling\n\n"
            "## Network Function\n\n{{nf}} (required)\n\n"
            "Requirement: the 5G-core network function to scale. Allowed value: UPF.\n\n"
            "## Scaling Action\n\n{{action}} (required)\n\n"
            "Requirement: 'out' to add an instance, 'in' to remove one.\n\n"
            "## Instance Count\n\n{{count}} (required)\n\n"
            "Requirement: how many instances to add or remove (1-8).\n"),
    },
}

LANGS = ("en-US",)


def inject() -> None:
    for code, spec in SCENARIOS.items():
        for lang in LANGS:
            slot_dir = f"{BASE}/slots/Task-T/network-layer/{code}/v1/{lang}"
            tmpl_dir = f"{BASE}/templates/Task-T/network-layer/{code}/v1/{lang}"
            os.makedirs(slot_dir, exist_ok=True)
            os.makedirs(tmpl_dir, exist_ok=True)
            with open(f"{slot_dir}/slot.json", "w") as f:
                json.dump(spec["slot"], f, indent=2)
            with open(f"{tmpl_dir}/template.md", "w") as f:
                f.write(spec["template"])
            scen_f = f"{BASE}/scenarios/{lang}/scenarios.json"
            with open(scen_f) as f:
                d = json.load(f)
            arr = d.get("scenarios") if isinstance(d, dict) and "scenarios" in d else d
            if not any(s.get("scenario_code") == code for s in arr):
                arr.append(spec["catalog"])
            with open(scen_f, "w") as f:
                json.dump(d, f, indent=2, ensure_ascii=False)
            print(f"[inject_taskt] {code} -> {lang} (slot+template+catalog)")


if __name__ == "__main__":
    inject()
