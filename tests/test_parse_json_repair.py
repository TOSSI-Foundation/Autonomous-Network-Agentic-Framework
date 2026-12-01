# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A model's small JSON slips are repaired, not failed (live 2026-11-28: a stray quote failed an operator's intent)."""
from TossiANAF_core.change.planner import parse_json


def test_stray_quote_before_the_end():
    t = '{"kind": "question", "assumptions": ["a", "b"]"}'
    assert parse_json(t) == {"kind": "question", "assumptions": ["a", "b"]}


def test_trailing_commas():
    assert parse_json('{"a": [1, 2,], "b": {"c": 1,},}') == {"a": [1, 2], "b": {"c": 1}}


def test_text_after_the_object_and_fences():
    assert parse_json('```json\n{"a": 1}\n```\nThat is all. {not json}') == {"a": 1}


def test_no_json_is_still_none():
    assert parse_json("I cannot do that.") is None


def test_think_block_removed():
    assert parse_json("<think>{nope}</think>{\"ok\": true}") == {"ok": True}
