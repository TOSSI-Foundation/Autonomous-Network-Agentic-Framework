# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Which products' agents the platform install puts on a server (deploy_agent/products.py)."""
import pytest

from deploy_agent import blueprint, products


def test_parse_always_has_the_core_and_refuses_an_unknown_product():
    assert products.parse("ran") == {"core", "ran"}
    assert products.parse(" Core , SMO ") == {"core", "smo"}
    with pytest.raises(ValueError, match="not a TOSSI product: nwdaf"):
        products.parse("core,nwdaf")


def test_a_new_server_gets_every_product_unless_it_asks_for_fewer(tmp_path):
    assert products.chosen(str(tmp_path), None) == {"core", "ran", "smo"}
    assert products.chosen(str(tmp_path), {"core"}) == {"core"}


def test_an_update_keeps_the_choice_and_asking_only_adds(tmp_path):
    d = str(tmp_path)
    products.save(d, {"core"})
    assert products.chosen(d, None) == {"core"}                      # ./tossi install again: still the core only
    assert products.chosen(d, {"core", "ran"}) == {"core", "ran"}    # ./tossi add --ran
    products.save(d, {"core", "ran", "smo"})
    assert products.chosen(d, {"core"}) == {"core", "ran", "smo"}    # --core never removes what is installed


def test_an_unreadable_record_is_no_record(tmp_path):
    (tmp_path / products.FILE).write_text("not json")
    assert products.saved(str(tmp_path)) is None
    assert products.chosen(str(tmp_path), None) == {"core", "ran", "smo"}


def test_the_platform_steps_of_a_core_only_install():
    bp = blueprint.load(kind="platform")
    names = [s["name"] for s in products.steps_for(bp, {"core"})["steps"]]
    assert names == ["target", "kubernetes", "images", "agent-control", "nms", "nms-address", "monitoring", "learning", "agents"]
    assert products.left_out(bp, {"core"}) == ["ran", "smo"]
    ran = [s["name"] for s in products.steps_for(bp, {"core", "ran"})["steps"]]
    assert "ran-agent" in ran and "ran-services" in ran and "smo-agent" not in ran


def test_every_optional_platform_step_belongs_to_a_product_and_the_platform_steps_to_none():
    for s in blueprint.load(kind="platform")["steps"]:
        if s.get("optional"):
            assert s.get("product") in ("ran", "smo"), s["name"]
        else:
            assert not s.get("product"), s["name"]              # the NMS and the agents: every install has them


def test_the_fingerprint_does_not_change_with_the_products():
    bp = blueprint.load(kind="platform")
    assert blueprint.fingerprint(products.steps_for(bp, {"core"})) == blueprint.fingerprint(bp)   # add --ran reruns nothing
