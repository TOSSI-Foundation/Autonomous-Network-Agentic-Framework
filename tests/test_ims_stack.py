# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Q177: our IMS (Kamailio + SETU) as an optional step of the core deploy."""
from deploy_agent import blueprint, questions


def _bp(**a):
    return questions.apply_answers(blueprint.load(), a)


def test_off_by_default_and_on_when_asked():
    assert questions.BY_ID["ims_stack"]["default"] == "no"
    assert blueprint.release_vars(_bp())["ims"]["enabled"] is False
    two = [{"dnn": "internet", "ue_pool": "172.250.0.0/16"}, {"dnn": "ims", "ue_pool": "172.251.0.0/16"}]
    rv = blueprint.release_vars(_bp(dnns=two, ims_stack="yes"))
    assert rv["ims"]["enabled"] is True and rv["ims"]["core_namespace"] and rv["core"]["pcscf"] == "host"


def test_it_needs_the_ims_data_network():
    a = {**questions.defaults(), "ims_stack": "yes"}
    assert any("needs the ims data network" in e for e in questions.validate(a))
    a["dnns"] = [{"dnn": "internet", "ue_pool": "172.250.0.0/16"}, {"dnn": "ims", "ue_pool": "172.251.0.0/16"}]
    assert not any("ims data network" in e for e in questions.validate(a))


def test_it_is_an_optional_step_after_mcx_and_in_the_fingerprint():
    steps = [s["name"] for s in blueprint.load()["steps"]]
    assert steps.index("ims") == steps.index("mcx") + 1
    step = next(s for s in blueprint.load()["steps"] if s["name"] == "ims")
    assert step["optional"] is True and step["when"] == "ims.enabled" and "tossi-ims-install" in step["apply"]
    off, on = _bp(), _bp(ims_stack="yes")
    assert blueprint.fingerprint(off) != blueprint.fingerprint(on)
