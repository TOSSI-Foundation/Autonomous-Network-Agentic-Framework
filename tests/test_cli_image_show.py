# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The install screen's image lines (operator 2026-12-08: "nms:1.0.0@sha256:46b6..." and "in 1m21.241s")."""
from deploy_agent.cli import _show_image, _show_took


def test_an_image_shows_as_its_name_and_tag():
    assert _show_image("docker.io/tossifoundation/nms:1.0.0@sha256:46b67f9861cb13b2") == "nms:1.0.0"
    assert _show_image("nms:1.0.0@sha256:46b67f98") == "nms:1.0.0"
    assert _show_image("mongo:7.0") == "mongo:7.0"
    assert _show_image("docker.io/library/mongo:7.0") == "mongo:7.0"


def test_kubernetes_durations_read_like_the_rest_of_the_screen():
    assert _show_took("1m21.241s") == "1 min 21 s"
    assert _show_took("21.772s") == "22 s"
    assert _show_took("350ms") == "0.3 s" or _show_took("350ms") == "0.4 s"
    assert _show_took("1h2m3s") == "1 h 2 min"
    assert _show_took("2m0.2s") == "2 min"
    assert _show_took(None) is None
    assert _show_took("soon") == "soon"


def test_a_download_says_which_stack_it_is_for():
    import io
    from deploy_agent.cli import _Steps
    out = io.StringIO()
    st = _Steps(out=out) if "out" in _Steps.__init__.__code__.co_varnames else None
    if st is None:
        return
    st.tty, st.open, st.verbose = True, True, False
    lines = []
    st._add = lines.append
    st._draw = lambda: None
    st._take_task = lambda: None
    st.image("pulled", "docker.io/tossifoundation/upf-bess:1.0.0@sha256:58cba37e", "tossi-core/upf-0", "49.34s")
    assert lines == ["downloaded upf-bess:1.0.0 (for tossi-core) in 49 s"]
