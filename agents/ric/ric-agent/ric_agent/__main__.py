# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import sys

from .api import main, main_ops
from .xapp_api import main_xapps

# `python -m ric_agent ops`: the RIC ops agent (its repairs only, started and stopped with the RICs by the deploy agent)
# `python -m ric_agent xapps`: the xApp deploy agent (any xApp from its descriptor; its own service and port)
{"ops": main_ops, "xapps": main_xapps}.get(sys.argv[1] if len(sys.argv) > 1 else "", main)()
