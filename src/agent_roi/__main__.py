from __future__ import annotations

import sys

from .cli.sentinel import main

raise SystemExit(main(sys.argv[1:] or ["demo"]))
