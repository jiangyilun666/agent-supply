"""Allow ``python -m agent_supply`` to behave like the console script."""

from __future__ import annotations

from .cli import main

raise SystemExit(main())
