"""Allow running the checker with ``python -m pyptpchecker``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
