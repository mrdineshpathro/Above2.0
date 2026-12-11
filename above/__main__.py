"""Allow ``python -m above`` to invoke the CLI."""

from above.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
