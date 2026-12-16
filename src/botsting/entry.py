"""Keep installation errors readable even when the full CLI cannot import."""

import sys

from botsting.exits import EXIT_FAILED


def main() -> int:
    try:
        from botsting.cli import main as run
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        print("Missing httpx. Reinstall BotSting with its dependencies in the active environment.", file=sys.stderr)
        return EXIT_FAILED
    return run()
