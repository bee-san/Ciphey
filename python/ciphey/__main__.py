"""The `ciphey` command."""

import signal
import sys

from ._ciphey import run_cli


def main() -> None:
    """Runs the ciphey command with this program's arguments."""
    # Python's own handler only acts once the Rust code returns, so Ctrl-C would do nothing
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    sys.exit(run_cli(["ciphey", *sys.argv[1:]]))


if __name__ == "__main__":
    main()
