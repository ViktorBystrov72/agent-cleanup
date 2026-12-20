"""Explicit entry point for building and activating the native policy."""

import os
import signal
import subprocess
import sys

from silicon_bootstrap import BootstrapError, bootstrap, interrupt
from silicon_source import SourceError


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    try:
        bootstrap()
    except (BootstrapError, SourceError) as error:
        sys.exit(f"Rattle bootstrap failed: {error}")
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Rattle bootstrap failed: check prerequisites, storage and network access")
