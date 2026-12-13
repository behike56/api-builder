"""Start the Security Design IR CLI from a source checkout."""
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from internal.bootstrap import run_cli

    run_cli()
