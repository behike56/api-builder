"""Start the loopback CI evidence producer from a source checkout."""
import argparse
from pathlib import Path
import sys

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from internal.bootstrap import run_ci_pilot

    run_ci_pilot(args.output)
