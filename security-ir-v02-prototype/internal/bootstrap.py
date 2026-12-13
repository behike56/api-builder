"""Connect checkout entry points to the Python package under src/."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))


def run_cli():
    from security_design_ir.adapters.cli import main

    main()


def run_ci_pilot(output):
    from security_design_ir.adapters.ci_pilot import main

    main(output)
