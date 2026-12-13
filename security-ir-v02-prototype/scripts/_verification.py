"""Record the checkout inputs shared by the verification reports."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / 'src/security_design_ir/schemas'


def input_digests(*extra_files, relative_to=ROOT):
    sources = [ROOT / 'Makefile', ROOT / 'requirements.txt', *extra_files]
    for directory in ('cmd', 'internal', 'scripts', 'src', 'testdata', 'tests'):
        sources.extend(
            path for path in (ROOT / directory).rglob('*')
            if path.suffix in ('.py', '.json', '.yml', '.yaml') and path.is_file()
        )
    return {
        path.relative_to(relative_to).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(sources)
    }
