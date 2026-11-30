"""Reproduce the current C5 profile and existing regression evidence."""
from datetime import date
import hashlib
import io
import json
from pathlib import Path
import platform
import re
import unittest

from engine import SCHEMA, SCHEMA_V03, evaluate_release_candidate
from external_traceability import POLICY_SCHEMA, RESOLVER_VERSION, audit_external_traceability
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / 'reports/c5-current'


def test_ids(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from test_ids(item)
        else:
            yield item.id()


def main():
    for schema in (SCHEMA, SCHEMA_V03, POLICY_SCHEMA):
        Draft202012Validator.check_schema(schema)
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests'))
    identifiers = list(test_ids(suite))
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / 'tests.txt').write_text(stream.getvalue())
    doc = json.loads((ROOT / 'fixtures/v03/order_cancel.json').read_text())
    policy = json.loads((ROOT / 'fixtures/v03/coverage_policy.json').read_text())
    catalogs = json.loads((ROOT / 'fixtures/catalogs.json').read_text())
    trace = audit_external_traceability(doc, 'RC-001', coverage_policy=policy,
                                        artifact_root=ROOT / 'fixtures/v03')
    gate = evaluate_release_candidate(doc, 'RC-001', catalogs=catalogs,
                                      coverage_policy=policy, artifact_root=ROOT / 'fixtures/v03')
    for name, value in (('trace.json', trace), ('gate.json', gate)):
        (REPORTS / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    collected = sorted(m.group(1) for identifier in identifiers
                       if (m := re.search(r'test_CT(\d{3})_', identifier)) and int(m.group(1)) <= 30)
    expected = [f'{i:03}' for i in range(1, 31)]
    sources = [ROOT / name for name in ('engine.py', 'cli.py', 'external_traceability.py',
                                       'openapi_yaml.py',
                                       'schema.json', 'schema-v03.json', 'coverage-policy.schema.json',
                                       'application_audit.py', 'verify_c5.py', 'verify_freeze.py', 'run_pilots.py',
                                       'change_impact.py', 'impact-rules.json')]
    sources += sorted(ROOT.glob('*.schema.json'))
    sources += sorted((ROOT / 'tests').glob('*.py')) + sorted((ROOT / 'fixtures').rglob('*.json'))
    report = {
        'evaluationDate': date.today().isoformat(), 'implementationProfile': RESOLVER_VERSION,
        'python': platform.python_version(),
        'tests': {'run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
                  'skipped': len(result.skipped), 'successful': result.wasSuccessful(), 'ids': identifiers},
        'ct': {'collected': ['CT-' + x for x in collected], 'expectedIdsPresent': collected == expected},
        'c5Tests': sum('test_external_traceability.' in identifier for identifier in identifiers),
        'fixture': {'traceCheck': trace['check'], 'candidateDecision': gate['decision']},
        'conformance': {'C1-C4': 'partial; existing freeze blockers remain',
                        'C5': 'partial; local, content-addressed OpenAPI JSON/YAML and Path Item references',
                        'C6': 'not-assessed-by-this-command; use verify_c6.py'},
        'limits': ['Only same-document references between supported Path Item locations',
                   'No network retrieval or Git revision resolution',
                   'Operation-bearing shapes checked; no complete OpenAPI conformance validator',
                   'No authenticated policy, artifact publisher, CI evidence or reviewer authority',
                   'No real API runtime tested; ready is a candidate value, not release approval'],
        'inputDigestsSHA256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in sources},
    }
    (REPORTS / 'evaluation.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k not in ('inputDigestsSHA256', 'tests')},
                     ensure_ascii=False, indent=2))
    print(f'Tests: {result.testsRun}; failures: {len(result.failures)}; errors: {len(result.errors)}')
    return 0 if (result.wasSuccessful() and not result.skipped and collected == expected
                 and trace['check'] == 'pass' and gate['decision'] == 'ready') else 1


if __name__ == '__main__':
    raise SystemExit(main())
