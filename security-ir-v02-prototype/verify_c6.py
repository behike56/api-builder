"""Reproduce C6 requirements, CT-001..035, and the full synthetic vertical flow."""
import copy
from datetime import date
import hashlib
import io
import json
from pathlib import Path
import platform
import re
import unittest

from change_impact import analyze_changes
from engine import evaluate_release_candidate
from external_traceability import RESOLVER_VERSION
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / 'fixtures/v03/c6'
REPORTS = ROOT / 'reports/c6-current'


def test_ids(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from test_ids(item)
        else:
            yield item.id()


def load(path):
    return json.loads(path.read_text())


def main():
    schemas = sorted(ROOT.glob('*.schema.json')) + [ROOT / 'schema.json', ROOT / 'schema-v03.json']
    for path in schemas:
        Draft202012Validator.check_schema(load(path))
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests'))
    identifiers = list(test_ids(suite))
    stream = io.StringIO()
    tests = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / 'tests.txt').write_text(stream.getvalue())
    baseline, pending, refreshed = (load(FIXTURES / name) for name in ('baseline.json', 'pending.json', 'refreshed.json'))
    policy, change, completions = (load(FIXTURES / name) for name in ('coverage_policy.json', 'changes.json', 'completions.json'))
    catalogs = load(ROOT / 'fixtures/catalogs.json')
    impact = analyze_changes(baseline, pending, change, 'RC-001', coverage_policy=policy, artifact_root=FIXTURES)
    report_schema, plan_schema = load(ROOT / 'impact-report.schema.json'), load(ROOT / 'reassessment-plan.schema.json')
    Draft202012Validator(report_schema).validate(impact)
    Draft202012Validator(plan_schema).validate(impact['plan'])

    def gate(doc, done=None):
        return evaluate_release_candidate(doc, 'RC-001', catalogs=catalogs, baseline_doc=baseline,
                                           change_set=change, completions=done, coverage_policy=policy,
                                           artifact_root=FIXTURES)

    baseline_gate = evaluate_release_candidate(baseline, 'RC-001', catalogs=catalogs,
                                               coverage_policy=load(FIXTURES / 'baseline_coverage.json'),
                                               artifact_root=FIXTURES)
    pending_gate = gate(pending)
    not_completed = gate(refreshed)
    completed_gate = gate(refreshed, completions)
    blocked_doc = copy.deepcopy(refreshed)
    next(n for n in blocked_doc['nodes'] if n['id'] == 'F-001')['attributes'].update(
        severity='critical', disposition='open')
    blocked_gate = gate(blocked_doc, completions)
    for label, report in (('baseline-gate', baseline_gate), ('pending-gate', pending_gate),
                          ('refreshed-without-receipts', not_completed), ('completed-gate', completed_gate),
                          ('critical-finding-gate', blocked_gate)):
        (REPORTS / (label + '.json')).write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + '\n')
        if 'impactReport' in report:
            Draft202012Validator(report_schema).validate(report['impactReport'])
    for name, report in (('impact.json', impact), ('plan.json', impact['plan'])):
        (REPORTS / name).write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + '\n')
    decisions = [r['decision'] for r in (baseline_gate, pending_gate, not_completed, completed_gate, blocked_gate)]
    expected = ['ready', 'review-required', 'review-required', 'ready', 'blocked']
    historical = {n['id']: n for n in baseline['nodes'] if n['kind'] in (
        'Evidence', 'EvidenceValidityAssessment', 'AssuranceAssessment', 'VerificationActivity')}
    retained = {n['id']: n for n in refreshed['nodes'] if n['id'] in historical}
    vertical = {
        'scenario': 'cancelOrder authorization change, unchanged OpenAPI contract',
        'stages': dict(zip(('baseline', 'changed-with-old-evidence', 'new-evidence-without-reviews',
                           'reassessed', 'critical-finding'), decisions)),
        'expectedDecisionsMatch': decisions == expected,
        'oldObservationAndAssessmentRecordsUnchanged': historical == retained,
        'oldObservationResult': historical['EVD-001']['attributes']['result'],
        'newObservationResult': next(n for n in refreshed['nodes'] if n['id'] == 'EVD-002')['attributes']['result'],
        'planStableAcrossNewEvidence': impact['plan']['id'] == completed_gate['impactReport']['plan']['id'],
        'allTasksCompleted': all(t['status'] == 'complete' for t in completed_gate['reassessment']['tasks']),
        'completedDerivedEvidence': completed_gate['derivedAssurance']['evidence'],
        'completedDerivedClaims': completed_gate['derivedAssurance']['claims'],
    }
    (REPORTS / 'vertical-flow.json').write_text(json.dumps(vertical, ensure_ascii=False, indent=2) + '\n')
    collected = sorted(m.group(1) for name in identifiers if (m := re.search(r'test_CT(\d{3})_', name)))
    c6_tests = [name for name in identifiers if name.startswith('test_change_impact.')]
    sources = sorted(ROOT.glob('*.py')) + schemas + [ROOT / 'impact-rules.json']
    sources += sorted((ROOT / 'tests').glob('*.py')) + sorted((ROOT / 'fixtures').rglob('*.json'))
    sources += sorted((ROOT / 'fixtures').glob('*.py'))
    requirement_tests = {
        'C6-01': ['test_CT031_', 'test_baseline_and_changeset_scope_'],
        'C6-02': ['test_missing_element_', 'test_removed_external_', 'test_rename_requires_', 'test_openapi_and_policy_'],
        'C6-03': ['test_CT031_', 'test_control_change_', 'test_cycles_', 'test_rule_gaps_', 'test_design_criterion_'],
        'C6-04': ['test_potential_mapping_', 'test_confirmed_path_'],
        'C6-05': ['test_CT034_', 'test_unknown_classification_', 'test_omitted_external_', 'test_partial_unavailability_',
                  'test_unchanged_reference_'],
        'C6-06': ['test_CT031_', 'test_shared_evidence_', 'test_output_schemas_'],
        'C6-07': ['test_CT032_', 'test_old_observations_', 'test_end_to_end_'],
        'C6-08': ['test_CT035_', 'test_end_to_end_', 'test_completion_flags_', 'test_changed_build_',
                  'test_relabelled_ci_', 'test_receipt_and_assessment_', 'test_bound_candidate_',
                  'test_cli_impact_', 'test_rejected_review_', 'test_approved_assessment_', 'test_explicit_c6_'],
        'C6-09': ['test_same_inputs_', 'test_cli_impact_'],
    }
    traceability = {key: {'status': 'verified-in-synthetic-prototype',
                          'tests': sorted(name for name in c6_tests if any(
                              name.rsplit('.', 1)[-1].startswith(prefix) for prefix in prefixes))}
                   for key, prefixes in requirement_tests.items()}
    successful = (tests.wasSuccessful() and not tests.skipped
                  and collected == [f'{i:03}' for i in range(1, 36)]
                  and all(vertical[key] for key in ('expectedDecisionsMatch',
                      'oldObservationAndAssessmentRecordsUnchanged', 'planStableAcrossNewEvidence', 'allTasksCompleted'))
                  and all(row['tests'] for row in traceability.values()))
    report = {
        'evaluationDate': date.today().isoformat(), 'implementationSnapshot': 'security-ir-v03-dev.20261130.c6',
        'resolverVersion': RESOLVER_VERSION,
        'python': platform.python_version(), 'verificationSuccessful': successful,
        'tests': {'run': tests.testsRun, 'failures': len(tests.failures), 'errors': len(tests.errors),
                  'skipped': len(tests.skipped), 'ids': identifiers},
        'c6TestMethods': len(c6_tests), 'ct': ['CT-' + value for value in collected],
        'requirements': traceability, 'verticalFlow': vertical,
        'conformance': {'C1-C4': 'partial; previous freeze blockers remain',
                        'C5': 'partial; local, content-addressed OpenAPI JSON/YAML and Path Item references',
                        'C6': 'declared-change/direct-evidence profile implemented and tested'},
        'limits': ['Synthetic IR, policy and completion records; no running API or real CI tested',
                   'Real source-diff completeness, publisher identity and reviewer authority are not authenticated',
                   'Domain Model IR/BDD adapters and full child-claim assurance evaluation remain outside this profile',
                   'Cross-document and non-Path-Item references, Git revision resolution and formal ReleaseDecision remain unimplemented'],
        'inputDigestsSHA256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
    }
    (REPORTS / 'evaluation.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'successful': successful, 'tests': tests.testsRun, 'c6TestMethods': len(c6_tests),
                      'ct': len(collected), 'verticalFlow': vertical}, ensure_ascii=False, indent=2))
    return 0 if successful else 1


if __name__ == '__main__':
    raise SystemExit(main())
