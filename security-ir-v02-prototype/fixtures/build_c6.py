"""Build synthetic C6 snapshots. These records do not come from a real API or CI."""
import copy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from change_impact import DEFAULT_RULES, analyze_changes, assurance_basis, change_digest, rule_digest

OUT = ROOT / 'fixtures/v03/c6'


def node(doc, node_id):
    return next(n for n in doc['nodes'] if n['id'] == node_id)


def save(name, value):
    (OUT / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def build():
    import hashlib
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'orders.openapi.json').write_bytes((ROOT / 'fixtures/v03/orders.openapi.json').read_bytes())
    for label, value in (('A', {'tenantMatch': True, 'ownerRequired': False}),
                         ('B', {'tenantMatch': True, 'ownerRequired': True})):
        save(f'auth-policy-{label}.json', {'cancelOrder': value})
    baseline = json.loads((ROOT / 'fixtures/v03/order_cancel.json').read_text())
    baseline_policy = json.loads((ROOT / 'fixtures/v03/coverage_policy.json').read_text())
    node(baseline, 'RC-001')['attributes']['evaluatedAt'] = '2026-11-23T09:30:00+09:00'
    node(baseline, 'EVD-001')['attributes']['observedAt'] = '2026-11-23T09:00:00+09:00'
    node(baseline, 'AA-001')['attributes']['designRevision'] = 3
    node(baseline, 'AA-001')['attributes']['assessedAt'] = '2026-11-23T09:10:00+09:00'

    def external(label):
        filename = f'auth-policy-{label}.json'
        content = 'sha256:' + hashlib.sha256((OUT / filename).read_bytes()).hexdigest()
        return [
            {'id': f'AUTH-{label}', 'kind': 'ExternalArtifact', 'status': 'approved',
             'attributes': {'artifactType': 'security-policy', 'logicalId': 'cancel-authorization',
                            'uri': filename, 'revision': content, 'contentDigest': content}},
            {'id': f'POLICY-{label}', 'kind': 'ExternalElement', 'status': 'approved',
             'attributes': {'logicalId': 'cancel-authorization-rule', 'elementType': 'json-pointer',
                            'locator': {'pointer': '/cancelOrder'}}}]

    baseline['nodes'].extend(external('A'))
    baseline['relations'].extend([
        {'id': 'AUTH-DEFINED', 'kind': 'definedIn', 'source': 'POLICY-A', 'target': 'AUTH-A'},
        {'id': 'AUTH-DEPENDENCY', 'kind': 'dependsOnExternal', 'source': 'CA-001', 'target': 'POLICY-A',
         'attributes': {'certainty': 'confirmed', 'reviewedBy': 'synthetic-design-reviewer',
                        'rationale': 'CancelOrder control depends on this authorization policy'}}])
    pending = copy.deepcopy(baseline)
    pending['design']['revision'] = 4
    pending['nodes'] = [n for n in pending['nodes'] if n['id'] not in ('AUTH-A', 'POLICY-A')]
    pending['nodes'].extend(external('B'))
    for relation in pending['relations']:
        if relation['id'] == 'AUTH-DEFINED':
            relation.update(source='POLICY-B', target='AUTH-B')
        if relation['id'] == 'AUTH-DEPENDENCY':
            relation['target'] = 'POLICY-B'
    policy = copy.deepcopy(baseline_policy)
    policy['version'] = '0.3.0-dev.c6'
    policy['scope'].update(artifactRevision='build-B', designRevision=4)
    attrs = node(pending, 'RC-001')['attributes']
    attrs.update(artifactRevision='build-B', designRevision=4, evaluatedAt='2026-11-23T10:30:00+09:00',
                 coveragePolicyRef='CP-CANCEL@0.3.0-dev.c6')
    change = {
        'schemaVersion': '0.3.0-dev', 'id': 'CHG-CANCEL-AUTHZ', 'candidateId': 'RC-001',
        'from': {'designId': baseline['design']['id'], 'designRevision': 3, 'artifactRevision': 'build-A',
                 'subject': 'cancelOrder', 'environmentRef': 'staging'},
        'to': {'designId': pending['design']['id'], 'designRevision': 4, 'artifactRevision': 'build-B',
               'subject': 'cancelOrder', 'environmentRef': 'staging'},
        'detectedBy': 'synthetic-reviewed-policy-diff', 'changedAt': '2026-11-23T10:00:00+09:00',
        'coverage': {'complete': True, 'basis': 'Synthetic fixture contains exactly one declared external policy change'},
        'changes': [{'id': 'CHANGE-AUTHZ', 'operation': 'modify', 'changeType': 'authorization-policy',
                     'classification': 'confirmed', 'classifiedBy': 'synthetic-design-reviewer',
                     'rationale': 'Add owner constraint while retaining tenant isolation',
                     'beforeElementId': 'POLICY-A', 'afterElementId': 'POLICY-B'}],
    }
    attrs.update(changeSetRef=change['id'], changeSetDigest=change_digest(change),
                 impactRuleSetRef=DEFAULT_RULES['id'] + '@' + DEFAULT_RULES['version'],
                 impactRuleSetDigest=rule_digest(DEFAULT_RULES))
    impact = analyze_changes(baseline, pending, change, 'RC-001', coverage_policy=policy, artifact_root=OUT)
    if impact['unresolved'] or impact['violations']:
        raise ValueError(impact)
    refreshed = copy.deepcopy(pending)
    for node_id, kind, attributes in (
        ('VA-002', 'VerificationActivity', {'method': 'synthetic-contract-retest', 'executionStatus': 'completed'}),
        ('EVD-002', 'Evidence', {**node(baseline, 'EVD-001')['attributes'], 'revision': 'build-B',
                                'artifactRef': 'synthetic://c6/retest-B', 'observedAt': '2026-11-23T10:10:00+09:00'}),
        ('ARG-002', 'AssuranceArgument', {'operator': 'allOf', 'rationale': 'New build synthetic observation'}),
        ('EVA-002', 'EvidenceValidityAssessment', {'status': 'applicable', 'targetRevision': 'build-B'}),
        ('AA-002', 'AssuranceAssessment', {'conclusion': 'supported', 'targetRevision': 'build-B',
                                           'designRevision': 4, 'assessedAt': '2026-11-23T10:20:00+09:00',
                                           'reviewedBy': 'synthetic-assurance-reviewer'})):
        refreshed['nodes'].append({'id': node_id, 'kind': kind, 'status': 'approved', 'attributes': attributes})
    next(r for r in refreshed['relations'] if r['id'] == 'RG-003')['target'] = 'ARG-002'
    for rel_id, kind, source, target in (
        ('NEW-VERIFIES', 'verifies', 'VA-002', 'VC-001'),
        ('NEW-GENERATED', 'generatedBy', 'EVD-002', 'VA-002'),
        ('NEW-PREMISE', 'hasPremise', 'ARG-002', 'EVD-002'),
        ('NEW-VALIDITY', 'assessesEvidence', 'EVA-002', 'EVD-002'),
        ('NEW-FORCLAIM', 'forClaim', 'EVA-002', 'CLAIM-001'),
        ('NEW-ASSESSMENT', 'assessesClaim', 'AA-002', 'CLAIM-001')):
        refreshed['relations'].append({'id': rel_id, 'kind': kind, 'source': source, 'target': target})
    node(refreshed, 'AA-002')['attributes']['assuranceBasisDigest'] = assurance_basis(refreshed, 'CLAIM-001', 'RC-001')
    receipts = []
    for task in impact['plan']['tasks']:
        if task['action'].startswith('review-') or task['action'] == 'reassess-evidence-validity':
            record = {'id': 'RECORD-' + task['id'], 'taskId': task['id'], 'targetRef': task['targetRef'],
                      'result': 'approved', 'reviewedBy': 'synthetic-reassessment-reviewer',
                      'rationale': 'Synthetic review or reassessment, not a real CI attestation',
                      'completedAt': ('2026-11-23T10:15:00+09:00' if task['action'] == 'reassess-evidence-validity'
                                      else '2026-11-23T10:05:00+09:00')}
            if task['action'] == 'reassess-evidence-validity':
                record['evidenceIds'] = ['EVD-002']
            receipts.append(record)
    completion = {'planId': impact['plan']['id'], 'basisDigest': impact['basisDigest'],
                  'targetRevision': 'build-B', 'records': sorted(receipts, key=lambda r: r['id'])}
    for name, value in (('baseline.json', baseline), ('baseline_coverage.json', baseline_policy),
                        ('pending.json', pending), ('refreshed.json', refreshed),
                        ('coverage_policy.json', policy), ('changes.json', change), ('completions.json', completion)):
        save(name, value)
    return baseline, pending, refreshed, policy, change, completion


if __name__ == '__main__':
    build()
