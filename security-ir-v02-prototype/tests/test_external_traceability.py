"""C5 examples and negative partitions; expected traces are independent constants."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from security_design_ir.core.engine import SCHEMA_V03, evaluate_release_candidate, validate_graph, validate_schema
from security_design_ir.core.external_traceability import POLICY_SCHEMA, audit_external_traceability, resolve_operation
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]

FIXTURES = ROOT / 'testdata/v03'
BASE = json.loads((FIXTURES / 'order_cancel.json').read_text())
POLICY = json.loads((FIXTURES / 'coverage_policy.json').read_text())
CATALOGS = json.loads((ROOT / 'testdata/catalogs.json').read_text())
SPEC = json.loads((FIXTURES / 'orders.openapi.json').read_text())
ORDER_PATH = '/orders/{orderId}:cancel'
YAML_SPEC = b'''\
openapi: 3.1.0
info: {title: yes, version: 2026-11-30}
paths:
  /orders/{orderId}:cancel:
    $ref: '#/components/pathItems/Ca%6E~0cel'
components:
  pathItems:
    Can~cel:
      $ref: '#/components/pathItems/CancelDefinition'
    CancelDefinition:
      post:
        operationId: cancelOrder
        responses:
          '204': {description: Cancelled}
'''


def node(doc, node_id):
    return next(n for n in doc['nodes'] if n['id'] == node_id)


class ExternalTraceabilityTests(unittest.TestCase):
    def setUp(self):
        self.doc = copy.deepcopy(BASE)
        self.policy = copy.deepcopy(POLICY)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.write_spec(SPEC)

    def write_spec(self, spec=None, *, raw=None, filename='orders.openapi.json'):
        raw = raw if raw is not None else json.dumps(spec).encode()
        (self.root / filename).write_bytes(raw)
        attrs = node(self.doc, 'ART-001')['attributes']
        attrs.update(uri=filename, contentDigest='sha256:' + hashlib.sha256(raw).hexdigest())
        attrs['revision'] = attrs['contentDigest']

    def resolve(self):
        return resolve_operation(node(self.doc, 'ART-001'), node(self.doc, 'OP-001'), self.root)

    def trace(self):
        return audit_external_traceability(self.doc, 'RC-001', coverage_policy=self.policy,
                                           artifact_root=self.root)

    def gate(self):
        return evaluate_release_candidate(self.doc, 'RC-001', catalogs=CATALOGS,
                                           coverage_policy=self.policy, artifact_root=self.root)

    def test_CT027_version_pinned_operation_resolves(self):
        result = self.resolve()
        self.assertEqual(result['status'], 'resolved')
        self.assertEqual(result['observed']['revision'], node(self.doc, 'ART-001')['attributes']['revision'])
        self.assertEqual(result['observed']['locator']['operationId'], 'cancelOrder')

    def test_CT028_missing_operation_is_not_found(self):
        node(self.doc, 'OP-001')['attributes']['locator']['path'] = '/absent'
        self.assertEqual(self.resolve()['status'], 'not-found')

    def test_CT029_missing_required_link_fails_trace_and_blocks_gate(self):
        self.doc['relations'] = [r for r in self.doc['relations'] if r['id'] != 'EXT-002']
        result = self.gate()
        self.assertEqual(result['externalTrace']['check'], 'fail')
        self.assertIn('OP-001/SR-003: required-trace-missing: CLAIM-001', result['externalTrace']['reasons'])
        self.assertEqual(result['decision'], 'blocked')

    def test_CT030_returns_coherent_relation_ids_without_mutation(self):
        before = copy.deepcopy(self.doc)
        result = self.trace()
        self.assertEqual(result['check'], 'pass')
        self.assertEqual(result['rows'][0]['traces'][0]['relationIds'],
                         ['EXT-002', 'REL-002', 'REL-005', 'EXT-003', 'EXT-004',
                          'RG-004', 'RG-003', 'EXT-005', 'RG-002'])
        self.assertEqual(result['rows'][0]['traces'][0]['nodes']['claim'], 'CLAIM-001')
        self.assertEqual(self.doc, before)

    def test_duplicate_operation_id_is_ambiguous_even_without_id_locator(self):
        spec = copy.deepcopy(SPEC)
        spec['paths']['/other'] = {'post': copy.deepcopy(spec['paths']['/orders/{orderId}:cancel']['post'])}
        self.write_spec(spec)
        del node(self.doc, 'OP-001')['attributes']['locator']['operationId']
        self.assertEqual(self.resolve()['status'], 'ambiguous')

    def test_operation_id_is_optional_but_conflicting_id_is_invalid(self):
        for operation_id, expected in ((None, 'resolved'), ('otherOperation', 'invalid')):
            with self.subTest(operation_id=operation_id):
                locator = node(self.doc, 'OP-001')['attributes']['locator']
                locator.pop('operationId', None)
                if operation_id is not None:
                    locator['operationId'] = operation_id
                self.assertEqual(self.resolve()['status'], expected)

    def test_artifact_digest_or_content_addressed_revision_mismatch(self):
        attrs = node(self.doc, 'ART-001')['attributes']
        for field in ('contentDigest', 'revision'):
            with self.subTest(field=field):
                self.write_spec(SPEC)
                attrs[field] = 'sha256:' + '0' * 64
                self.assertEqual(self.resolve()['status'], 'revision-mismatch')

    def test_missing_artifact_is_unavailable_and_gate_unknown(self):
        node(self.doc, 'ART-001')['attributes']['uri'] = 'missing.json'
        result = self.gate()
        self.assertEqual(result['decision'], 'unknown')
        self.assertEqual(result['externalTrace']['resolutions'][0]['status'], 'unavailable')
        self.assertEqual(result['checks']['externalTrace'], 'unknown')

    def test_source_policy_rejects_network_parent_escape_and_symlink_escape(self):
        with tempfile.TemporaryDirectory() as other:
            outside = Path(other) / 'outside.json'
            outside.write_text('{}')
            (self.root / 'escape.json').symlink_to(outside)
            for uri in ('https://example.test/openapi.json', str(outside),
                        '../' + outside.parent.name + '/outside.json', 'escape.json'):
                with self.subTest(uri=uri):
                    node(self.doc, 'ART-001')['attributes']['uri'] = uri
                    self.assertEqual(self.resolve()['status'], 'unavailable')

    def test_malformed_json_and_operation_shapes_are_invalid(self):
        invalid_documents = [b'{', b'[]', b'{"openapi":"3.0.3","openapi":"3.1.0"}',
                             b'{"number":NaN}', b'\xff']
        for raw in invalid_documents:
            with self.subTest(raw=raw):
                self.write_spec(raw=raw)
                self.assertEqual(self.resolve()['status'], 'invalid')
        for value in ([], {'/invalid': None}, {'/invalid': {'post': {'responses': []}}}):
            with self.subTest(paths=value):
                spec = copy.deepcopy(SPEC)
                spec['paths'] = value
                self.write_spec(spec)
                self.assertEqual(self.resolve()['status'], 'invalid')
        for fields in ({'operationId': None}, {'responses': {'x-note': 'not a response'}}):
            with self.subTest(operation_fields=fields):
                spec = copy.deepcopy(SPEC)
                spec['paths']['/orders/{orderId}:cancel']['post'].update(fields)
                self.write_spec(spec)
                self.assertEqual(self.resolve()['status'], 'invalid')

    def test_unsupported_profiles_never_resolve(self):
        for version in ('2.0', '3.2.0'):
            with self.subTest(version=version):
                spec = copy.deepcopy(SPEC)
                spec['openapi'] = version
                self.write_spec(spec)
                self.assertEqual(self.resolve()['status'], 'unsupported')
        spec = copy.deepcopy(SPEC)
        spec['paths']['/unused'] = {'$ref': 'other.json#/paths/~1unused'}
        self.write_spec(spec)
        self.assertEqual(self.resolve()['reason'], 'unsupported-reference')
        self.write_spec(SPEC, filename='orders.txt')
        self.assertEqual(self.resolve()['reason'], 'unsupported-serialization')
        node(self.doc, 'ART-001')['attributes']['revision'] = 'git-commit-label'
        self.assertEqual(self.resolve()['reason'], 'unsupported-revision-scheme')

    def test_yaml_resolves_local_component_reference_and_checks_raw_digest(self):
        for filename in ('orders.yaml', 'orders.yml'):
            with self.subTest(filename=filename):
                self.write_spec(raw=YAML_SPEC, filename=filename)
                result = self.resolve()
                self.assertEqual(result['status'], 'resolved')
                self.assertEqual(result['observed']['locator'],
                                 {'operationId': 'cancelOrder', 'path': ORDER_PATH, 'method': 'POST'})
                (self.root / filename).write_bytes(YAML_SPEC + b'\n')
                self.assertEqual(self.gate()['checks']['externalTrace'], 'fail')
                self.assertEqual(self.resolve()['reason'], 'artifact-digest-mismatch')

    def test_invalid_yaml_is_not_an_absent_operation(self):
        invalid_documents = {
            'duplicate key': YAML_SPEC.replace(b'operationId: cancelOrder',
                                              b'operationId: cancelOrder\n        operationId: other'),
            'numeric response key': YAML_SPEC.replace(b"'204':", b'204:'),
            'boolean operation ID': YAML_SPEC.replace(b'operationId: cancelOrder', b'operationId: true'),
            'alias': YAML_SPEC + b'x-alias: &recursive [*recursive]\n',
            'merge': YAML_SPEC + b'x-merge: {<<: {field: value}}\n',
            'explicit tag': YAML_SPEC + b'x-tagged: !custom value\n',
            'multiple documents': YAML_SPEC + b'---\n{}\n',
            'malformed YAML': YAML_SPEC + b'x-flow: [\n',
            'invalid UTF-8': YAML_SPEC + b'\xff',
        }
        for label, raw in invalid_documents.items():
            with self.subTest(case=label):
                self.write_spec(raw=raw, filename='orders.yaml')
                result = self.resolve()
                self.assertEqual((result['status'], result['reason']), ('invalid', 'invalid-document'))

    def test_local_json_path_reference_preserves_operation_id_uniqueness(self):
        spec = copy.deepcopy(SPEC)
        spec['paths']['/second'] = {'$ref': '#/paths/~1orders~1%7BorderId%7D:cancel'}
        self.write_spec(spec)
        result = self.resolve()
        self.assertEqual(result['status'], 'ambiguous')
        self.assertEqual(result['observed']['duplicateOperationIds'], ['cancelOrder'])

        del spec['paths'][ORDER_PATH]['post']['operationId']
        self.write_spec(spec)
        locator = node(self.doc, 'OP-001')['attributes']['locator']
        locator['path'] = '/second'
        del locator['operationId']
        result = self.resolve()
        self.assertEqual(result['status'], 'resolved')
        self.assertEqual(result['observed']['locator']['path'], '/second')

    def test_broken_local_path_references_fail_the_gate(self):
        invalid_references = {
            '#/paths/~1missing': 'path-item-reference-not-found',
            '#/paths/~1other': 'invalid-path-item-reference-target',
            '#/paths/~1orders~1%7BorderId%7D:cancel': 'path-item-reference-cycle',
            '#/paths/~2bad': 'invalid-path-item-reference',
            '#/paths/~1bad%ZZ': 'invalid-path-item-reference',
            None: 'invalid-path-item-reference',
        }
        for reference, expected in invalid_references.items():
            with self.subTest(reference=reference):
                spec = copy.deepcopy(SPEC)
                spec['paths'][ORDER_PATH] = {'$ref': reference}
                if expected == 'invalid-path-item-reference-target':
                    spec['paths']['/other'] = []
                self.write_spec(spec)
                result = self.gate()
                resolution = result['externalTrace']['resolutions'][0]
                self.assertEqual((resolution['status'], resolution['reason']), ('invalid', expected))
                self.assertEqual(result['decision'], 'blocked')

    def test_external_references_siblings_and_out_of_scope_refs_leave_gate_unknown(self):
        for reference in ('other.json#/paths/~1other', 'https://example.test/other.json',
                          '#namedAnchor', '#/components/schemas/Order'):
            with self.subTest(reference=reference):
                spec = copy.deepcopy(SPEC)
                spec['paths'][ORDER_PATH] = {'$ref': reference}
                self.write_spec(spec)
                self.assertEqual(self.resolve()['reason'], 'unsupported-reference')
                self.assertEqual(self.gate()['decision'], 'unknown')

        spec = copy.deepcopy(SPEC)
        spec['paths']['/unused'] = {'$ref': '#/paths/~1other', 'summary': 'Local override'}
        self.write_spec(spec)
        self.assertEqual(self.gate()['checks']['externalTrace'], 'unknown')

        del spec['paths']['/unused']
        spec['components'] = {'schemas': {'Alias': {'$ref': '#/components/schemas/Order'}}}
        self.write_spec(spec)
        self.assertEqual(self.gate()['checks']['externalTrace'], 'unknown')

    def test_v03_schema_membership_and_relation_types_are_checked(self):
        Draft202012Validator.check_schema(SCHEMA_V03)
        Draft202012Validator.check_schema(POLICY_SCHEMA)
        self.assertEqual(validate_graph(self.doc, catalogs=CATALOGS), [])
        self.doc['relations'].append({'id': 'DUP-MEMBERSHIP', 'kind': 'definedIn',
                                      'source': 'OP-001', 'target': 'ART-001'})
        self.assertIn('invalid-artifact-membership', {p.code for p in validate_graph(self.doc)})
        for relation_id, field, value, expected in (
                ('EXT-001', 'target', 'SR-003', 'invalid-relation-target'),
                ('EXT-002', 'source', 'ARG-001', 'invalid-relation-source')):
            with self.subTest(relation=relation_id, field=field):
                doc = copy.deepcopy(BASE)
                next(r for r in doc['relations'] if r['id'] == relation_id)[field] = value
                self.assertIn(expected, {p.code for p in validate_graph(doc)})

    def test_v03_attributes_are_required_and_v02_cannot_silently_accept_extension(self):
        for kind, field in (('ART-001', 'contentDigest'), ('OP-001', 'locator'), ('RC-001', 'coveragePolicyRef')):
            with self.subTest(field=field):
                doc = copy.deepcopy(self.doc)
                del node(doc, kind)['attributes'][field]
                self.assertTrue(validate_schema(doc))
        self.doc['schemaVersion'] = '0.2.0'
        self.assertTrue(validate_schema(self.doc))

    def test_missing_empty_invalid_or_wrong_version_policy_never_passes(self):
        for policy in (None, {}, {**POLICY, 'requirements': []}, {**POLICY, 'version': 'other'},
                       {**POLICY, 'status': 'draft'}):
            with self.subTest(policy=policy):
                self.policy = policy
                self.assertEqual(self.gate()['decision'], 'unknown')

    def test_policy_scope_is_bound_to_candidate_build_design_and_environment(self):
        for key, value in (('candidateId', 'RC-OTHER'), ('artifactRevision', 'build-B'),
                           ('designRevision', 9), ('environmentRef', 'production'), ('subject', 'other')):
            with self.subTest(key=key):
                self.policy = copy.deepcopy(POLICY)
                self.policy['scope'][key] = value
                result = self.gate()
                self.assertEqual(result['decision'], 'unknown')
                self.assertEqual(result['externalTrace']['reasons'], ['coverage-policy-scope-mismatch'])

    def test_all_policy_pairs_and_claims_are_checked(self):
        for extra in ({'elementId': 'OP-ABSENT', 'requirementId': 'SR-003', 'claimIds': ['CLAIM-001']},
                      {'elementId': 'OP-001', 'requirementId': 'SR-ABSENT', 'claimIds': ['CLAIM-001']}):
            with self.subTest(extra=extra):
                self.policy = copy.deepcopy(POLICY)
                self.policy['requirements'].append(extra)
                self.assertEqual(self.trace()['check'], 'fail')
        self.policy = copy.deepcopy(POLICY)
        self.policy['requirements'][0]['claimIds'].append('CLAIM-ABSENT')
        self.assertEqual(self.trace()['check'], 'fail')

    def test_other_candidate_cannot_supply_required_claim_path(self):
        other = copy.deepcopy(node(self.doc, 'RC-001'))
        other['id'] = 'RC-OTHER'
        self.doc['nodes'].append(other)
        next(r for r in self.doc['relations'] if r['id'] == 'RG-002')['source'] = 'RC-OTHER'
        self.assertEqual(self.trace()['check'], 'fail')

    def test_disconnected_verification_and_claim_cannot_form_a_trace(self):
        self.doc['relations'] = [r for r in self.doc['relations'] if r['id'] != 'EXT-004']
        self.assertEqual(self.trace()['check'], 'fail')

    def test_criterion_can_evaluate_control_instead_of_requirement(self):
        next(r for r in self.doc['relations'] if r['id'] == 'REL-005')['target'] = 'CA-001'
        self.doc['relations'].append({'id': 'VC-DIRECT', 'kind': 'evaluates',
                                      'source': 'VC-001', 'target': 'SR-003'})
        result = self.trace()
        self.assertEqual(result['check'], 'pass')
        self.assertEqual(len(result['rows'][0]['traces']), 2)

    def test_retired_trace_nodes_cannot_satisfy_coverage(self):
        for node_id in ('SR-003', 'CA-001', 'VC-001', 'VA-001', 'EVD-001', 'ARG-001', 'CLAIM-001'):
            with self.subTest(node_id=node_id):
                self.doc = copy.deepcopy(BASE)
                self.write_spec(SPEC)
                node(self.doc, node_id)['status'] = 'retired'
                self.assertEqual(self.trace()['check'], 'fail')

    def test_trace_success_does_not_override_evidence_or_finding_failures(self):
        node(self.doc, 'EVD-001')['attributes']['result'] = 'fail'
        result = self.gate()
        self.assertEqual(result['checks']['externalTrace'], 'pass')
        self.assertEqual(result['decision'], 'blocked')

    def test_unavailable_artifact_does_not_hide_critical_finding(self):
        node(self.doc, 'ART-001')['attributes']['uri'] = 'missing.json'
        node(self.doc, 'F-001')['attributes'].update(severity='critical', disposition='open')
        result = self.gate()
        self.assertEqual(result['checks']['externalTrace'], 'unknown')
        self.assertEqual(result['decision'], 'blocked')

    def test_trace_is_deterministic_under_node_and_relation_permutation(self):
        expected = self.trace()
        self.doc['nodes'].reverse()
        self.doc['relations'].reverse()
        self.assertEqual(self.trace(), expected)

    def test_cli_trace_and_gate_have_matching_json_and_exit_codes(self):
        source, policy, output = (self.root / name for name in ('ir.json', 'policy.json', 'report.json'))
        for case, command, expected, code in (('normal', 'trace', 'pass', 0),
                                              ('normal', 'release-gate', 'ready', 0),
                                              ('missing-link', 'trace', 'fail', 1),
                                              ('missing-source', 'release-gate', 'unknown', 2),
                                              ('yaml', 'trace', 'pass', 0),
                                              ('yaml', 'release-gate', 'ready', 0)):
            with self.subTest(case=case, command=command):
                doc = copy.deepcopy(self.doc)
                if case == 'yaml':
                    self.write_spec(raw=YAML_SPEC, filename='orders.yaml')
                    node(doc, 'ART-001')['attributes'].update(node(self.doc, 'ART-001')['attributes'])
                if case == 'missing-link':
                    doc['relations'] = [r for r in doc['relations'] if r['id'] != 'EXT-002']
                if case == 'missing-source':
                    node(doc, 'ART-001')['attributes']['uri'] = 'missing.json'
                source.write_text(json.dumps(doc))
                policy.write_text(json.dumps(self.policy))
                result = subprocess.run([sys.executable, str(ROOT / 'cmd/ir/main.py'), command, str(source),
                                         '--candidate', 'RC-001', '--catalogs', str(ROOT / 'testdata/catalogs.json'),
                                         '--coverage-policy', str(policy), '--artifact-root', str(self.root),
                                         '--output', str(output)], capture_output=True, text=True)
                self.assertEqual(result.returncode, code, result.stderr)
                payload = json.loads(output.read_text())
                self.assertEqual(payload['check' if command == 'trace' else 'decision'], expected)


if __name__ == '__main__':
    unittest.main()
