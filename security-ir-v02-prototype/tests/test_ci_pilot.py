import copy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from security_design_ir.core.change_impact import assurance_basis
from security_design_ir.adapters.ci_evidence import (CANDIDATE, PREDICATE, TRUST_IDENTITY, apply_ci_check,
                         prepare_candidate, verify_observation)
from security_design_ir.adapters.ci_pilot import (CASES, CLAIM, CRITERION, ENVIRONMENT, FIXTURES, OPENAPI,
                      OPERATION, REPOSITORY, REPOSITORY_ID, SOURCE_REF, WORKFLOW,
                      observe_cases, sha256)
from security_design_ir.adapters.cli import main
from security_design_ir.core.engine import evaluate_release_candidate

ROOT = Path(__file__).resolve().parents[1]

class PilotTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.manifest_path, self.bundle, self.policy, self.trusted_root = (
            self.root / name for name in ('manifest.json', 'bundle.json', 'trust.json', 'root.jsonl')
        )
        self.commit = 'a' * 40
        self.invocation = {'commit': self.commit, 'runId': 10, 'runAttempt': 1}
        self.manifest = {
            **self.invocation, 'version': 1, 'operationId': OPERATION, 'criterionId': CRITERION,
            'environment': ENVIRONMENT, 'openapiDigest': sha256(OPENAPI.read_bytes()),
            'observedAt': '2026-12-07T00:00:00+00:00', 'cases': copy.deepcopy(CASES),
        }
        self.certificate = {
            'sourceRepositoryIdentifier': REPOSITORY_ID,
            'buildTrigger': 'workflow_dispatch',
            'runInvocationURI': f'https://github.com/{REPOSITORY}/actions/runs/10/attempts/1',
        }
        self.policy.write_text(json.dumps({**TRUST_IDENTITY, **self.invocation}))
        self.bundle.write_text(json.dumps({
            'mediaType': 'application/vnd.dev.sigstore.bundle.v0.3+json',
            'verificationMaterial': {}, 'dsseEnvelope': {},
        }))
        self.trusted_root.write_text('{}')
        self.inputs = (self.manifest_path, self.bundle, self.policy, self.trusted_root)
        self.catalogs = json.loads((ROOT / 'testdata/catalogs.json').read_text())
        self.run_patcher = patch('security_design_ir.adapters.ci_evidence.subprocess.run', side_effect=self.verify_stub)
        self.run = self.run_patcher.start()
        self.addCleanup(self.run_patcher.stop)
        self.sign()

    def sign(self):
        raw = json.dumps(self.manifest).encode()
        self.manifest_path.write_bytes(raw)
        self.attested_digest = sha256(raw).removeprefix('sha256:')

    def verify_stub(self, argv, **kwargs):
        # Mock only the subprocess trust boundary, with gh's JSON output shape.
        matches = sha256(Path(argv[3]).read_bytes()).removeprefix('sha256:') == self.attested_digest
        if not matches:
            return subprocess.CompletedProcess(argv, 1, b'', b'Error: verifying with issuer "sigstore.dev"')
        result = {'signature': {'certificate': self.certificate},
                  'statement': {'predicateType': PREDICATE, 'subject': [
                      {'digest': {'sha256': self.attested_digest}}]}}
        return subprocess.CompletedProcess(
            argv, 0, json.dumps([{'verificationResult': result}]).encode(), b'',
        )

    def observe(self):
        return verify_observation(*self.inputs)

    def gate(self, prepared, observed=None):
        doc = prepared['document']
        report = evaluate_release_candidate(doc, CANDIDATE, catalogs=self.catalogs,
                                            coverage_policy=prepared['coveragePolicy'],
                                            artifact_root=FIXTURES)
        return apply_ci_check(doc, CANDIDATE, report, observed or self.observe())

    def review(self, prepared, observed):
        doc = prepared['document']
        evidence, _ = observed.records()
        for node in doc['nodes']:
            if node['id'] == CANDIDATE:
                node['attributes'].update(findingsComplete=True, risksComplete=True,
                                          changedDependenciesComplete=True)
        doc['nodes'].append({'id': 'EVA-CI', 'kind': 'EvidenceValidityAssessment', 'status': 'approved',
                             'attributes': {'status': 'applicable', 'targetRevision': self.commit}})
        doc['relations'].extend((
            {'id': 'review-evidence', 'kind': 'assessesEvidence', 'source': 'EVA-CI', 'target': evidence['id']},
            {'id': 'review-claim', 'kind': 'forClaim', 'source': 'EVA-CI', 'target': CLAIM},
        ))
        doc['nodes'].append(
            {'id': 'AA-CI', 'kind': 'AssuranceAssessment', 'status': 'approved',
             'attributes': {'conclusion': 'supported', 'targetRevision': self.commit, 'designRevision': 3,
                            'assessedAt': '2026-12-07T00:05:00+00:00', 'reviewedBy': 'test-reviewer',
                            'assuranceBasisDigest': assurance_basis(doc, CLAIM, CANDIDATE)}})
        doc['relations'].append(
            {'id': 'assurance-claim', 'kind': 'assessesClaim', 'source': 'AA-CI', 'target': CLAIM})

    def test_pinned_workflow_commit_and_certificate_are_required(self):
        self.assertEqual(self.observe().check, 'pass')
        args = self.run.call_args.args[0]
        for flag, expected in (('--repo', REPOSITORY), ('--signer-workflow', f'{REPOSITORY}/{WORKFLOW}'),
                               ('--signer-digest', self.commit), ('--source-digest', self.commit),
                               ('--source-ref', SOURCE_REF), ('--predicate-type', PREDICATE)):
            self.assertEqual(args[args.index(flag) + 1], expected)
        self.assertIn('--deny-self-hosted-runners', args)
        for key in self.certificate:
            with self.subTest(key=key):
                with patch.dict(self.certificate, {key: 'other'}):
                    self.assertEqual(self.observe().reason, 'ci-certificate-context-mismatch')

    def test_build_run_and_attempt_in_manifest_must_match(self):
        for key in self.invocation:
            with self.subTest(key=key):
                with patch.dict(self.manifest, {key: 'b' * 40 if key == 'commit' else 2}):
                    self.sign()
                    self.assertEqual(self.observe().reason, 'ci-manifest-context-mismatch')

    def test_tampered_payload_is_blocked(self):
        observed = self.observe()
        prepared = prepare_candidate(observed)
        self.manifest_path.write_bytes(self.manifest_path.read_bytes() + b'\n')
        report = self.gate(prepared)
        self.assertEqual(report['decision'], 'blocked')
        self.assertEqual(report['ciEvidence']['reasons'], ['ci-attestation-rejected'])

    def test_signed_test_failure_is_blocked_and_incomplete_run_is_unknown(self):
        self.manifest['cases']['other-tenant']['status'] = 500
        self.sign()
        observation = self.observe()
        self.assertEqual(observation.records()[0]['attributes']['result'], 'fail')
        prepared = prepare_candidate(observation)
        self.assertEqual(self.gate(prepared)['decision'], 'blocked')
        del self.manifest['cases']['own-order']
        self.sign()
        self.assertEqual(self.gate(prepared)['ciEvidence']['check'], 'unknown')
        self.assertEqual(self.observe().reason, 'ci-tests-incomplete')

    def test_fresh_import_requires_review_and_complete_reviews_can_reach_ready(self):
        observation = self.observe()
        prepared = prepare_candidate(observation)
        original = copy.deepcopy(prepared)
        report = self.gate(prepared)
        self.assertEqual(prepared, original)
        self.assertEqual((report['checks']['ciEvidence'], report['decision']), ('pass', 'review-required'))
        self.review(prepared, observation)
        self.assertEqual(self.gate(prepared)['decision'], 'ready')
        prepared['document']['nodes'][-1]['attributes']['assuranceBasisDigest'] = 'sha256:' + 'b' * 64
        self.assertEqual(self.gate(prepared)['decision'], 'review-required')

    def test_modified_imported_evidence_is_blocked(self):
        observation = self.observe()
        prepared = prepare_candidate(observation)
        prepared['document']['nodes'][-2]['attributes']['result'] = 'fail'
        self.assertEqual(self.gate(prepared)['ciEvidence']['reasons'], ['ci-imported-record-mismatch'])

    def test_missing_signature_cannot_produce_ready_and_preserves_known_blocker(self):
        prepared = prepare_candidate(self.observe())
        self.bundle.unlink()
        self.assertEqual(self.gate(prepared)['decision'], 'unknown')
        prepared['document']['nodes'].append({'id': 'F-PILOT', 'kind': 'Finding', 'status': 'approved',
            'attributes': {'severity': 'critical', 'disposition': 'open', 'statement': 'Test blocker'}})
        prepared['document']['relations'].append({'id': 'tracked', 'kind': 'tracksFinding',
                                                  'source': CANDIDATE, 'target': 'F-PILOT'})
        result = self.gate(prepared)
        self.assertEqual((result['decision'], result['checks']['ciEvidence']), ('blocked', 'unknown'))

    def test_verifier_outage_is_unknown(self):
        self.run.side_effect = subprocess.TimeoutExpired('gh', 30)
        self.assertEqual(self.observe().reason, 'ci-verifier-unavailable')

    def test_unparseable_bundle_is_rejected_before_launching_verifier(self):
        self.bundle.write_text('{}')
        self.assertEqual((self.observe().check, self.observe().reason), ('fail', 'ci-bundle-invalid'))
        self.run.assert_not_called()

    def test_cli_import_and_gate_verify_separately(self):
        out = self.root / 'result.json'
        flags = ['--ci-manifest', str(self.manifest_path), '--ci-bundle', str(self.bundle),
                 '--ci-trust-policy', str(self.policy), '--ci-trusted-root', str(self.trusted_root),
                 '--output', str(out)]
        with patch.object(sys, 'argv', ['main.py', 'ci-evidence', *flags]):
            with self.assertRaises(SystemExit) as exited:
                main()
            self.assertEqual(exited.exception.code, 0)
        prepared = json.loads(out.read_text())
        doc, coverage = self.root / 'candidate.json', self.root / 'coverage.json'
        doc.write_text(json.dumps(prepared['document']))
        coverage.write_text(json.dumps(prepared['coveragePolicy']))
        argv = ['main.py', 'release-gate', str(doc), '--profile', 'ci-pilot',
                '--candidate', CANDIDATE, '--catalogs', str(ROOT / 'testdata/catalogs.json'),
                '--coverage-policy', str(coverage), '--artifact-root', str(FIXTURES), *flags]
        with patch.object(sys, 'argv', argv):
            with self.assertRaises(SystemExit) as exited:
                main()
            self.assertEqual(exited.exception.code, 2)
        self.assertEqual(json.loads(out.read_text())['decision'], 'review-required')
        self.assertEqual(self.run.call_count, 2)


class LoopbackPilotTests(unittest.TestCase):
    def test_http_outcomes_and_order_state(self):
        self.assertEqual(observe_cases(), {
            'other-tenant': {'status': 403, 'orderState': 'open'},
            'own-order': {'status': 204, 'orderState': 'cancelled'},
        })
