"""Verify GitHub's pilot attestation and bind its observation to the candidate."""

from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from security_design_ir.adapters.ci_pilot import (CASES, CLAIM, CLAIM_TEXT, CRITERION, ENVIRONMENT, FIXTURES,
                      OPERATION, REPOSITORY, REPOSITORY_ID, SCOPE, SOURCE_REF,
                      WORKFLOW, sha256)

CANDIDATE = 'RC-001'
PREDICATE = 'https://slsa.dev/provenance/v1'
TRUST_IDENTITY = {'repository': REPOSITORY, 'repositoryId': REPOSITORY_ID,
                  'workflow': WORKFLOW, 'sourceRef': SOURCE_REF}
MAX_INPUT_BYTES = 2 * 1024 * 1024


class _EvidenceError(Exception):
    def __init__(self, check, reason):
        self.check = check
        self.reason = reason


@dataclass(frozen=True)
class Observation:
    check: str
    reason: str
    manifest: dict | None = None
    digest: str | None = None

    def report(self):
        result = {'check': self.check, 'reasons': [self.reason]}
        if self.manifest is not None:
            result.update(manifestDigest=self.digest, commit=self.manifest['commit'],
                          runId=self.manifest['runId'], runAttempt=self.manifest['runAttempt'],
                          cases=self.manifest['cases'])
        return result

    def records(self):
        ident = self.digest.removeprefix('sha256:')
        return [
            {'id': 'EVD-CI-' + ident, 'kind': 'Evidence', 'status': 'approved',
             'attributes': {'subject': OPERATION, 'revision': self.manifest['commit'],
                            'environment': ENVIRONMENT, 'scope': [SCOPE], 'result': self.check,
                            'observedAt': self.manifest['observedAt'], 'artifactRef': self.digest,
                            'producerRef': f'https://github.com/{REPOSITORY}/{WORKFLOW}'}},
            {'id': 'VA-CI-' + ident, 'kind': 'VerificationActivity', 'status': 'approved',
             'attributes': {'method': 'github-actions-http-authorization-pilot',
                            'executionStatus': 'completed'}},
        ]


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _object(raw):
    value = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(value, dict):
        raise ValueError('expected JSON object')
    return value


def _read(path, reason):
    if path is None:
        raise _EvidenceError('unknown', reason)
    try:
        with Path(path).open('rb') as source:
            raw = source.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise _EvidenceError('unknown', reason) from exc
    if not raw or len(raw) > MAX_INPUT_BYTES:
        raise _EvidenceError('unknown', reason)
    return raw


def _invocation_valid(data):
    return (isinstance(data.get('commit'), str) and re.fullmatch('[a-f0-9]{40}', data['commit'])
            and all(type(data.get(key)) is int and data[key] > 0 for key in ('runId', 'runAttempt')))


def _load_trust(path):
    raw = _read(path, 'ci-trust-policy-unavailable')
    try:
        trust = _object(raw)
        if (trust.keys() != TRUST_IDENTITY.keys() | {'commit', 'runId', 'runAttempt'}
                or not _invocation_valid(trust)
                or any(trust[key] != expected for key, expected in TRUST_IDENTITY.items())):
            raise ValueError('invalid trust policy')
    except (ValueError, RecursionError) as exc:
        raise _EvidenceError('unknown', 'ci-trust-policy-invalid') from exc
    return trust


def _github_verify(manifest, bundle, root, trust):
    # Snapshot the exact bytes that will be hashed, verified and imported.
    try:
        with TemporaryDirectory(prefix='security-ir-ci-') as tmp:
            payload, attestation, trusted_root = (Path(tmp) / name for name in
                                                  ('manifest.json', 'bundle.json', 'root.jsonl'))
            payload.write_bytes(manifest)
            attestation.write_bytes(bundle)
            trusted_root.write_bytes(root)
            process = subprocess.run(
                ['gh', 'attestation', 'verify', str(payload), '--hostname', 'github.com',
                 '--repo', REPOSITORY, '--signer-workflow', f'{REPOSITORY}/{WORKFLOW}',
                 '--source-ref', SOURCE_REF, '--source-digest', trust['commit'],
                 '--signer-digest', trust['commit'], '--deny-self-hosted-runners',
                 '--predicate-type', PREDICATE, '--bundle', str(attestation),
                 '--custom-trusted-root', str(trusted_root), '--format', 'json'],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _EvidenceError('unknown', 'ci-verifier-unavailable') from exc
    if process.returncode:
        diagnostic = process.stderr.decode(errors='replace').lower()
        if ('failed to verify' in diagnostic or 'verification failed' in diagnostic
                or 'verifying with issuer "' in diagnostic
                or 'no attestations found for subject' in diagnostic
                or 'none of the attestations matched the predicate type' in diagnostic):
            raise _EvidenceError('fail', 'ci-attestation-rejected')
        raise _EvidenceError('unknown', 'ci-verifier-error')
    try:
        verified = json.loads(process.stdout)
        if not isinstance(verified, list) or not verified:
            raise ValueError('missing verification results')
        for result in verified:
            certificate = result['verificationResult']['signature']['certificate']
            if not isinstance(certificate, dict):
                raise ValueError('missing certificate')
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise _EvidenceError('unknown', 'ci-verifier-response-invalid') from exc
    return verified


def _match_certificate(verified, trust, digest):
    invocation = (f"https://github.com/{REPOSITORY}/actions/runs/{trust['runId']}"
                  f"/attempts/{trust['runAttempt']}")
    expected = {'sourceRepositoryIdentifier': REPOSITORY_ID, 'runInvocationURI': invocation,
                'buildTrigger': 'workflow_dispatch'}
    for row in verified:
        result = row['verificationResult']
        certificate = result['signature']['certificate']
        if not all(certificate.get(key) == value for key, value in expected.items()):
            continue
        try:
            statement = result['statement']
            if (statement['predicateType'] == PREDICATE
                    and any(subject['digest'].get('sha256') == digest.removeprefix('sha256:')
                            for subject in statement['subject'])):
                return
        except (KeyError, TypeError, AttributeError) as exc:
            raise _EvidenceError('unknown', 'ci-verifier-response-invalid') from exc
        raise _EvidenceError('fail', 'ci-attestation-subject-mismatch')
    else:
        raise _EvidenceError('fail', 'ci-certificate-context-mismatch')


def _parse_observation(raw, trust):
    try:
        manifest = _object(raw)
        moment = datetime.fromisoformat(manifest['observedAt'])
        if (manifest.keys() != {'version', 'commit', 'runId', 'runAttempt', 'operationId',
                               'criterionId', 'environment', 'openapiDigest', 'cases', 'observedAt'}
                or type(manifest['version']) is not int or manifest['version'] != 1
                or moment.tzinfo is None or not _invocation_valid(manifest)
                or not re.fullmatch(r'sha256:[0-9a-f]{64}', manifest['openapiDigest'])):
            raise ValueError('invalid manifest fields')
        cases = manifest['cases']
        if not isinstance(cases, dict) or not cases.keys() <= CASES.keys():
            raise ValueError('unexpected test cases')
        for row in cases.values():
            if (not isinstance(row, dict) or row.keys() != {'status', 'orderState'}
                    or type(row['status']) is not int or not 100 <= row['status'] <= 599
                    or not isinstance(row['orderState'], str) or not row['orderState']):
                raise ValueError('invalid case observation')
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise _EvidenceError('fail', 'ci-manifest-invalid') from exc
    expected = {'commit': trust['commit'], 'runId': trust['runId'], 'runAttempt': trust['runAttempt'],
                'operationId': OPERATION, 'criterionId': CRITERION, 'environment': ENVIRONMENT}
    if any(manifest[key] != value for key, value in expected.items()):
        raise _EvidenceError('fail', 'ci-manifest-context-mismatch')
    if cases.keys() != CASES.keys():
        raise _EvidenceError('unknown', 'ci-tests-incomplete')
    return manifest


def verify_observation(manifest, bundle, trust_policy, trusted_root):
    """Only results verified in this invocation are eligible for import or Gate."""
    try:
        trust = _load_trust(trust_policy)
        raw = _read(manifest, 'ci-manifest-unavailable')
        digest = sha256(raw)
        signed_bundle = _read(bundle, 'ci-bundle-unavailable')
        try:
            envelope = _object(signed_bundle)
            if not {'mediaType', 'verificationMaterial', 'dsseEnvelope'} <= envelope.keys():
                raise ValueError('missing Sigstore bundle fields')
        except (ValueError, RecursionError) as exc:
            raise _EvidenceError('fail', 'ci-bundle-invalid') from exc
        root = _read(trusted_root, 'ci-trusted-root-unavailable')
        verified = _github_verify(raw, signed_bundle, root, trust)
        _match_certificate(verified, trust, digest)
        parsed = _parse_observation(raw, trust)
    except _EvidenceError as exc:
        return Observation(exc.check, exc.reason)
    if parsed['cases'] != CASES:
        return Observation('fail', 'ci-authorization-tests-failed', parsed, digest)
    return Observation('pass', 'ci-observation-verified', parsed, digest)


def _relation(kind, source, target):
    return {'id': f'{kind}:{source}:{target}', 'kind': kind, 'source': source, 'target': target}


def prepare_candidate(observation):
    """Create a candidate from the sample design without its synthetic evidence or reviews."""
    doc = _object((FIXTURES / 'order_cancel.json').read_bytes())
    policy = _object((FIXTURES / 'coverage_policy.json').read_bytes())
    removed = {'VA-001', 'EVD-001', 'EVA-001', 'AA-001', 'F-001', 'RISK-001'}
    doc['nodes'] = [n for n in doc['nodes'] if n['id'] not in removed]
    doc['relations'] = [r for r in doc['relations'] if not (removed & {r['source'], r['target']})]
    nodes = {node['id']: node for node in doc['nodes']}
    commit = observation.manifest['commit']
    nodes[CANDIDATE]['attributes'].update(artifactRevision=commit, environmentRef=ENVIRONMENT,
                                          findingsComplete=False, risksComplete=False,
                                          changedDependenciesComplete=False)
    nodes['ART-001']['attributes'].update(revision=observation.manifest['openapiDigest'],
                                          contentDigest=observation.manifest['openapiDigest'])
    nodes[CLAIM]['attributes'].update(statement=CLAIM_TEXT, scope=[SCOPE])
    nodes['ARG-001']['attributes']['rationale'] = 'Candidate-specific signed loopback HTTP observation'
    policy['scope'].update(artifactRevision=commit, environmentRef=ENVIRONMENT)
    evidence, activity = observation.records()
    doc['nodes'].extend((evidence, activity))
    doc['relations'].extend((
        _relation('hasPremise', 'ARG-001', evidence['id']),
        _relation('generatedBy', evidence['id'], activity['id']),
        _relation('verifies', activity['id'], CRITERION),
    ))
    return {'document': doc, 'coveragePolicy': policy}


def _candidate_check(doc, candidate_id, report, observation):
    if observation.manifest is None or observation.check == 'fail':
        return observation.check, observation.reason
    if not report['checks']:
        return 'unknown', 'ci-candidate-unresolved'
    if doc['schemaVersion'] != '0.3.0-dev' or candidate_id != CANDIDATE:
        return 'fail', 'ci-candidate-profile-mismatch'
    nodes = {node['id']: node for node in doc['nodes']}

    def targets(source, kind):
        return [edge['target'] for edge in doc['relations']
                if edge['source'] == source and edge['kind'] == kind]

    candidate = nodes[candidate_id]['attributes']
    if (candidate['artifactRevision'] != observation.manifest['commit']
            or candidate['environmentRef'] != ENVIRONMENT or candidate['subject'] != OPERATION
            or targets(candidate_id, 'requiresClaim') != [CLAIM]
            or nodes[CLAIM]['attributes'].get('statement') != CLAIM_TEXT
            or nodes[CLAIM]['attributes'].get('scope') != [SCOPE]):
        return 'fail', 'ci-candidate-context-mismatch'
    evidence, activity = observation.records()
    if evidence['id'] not in nodes or activity['id'] not in nodes:
        return 'unknown', 'ci-observation-not-imported'
    if nodes[evidence['id']] != evidence or nodes[activity['id']] != activity:
        return 'fail', 'ci-imported-record-mismatch'
    arguments = targets(CLAIM, 'supportedByArgument')
    if (len(arguments) != 1 or targets(arguments[0], 'hasPremise') != [evidence['id']]
            or targets(evidence['id'], 'generatedBy') != [activity['id']]
            or targets(activity['id'], 'verifies') != [CRITERION]):
        return 'fail', 'ci-evidence-route-mismatch'
    trace = report['externalTrace']
    if trace['check'] != 'pass':
        return trace['check'], 'ci-openapi-trace-unconfirmed'
    matching_elements = {res['elementId'] for res in trace['resolutions']
                         if res['observed'].get('contentDigest') == observation.manifest['openapiDigest']
                         and res['observed'].get('locator', {}).get('operationId') == OPERATION}
    if not any(row['elementId'] in matching_elements and path['nodes']['claim'] == CLAIM
               and path['nodes']['evidence'] == evidence['id'] and path['nodes']['criterion'] == CRITERION
               for row in trace['rows'] for path in row['traces']):
        return 'fail', 'ci-openapi-or-trace-mismatch'
    return 'pass', observation.reason


def apply_ci_check(doc, candidate_id, report, observation):
    from security_design_ir.core.change_impact import assurance_basis
    from security_design_ir.core.engine import evaluate_release_gate

    ci_check, reason = _candidate_check(doc, candidate_id, report, observation)
    checks = dict(report['checks'], ciEvidence=ci_check)
    details = {**report.get('details', {}), 'ciEvidence': [reason]}
    provenance = {**observation.report(), 'check': ci_check, 'reasons': [reason]}
    if ci_check == 'pass':
        basis = assurance_basis(doc, CLAIM, candidate_id)
        provenance['assuranceBasisDigest'] = basis
        reviewed = [node for node in doc['nodes']
                    if node['kind'] == 'AssuranceAssessment' and node['status'] == 'approved'
                    and node['attributes'].get('assuranceBasisDigest') == basis
                    and node['attributes'].get('targetRevision') == observation.manifest['commit']
                    and node['attributes'].get('designRevision') == doc['design']['revision']
                    and node['attributes'].get('conclusion') == 'supported'
                    and node['attributes'].get('reviewedBy', '').strip()
                    and any(edge['kind'] == 'assessesClaim' and edge['source'] == node['id']
                            and edge['target'] == CLAIM for edge in doc['relations'])]
        if len(reviewed) != 1 and checks.get('claims') != 'fail':
            checks['claims'] = 'review'
            details['claims'] = [*details.get('claims', []), 'ci-assurance-review-missing-or-stale']
    # A candidate that the base evaluator could not evaluate cannot become ready
    # merely because an observation has a valid signature.
    decision_inputs = checks if report['checks'] else dict(checks, baseCandidate='unknown')
    decision = evaluate_release_gate(decision_inputs, required_checks=frozenset(decision_inputs))
    return {**report, 'checks': checks, 'details': details, 'decision': decision, 'ciEvidence': provenance}
