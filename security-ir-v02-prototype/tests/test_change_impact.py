"""C6 acceptance examples and adversarial completion/propagation boundaries."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from security_design_ir.core.change_impact import (DEFAULT_RULES, analyze_changes, change_digest, rule_digest,
                           CHANGE_SCHEMA, RULE_SCHEMA, COMPLETION_SCHEMA)
from security_design_ir.core.engine import evaluate_release_candidate
from security_design_ir.resources import load_json_resource
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]

FIXTURES = ROOT / 'testdata/v03/c6'
CATALOGS = json.loads((ROOT / 'testdata/catalogs.json').read_text())


def node(doc, node_id):
    return next(n for n in doc['nodes'] if n['id'] == node_id)


class ChangeImpactTests(unittest.TestCase):
    def setUp(self):
        self.before = json.loads((FIXTURES / 'baseline.json').read_text())
        self.pending = json.loads((FIXTURES / 'pending.json').read_text())
        self.fresh = json.loads((FIXTURES / 'refreshed.json').read_text())
        self.policy = json.loads((FIXTURES / 'coverage_policy.json').read_text())
        self.change = json.loads((FIXTURES / 'changes.json').read_text())
        self.completion = json.loads((FIXTURES / 'completions.json').read_text())
        self.rules = copy.deepcopy(DEFAULT_RULES)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ('orders.openapi.json', 'auth-policy-A.json', 'auth-policy-B.json'):
            shutil.copyfile(FIXTURES / name, self.root / name)

    def bind(self):
        for doc in (self.pending, self.fresh):
            attrs = node(doc, 'RC-001')['attributes']
            attrs.update(changeSetRef=self.change['id'], changeSetDigest=change_digest(self.change),
                         impactRuleSetRef=self.rules['id'] + '@' + self.rules['version'],
                         impactRuleSetDigest=rule_digest(self.rules))

    def analyze(self, doc=None):
        return analyze_changes(self.before, self.pending if doc is None else doc, self.change, 'RC-001',
                               rules=self.rules, coverage_policy=self.policy, artifact_root=self.root)

    def gate(self, doc=None, completion=None):
        return evaluate_release_candidate(self.pending if doc is None else doc, 'RC-001',
                                           catalogs=CATALOGS, coverage_policy=self.policy,
                                           baseline_doc=self.before, change_set=self.change,
                                           artifact_root=self.root, impact_rules=self.rules,
                                           completions=completion)

    def rebound_completion(self, doc=None):
        plan = self.analyze(self.fresh if doc is None else doc)['plan']
        completion = copy.deepcopy(self.completion)
        completion.update(planId=plan['id'], basisDigest=plan['basisDigest'], targetRevision=plan['targetRevision'])
        return completion

    def test_CT031_authorization_change_reaches_requirement_evidence_claim_and_candidate(self):
        result = self.analyze()
        self.assertEqual(result['unresolved'], [])
        rows = {r['targetRef']: r for r in result['affected']}
        self.assertTrue({'CA-001', 'SR-003', 'VC-001', 'EVD-001', 'CLAIM-001', 'AA-001', 'RC-001'} <= rows.keys())
        self.assertEqual(rows['EVD-001']['state'], 'impacted')
        path = next(p for p in rows['EVD-001']['paths'] if p['snapshot'] == 'after')
        self.assertEqual([s['relationId'] for s in path['steps']],
                         ['AUTH-DEPENDENCY', 'REL-002', 'REL-005', 'EXT-003', 'EXT-004'])
        self.assertEqual([s['direction'] for s in path['steps']],
                         ['reverse', 'forward', 'reverse', 'reverse', 'reverse'])
        actions = {t['action'] for t in result['plan']['tasks']}
        self.assertTrue({'review-verification-criterion', 'reassess-evidence-validity',
                         'reassess-assurance', 'rerun-release-gate'} <= actions)

    def test_CT032_old_evidence_is_reassessed_without_rewriting_observation(self):
        before_input, after_input = copy.deepcopy(self.before), copy.deepcopy(self.pending)
        result = self.gate()
        self.assertEqual(result['decision'], 'review-required')
        self.assertEqual(result['derivedAssurance']['evidence']['CLAIM-001/EVD-001']['status'], 'needs-review')
        self.assertEqual(node(self.pending, 'EVD-001')['attributes']['result'], 'pass')
        self.assertEqual(self.before, before_input)
        self.assertEqual(self.pending, after_input)

    def test_CT033_reviewed_documentation_change_does_not_invalidate_evidence(self):
        import hashlib
        policy = json.loads((self.root / 'auth-policy-A.json').read_text())
        policy['description'] = 'Editorial explanation only; authorization conditions unchanged'
        raw = json.dumps(policy).encode()
        (self.root / 'auth-policy-B.json').write_bytes(raw)
        attrs = node(self.pending, 'AUTH-B')['attributes']
        attrs['revision'] = attrs['contentDigest'] = 'sha256:' + hashlib.sha256(raw).hexdigest()
        node(self.pending, 'RC-001')['attributes']['artifactRevision'] = 'build-A'
        self.policy['scope']['artifactRevision'] = self.change['to']['artifactRevision'] = 'build-A'
        item = self.change['changes'][0]
        item.update(changeType='documentation', nonImpactReview={
            'reviewedBy': 'editorial-reviewer', 'rationale': 'Compared the authorization fields before and after',
            'mappingComplete': True, 'scope': ['CA-001']})
        self.bind()
        result = self.gate()
        self.assertEqual(result['impactReport']['origins'][0]['state'], 'unaffected-verified')
        self.assertEqual(result['impactReport']['plan']['tasks'], [])
        self.assertEqual(result['checks']['evidence'], 'pass')
        self.assertEqual(result['decision'], 'ready')

    def test_CT034_missing_changed_artifact_remains_unresolved(self):
        (self.root / 'auth-policy-B.json').unlink()
        result = self.gate()
        self.assertEqual(result['checks']['changeImpact'], 'unknown')
        self.assertTrue(any('artifact-unavailable' in reason for reason in result['impactReport']['unresolved']))
        self.assertNotEqual(result['decision'], 'ready')

    def test_CT035_complete_trace_and_reassessment_do_not_hide_critical_finding(self):
        node(self.fresh, 'F-001')['attributes'].update(severity='critical', disposition='open')
        result = self.gate(self.fresh, self.completion)
        self.assertEqual(result['externalTrace']['check'], 'pass')
        self.assertEqual(result['decision'], 'blocked')
        self.assertEqual(result['checks']['findings'], 'fail')

    def test_end_to_end_new_build_returns_ready_only_after_new_evidence_and_reviews(self):
        baseline_policy = json.loads((FIXTURES / 'baseline_coverage.json').read_text())
        baseline = evaluate_release_candidate(self.before, 'RC-001', catalogs=CATALOGS,
                                               coverage_policy=baseline_policy, artifact_root=self.root)
        pending = self.gate()
        incomplete = self.gate(self.fresh)
        completed = self.gate(self.fresh, self.completion)
        self.assertEqual([baseline['decision'], pending['decision'], incomplete['decision'], completed['decision']],
                         ['ready', 'review-required', 'review-required', 'ready'])
        self.assertEqual(pending['impactReport']['plan']['id'], completed['impactReport']['plan']['id'])
        self.assertEqual({t['status'] for t in completed['reassessment']['tasks']}, {'complete'})
        self.assertEqual(completed['derivedAssurance']['claims']['CLAIM-001']['status'], 'supported')
        self.assertEqual(node(self.fresh, 'EVD-001'), node(self.before, 'EVD-001'))
        self.assertEqual(node(self.fresh, 'AA-001'), node(self.before, 'AA-001'))

    def test_documentation_label_alone_does_not_prove_nonimpact(self):
        self.change['changes'][0]['changeType'] = 'documentation'
        self.bind()
        result = self.analyze()
        self.assertEqual(next(r for r in result['affected'] if r['targetRef'] == 'EVD-001')['state'], 'impacted')
        self.assertEqual(self.gate()['decision'], 'review-required')

    def test_potential_mapping_propagates_uncertainty_to_evidence_and_claim(self):
        for doc in (self.before, self.pending, self.fresh):
            next(r for r in doc['relations'] if r['id'] == 'AUTH-DEPENDENCY')['attributes']['certainty'] = 'potential'
        result = self.analyze()
        for target in ('CA-001', 'VC-001', 'EVD-001', 'CLAIM-001', 'RC-001'):
            with self.subTest(target=target):
                self.assertEqual(next(r for r in result['affected'] if r['targetRef'] == target)['state'],
                                 'potentially-impacted')
        done = self.rebound_completion()
        self.assertEqual(self.gate(self.fresh, done)['checks']['changeImpact'], 'review')

    def test_confirmed_path_does_not_erase_a_parallel_uncertain_path(self):
        self.change['changes'].append({**self.change['changes'][0], 'id': 'POSSIBLE', 'classification': 'potential'})
        self.bind()
        result = self.analyze()
        evidence = next(r for r in result['affected'] if r['targetRef'] == 'EVD-001')
        self.assertEqual(evidence['state'], 'impacted')
        self.assertTrue(evidence['hasUncertainty'])
        self.assertEqual({p['origin'] for p in evidence['paths']}, {'CHANGE-AUTHZ', 'POSSIBLE'})
        tasks = [t for t in result['plan']['tasks'] if t['targetRef'] == 'EVD-001']
        self.assertEqual(len(tasks), 1)
        self.assertEqual({p['origin'] for p in tasks[0]['paths']}, {'CHANGE-AUTHZ', 'POSSIBLE'})

    def test_unknown_classification_and_incomplete_inventory_are_not_nonimpact(self):
        for mode in ('unknown', 'incomplete'):
            with self.subTest(mode=mode):
                self.change = json.loads((FIXTURES / 'changes.json').read_text())
                if mode == 'unknown':
                    self.change['changes'][0]['classification'] = 'unknown'
                else:
                    self.change['coverage']['complete'] = False
                self.bind()
                result = self.analyze()
                self.assertEqual(result['check'], 'unknown')
                self.assertTrue(result['unresolved'])
                self.assertTrue(any(t['action'] == 'investigate-change' for t in result['plan']['tasks']))

    def test_missing_element_and_missing_dependency_mapping_are_visible(self):
        self.change['changes'][0]['afterElementId'] = 'UNMAPPED'
        self.bind()
        result = self.analyze()
        self.assertEqual(result['check'], 'unknown')
        self.assertTrue(any('unmapped-element' in reason for reason in result['unresolved']))
        self.change['changes'][0]['afterElementId'] = 'POLICY-B'
        self.bind()
        self.pending['relations'] = [r for r in self.pending['relations'] if r['id'] != 'AUTH-DEPENDENCY']
        self.assertTrue(any('mapping-missing' in reason for reason in self.analyze()['unresolved']))

    def test_omitted_external_delta_cannot_be_hidden_by_complete_flag(self):
        self.change['changes'] = []
        self.bind()
        result = self.analyze()
        self.assertEqual(result['check'], 'unknown')
        self.assertIn('undeclared-external-change: cancel-authorization-rule', result['unresolved'])

    def test_unchanged_reference_is_still_checked_when_inventory_claims_no_changes(self):
        attrs = copy.deepcopy(node(self.pending, 'RC-001')['attributes'])
        self.pending = copy.deepcopy(self.before)
        attrs.update(artifactRevision='build-A', designRevision=3)
        node(self.pending, 'RC-001')['attributes'] = attrs
        self.change['changes'] = []
        self.change['to'].update(artifactRevision='build-A', designRevision=3)
        self.policy['scope'].update(artifactRevision='build-A', designRevision=3)
        (self.root / 'auth-policy-A.json').write_text('{"unexpected": "unreported content"}')
        self.bind()
        result = self.gate()
        self.assertEqual(result['checks']['evidence'], 'pass')
        self.assertEqual(result['checks']['changeImpact'], 'unknown')
        self.assertTrue(any('artifact-digest-mismatch' in r for r in result['impactReport']['unresolved']))
        self.assertEqual(result['decision'], 'unknown')

    def test_removed_external_element_is_traced_in_before_graph(self):
        item = self.change['changes'][0]
        item['operation'] = 'remove'
        del item['afterElementId']
        self.pending['nodes'] = [n for n in self.pending['nodes'] if n['id'] not in ('POLICY-B', 'AUTH-B')]
        self.pending['relations'] = [r for r in self.pending['relations']
                                     if r['source'] not in ('POLICY-B', 'AUTH-B') and r['target'] not in ('POLICY-B', 'AUTH-B')]
        self.bind()
        result = self.analyze()
        self.assertEqual(result['unresolved'], [])
        evidence = next(r for r in result['affected'] if r['targetRef'] == 'EVD-001')
        self.assertEqual({p['snapshot'] for p in evidence['paths']}, {'before'})

    def test_rename_requires_explicit_correspondence_not_logical_name_guessing(self):
        self.change['changes'][0]['operation'] = 'rename'
        node(self.pending, 'POLICY-B')['attributes']['logicalId'] = 'renamed-authorization-rule'
        self.bind()
        result = self.analyze()
        self.assertEqual(result['unresolved'], [])
        self.assertTrue({'POLICY-A', 'POLICY-B', 'EVD-001'} <= {r['targetRef'] for r in result['affected']})

    def test_design_criterion_delta_is_detected_without_an_external_event(self):
        attrs = copy.deepcopy(node(self.pending, 'RC-001')['attributes'])
        self.pending = copy.deepcopy(self.before)
        self.pending['design']['revision'] = 4
        node(self.pending, 'RC-001')['attributes'] = attrs
        node(self.pending, 'VC-001')['attributes']['statement'] = 'Expanded authorization verification'
        self.change['changes'] = []
        self.bind()
        result = self.analyze()
        self.assertEqual(result['unresolved'], [])
        evidence = next(r for r in result['affected'] if r['targetRef'] == 'EVD-001')
        self.assertEqual({p['origin'] for p in evidence['paths']}, {'IR:VC-001'})

    def test_shared_evidence_creates_one_task_and_preserves_all_claim_obligations(self):
        for doc in (self.before, self.pending):
            claim = copy.deepcopy(node(doc, 'CLAIM-001'))
            claim['id'] = 'CLAIM-002'
            doc['nodes'].append(claim)
            for i, kind, source, target in (
                ('SC1', 'supportedByArgument', 'CLAIM-002', 'ARG-001'),
                ('SC2', 'claimsFor', 'CLAIM-002', 'SR-003'),
                ('SC3', 'requiresClaim', 'RC-001', 'CLAIM-002')):
                doc['relations'].append({'id': i, 'kind': kind, 'source': source, 'target': target})
        result = self.analyze()
        tasks = [t for t in result['plan']['tasks'] if t['action'] == 'reassess-evidence-validity']
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]['obligations'], [{'claimId': 'CLAIM-001', 'criterionId': 'VC-001'},
                                                  {'claimId': 'CLAIM-002', 'criterionId': 'VC-001'}])
        self.assertEqual({t['targetRef'] for t in result['plan']['tasks'] if t['action'] == 'reassess-assurance'},
                         {'CLAIM-001', 'CLAIM-002'})

    def test_control_change_does_not_propagate_back_into_sibling_controls(self):
        for doc in (self.before, self.pending):
            sibling = copy.deepcopy(node(doc, 'CA-001'))
            sibling['id'] = 'CA-SIBLING'
            doc['nodes'].append(sibling)
            doc['relations'].extend([
                {'id': 'SIBLING-ADDRESSES', 'kind': 'addresses', 'source': 'CA-SIBLING', 'target': 'SR-003'},
                {'id': 'SIBLING-BOUNDARY', 'kind': 'enforcedAt', 'source': 'CA-SIBLING', 'target': 'CMP-001'}])
        result = self.analyze()
        self.assertNotIn('CA-SIBLING', {r['targetRef'] for r in result['affected']})
        self.assertNotIn('CA-SIBLING', {t['targetRef'] for t in result['plan']['tasks']})

    def test_cycles_terminate_and_exploration_bound_is_not_silent_success(self):
        cycle = copy.deepcopy(self.rules['rules'][4])
        cycle.update(id='EXPLICIT-CYCLE', propagate=True)
        self.rules['rules'].append(cycle)
        self.bind()
        result = self.analyze()
        self.assertEqual(result['unresolved'], [])
        states = result['exploredStates']
        self.rules['maxStates'] = states
        self.bind()
        self.assertNotIn('impact-exploration-limit', self.analyze()['unresolved'])
        self.rules['maxStates'] = states - 1
        self.bind()
        self.assertIn('impact-exploration-limit', self.analyze()['unresolved'])

    def test_rule_gaps_and_unknown_conditions_cannot_become_unaffected(self):
        self.rules['rules'] = [r for r in self.rules['rules'] if r['id'] != 'IMP-04-EVIDENCE']
        self.bind()
        self.assertTrue(any('impact-rule-coverage-incomplete' in reason for reason in self.analyze()['unresolved']))
        self.rules = copy.deepcopy(DEFAULT_RULES)
        next(r for r in self.rules['rules'] if r['id'] == 'IMP-04-EVIDENCE')['when'] = 'unknown'
        self.bind()
        evidence = next(r for r in self.analyze()['affected'] if r['targetRef'] == 'EVD-001')
        self.assertEqual(evidence['state'], 'potentially-impacted')

    def test_same_inputs_and_graph_permutation_produce_identical_results(self):
        expected = self.analyze()
        self.before['nodes'].reverse()
        self.before['relations'].reverse()
        self.pending['nodes'].reverse()
        self.pending['relations'].reverse()
        self.rules['rules'].reverse()
        self.assertEqual(self.analyze(), expected)

    def test_baseline_and_changeset_scope_or_clock_mismatch_are_unresolved(self):
        for field, value in (('designRevision', 99), ('artifactRevision', 'build-X'),
                              ('environmentRef', 'production'), ('subject', 'other')):
            with self.subTest(field=field):
                self.change = json.loads((FIXTURES / 'changes.json').read_text())
                self.change['from'][field] = value
                self.bind()
                self.assertIn('change-set-revision-or-scope-mismatch', self.analyze()['unresolved'])
        self.change = json.loads((FIXTURES / 'changes.json').read_text())
        self.change['changedAt'] = '2026-11-23T11:00:00+09:00'
        self.bind()
        self.assertIn('invalid-analysis-clock', self.analyze()['unresolved'])

    def test_bound_candidate_cannot_skip_changeset_or_baseline(self):
        for kwargs in ({}, {'change_set': self.change}, {'baseline_doc': self.before},
                       {'baseline_doc': {'schemaVersion': '0.3.0-dev', 'nodes': [None]}, 'change_set': self.change}):
            with self.subTest(kwargs=list(kwargs)):
                result = evaluate_release_candidate(self.fresh, 'RC-001', catalogs=CATALOGS,
                                                     coverage_policy=self.policy, artifact_root=self.root,
                                                     completions=self.completion, **kwargs)
                self.assertEqual(result['checks']['changeImpact'], 'unknown')
                self.assertNotEqual(result['decision'], 'ready')

    def test_explicit_c6_request_cannot_be_silently_ignored_for_v02_input(self):
        doc = json.loads((ROOT / 'testdata/release_candidate_valid.json').read_text())
        result = evaluate_release_candidate(doc, 'RC-001', catalogs=CATALOGS,
                                             baseline_doc=self.before, change_set=self.change)
        self.assertEqual(result['decision'], 'unknown')
        self.assertEqual(result['reasons'], ['change-impact-requires-v03'])

    def test_old_observations_assessments_and_provenance_cannot_be_overwritten(self):
        for node_id, field, value in (('EVD-001', 'revision', 'build-B'),
                                      ('AA-001', 'targetRevision', 'build-B'),
                                      ('EVA-001', 'targetRevision', 'build-B'),
                                      ('VA-001', 'executionStatus', 'rerun')):
            with self.subTest(node_id=node_id):
                doc = copy.deepcopy(self.fresh)
                node(doc, node_id)['attributes'][field] = value
                result = self.gate(doc, self.completion)
                self.assertTrue(result['impactReport']['violations'])
                self.assertEqual(result['decision'], 'blocked')

    def test_new_evidence_without_completion_records_does_not_close_plan(self):
        result = self.gate(self.fresh)
        self.assertEqual(result['checks']['evidence'], 'pass')
        self.assertEqual(result['checks']['changeImpact'], 'review')
        self.assertEqual(result['decision'], 'review-required')

    def test_approved_assessment_must_bind_the_actual_argument_and_observation_contents(self):
        for target, field, value in (('ARG-002', 'operator', 'anyOf'),
                                      ('EVD-002', 'artifactRef', 'synthetic://different-observation')):
            with self.subTest(target=target):
                doc = copy.deepcopy(self.fresh)
                node(doc, target)['attributes'][field] = value
                result = self.gate(doc, self.completion)
                self.assertEqual(result['checks']['evidence'], 'pass')
                self.assertEqual(result['checks']['claims'], 'pass')
                self.assertEqual(result['checks']['changeImpact'], 'review')
                self.assertNotEqual(result['decision'], 'ready')

    def test_completion_flags_and_unknown_or_duplicate_receipts_do_not_close_plan(self):
        for mode in ('flag', 'unknown', 'duplicate', 'target'):
            with self.subTest(mode=mode):
                done = copy.deepcopy(self.completion)
                if mode == 'flag':
                    done['completed'] = True
                elif mode == 'unknown':
                    done['records'][0]['taskId'] = 'TASK-FORGED'
                elif mode == 'duplicate':
                    done['records'].append(copy.deepcopy(done['records'][0]))
                else:
                    done['records'][0]['targetRef'] = 'OTHER'
                self.assertEqual(self.gate(self.fresh, done)['decision'], 'blocked')

    def test_changed_build_policy_rules_or_clock_reject_old_completion_context(self):
        for mode in ('build', 'policy', 'rules', 'clock'):
            with self.subTest(mode=mode):
                doc = copy.deepcopy(self.fresh)
                rules = copy.deepcopy(self.rules)
                change = copy.deepcopy(self.change)
                policy = copy.deepcopy(self.policy)
                attrs = node(doc, 'RC-001')['attributes']
                if mode == 'build':
                    attrs['artifactRevision'] = change['to']['artifactRevision'] = policy['scope']['artifactRevision'] = 'build-C'
                    attrs['changeSetDigest'] = change_digest(change)
                elif mode == 'policy':
                    node(doc, 'RP-001')['attributes']['version'] = '2.0.0'
                    attrs['policyRef'] = 'RP-001@2.0.0'
                elif mode == 'rules':
                    rules['version'] = 'next'
                    attrs.update(impactRuleSetRef='impact-rules@next', impactRuleSetDigest=rule_digest(rules))
                else:
                    attrs['evaluatedAt'] = '2026-11-23T10:31:00+09:00'
                result = evaluate_release_candidate(doc, 'RC-001', catalogs=CATALOGS, coverage_policy=policy,
                                                     baseline_doc=self.before, change_set=change, impact_rules=rules,
                                                     artifact_root=self.root, completions=self.completion)
                self.assertIn('completion-context-invalid-or-stale', result['reassessment']['reasons'])
                self.assertEqual(result['decision'], 'blocked')

    def test_receipt_and_assessment_times_must_follow_predecessors(self):
        for mode in ('receipt-before-change', 'evidence-before-review', 'assurance-before-evidence', 'future-assurance'):
            with self.subTest(mode=mode):
                doc, done = copy.deepcopy(self.fresh), copy.deepcopy(self.completion)
                if mode == 'receipt-before-change':
                    done['records'][0]['completedAt'] = '2026-11-23T09:59:00+09:00'
                elif mode == 'evidence-before-review':
                    next(r for r in done['records'] if r.get('evidenceIds'))['completedAt'] = '2026-11-23T10:04:00+09:00'
                elif mode == 'assurance-before-evidence':
                    node(doc, 'AA-002')['attributes']['assessedAt'] = '2026-11-23T10:14:00+09:00'
                else:
                    node(doc, 'AA-002')['attributes']['assessedAt'] = '2026-11-23T10:31:00+09:00'
                self.assertNotEqual(self.gate(doc, done)['decision'], 'ready')

    def test_relabelled_ci_artifact_or_old_activity_does_not_count_as_new_observation(self):
        for mode in ('artifact', 'activity', 'not-completed', 'old-time', 'unknown-proof'):
            with self.subTest(mode=mode):
                doc, done = copy.deepcopy(self.fresh), copy.deepcopy(self.completion)
                if mode == 'artifact':
                    node(doc, 'EVD-002')['attributes']['artifactRef'] = node(doc, 'EVD-001')['attributes']['artifactRef']
                elif mode == 'activity':
                    next(r for r in doc['relations'] if r['id'] == 'NEW-GENERATED')['target'] = 'VA-001'
                elif mode == 'not-completed':
                    node(doc, 'VA-002')['attributes']['executionStatus'] = 'pending'
                elif mode == 'old-time':
                    node(doc, 'EVD-002')['attributes']['observedAt'] = '2026-11-23T09:00:00+09:00'
                else:
                    next(r for r in done['records'] if r.get('evidenceIds'))['evidenceIds'].append('EVIDENCE-NOT-PRESENT')
                result = self.gate(doc, done)
                task = next(t for t in result['reassessment']['tasks'] if t['action'] == 'reassess-evidence-validity')
                self.assertEqual(task['status'], 'pending')
                self.assertNotEqual(result['decision'], 'ready')

    def test_missing_or_unapproved_current_validity_and_assurance_prevent_completion(self):
        for target in ('EVA-002', 'AA-002'):
            with self.subTest(target=target):
                doc = copy.deepcopy(self.fresh)
                node(doc, target)['status'] = 'draft'
                self.assertNotEqual(self.gate(doc, self.completion)['decision'], 'ready')
        node(self.fresh, 'AA-002')['attributes']['designRevision'] = 3
        self.assertNotEqual(self.gate(self.fresh, self.completion)['decision'], 'ready')

    def test_rejected_review_or_new_counterevidence_blocks_instead_of_completing(self):
        done = copy.deepcopy(self.completion)
        done['records'][0]['result'] = 'rejected'
        self.assertEqual(self.gate(self.fresh, done)['decision'], 'blocked')
        node(self.fresh, 'EVD-002')['attributes']['result'] = 'fail'
        result = self.gate(self.fresh, self.completion)
        self.assertEqual(result['derivedAssurance']['claims']['CLAIM-001']['status'], 'unsupported')
        self.assertEqual(result['decision'], 'blocked')

    def test_partial_unavailability_retains_other_resolutions_and_impacts(self):
        (self.root / 'auth-policy-B.json').unlink()
        result = self.analyze()
        self.assertEqual({r['status'] for r in result['resolutions']}, {'resolved', 'unavailable'})
        self.assertIn('EVD-001', {r['targetRef'] for r in result['affected']})
        self.assertEqual(result['check'], 'unknown')

    def test_unresolved_change_does_not_hide_blocking_finding(self):
        self.change['coverage']['complete'] = False
        self.bind()
        node(self.fresh, 'F-001')['attributes'].update(severity='critical', disposition='open')
        result = self.gate(self.fresh)
        self.assertEqual(result['checks']['changeImpact'], 'unknown')
        self.assertEqual(result['decision'], 'blocked')

    def test_c6_input_schemas_and_unknown_or_duplicate_changes_are_checked(self):
        for schema in (CHANGE_SCHEMA, RULE_SCHEMA, COMPLETION_SCHEMA):
            Draft202012Validator.check_schema(schema)
        self.assertTrue(Draft202012Validator(CHANGE_SCHEMA).is_valid(self.change))
        self.change['changes'].append(copy.deepcopy(self.change['changes'][0]))
        self.bind()
        self.assertIn('duplicate-change-id', self.analyze()['unresolved'])
        self.change['changedAt'] = '2026-11-23T10:00:00'
        self.bind()
        self.assertIn('change-set-invalid-or-missing', self.analyze()['unresolved'])

    def test_openapi_and_policy_changes_resolve_separate_before_and_after_roots(self):
        import hashlib
        baseline_root = self.root / 'baseline'
        baseline_root.mkdir()
        for filename in ('orders.openapi.json', 'auth-policy-A.json'):
            shutil.move(self.root / filename, baseline_root / filename)
        spec = json.loads((baseline_root / 'orders.openapi.json').read_text())
        spec['paths']['/orders/{orderId}:cancel']['post']['responses']['409'] = {'description': 'State conflict'}
        raw = json.dumps(spec).encode()
        (self.root / 'orders-B.json').write_bytes(raw)
        artifact, element = copy.deepcopy(node(self.pending, 'ART-001')), copy.deepcopy(node(self.pending, 'OP-001'))
        artifact['id'], element['id'] = 'ART-API-B', 'OP-002'
        artifact['attributes'].update(uri='orders-B.json', revision='sha256:' + hashlib.sha256(raw).hexdigest(),
                                      contentDigest='sha256:' + hashlib.sha256(raw).hexdigest())
        self.pending['nodes'] = [n for n in self.pending['nodes'] if n['id'] not in ('ART-001', 'OP-001')]
        self.pending['nodes'].extend([artifact, element])
        next(r for r in self.pending['relations'] if r['id'] == 'EXT-001').update(source='OP-002', target='ART-API-B')
        next(r for r in self.pending['relations'] if r['id'] == 'EXT-002')['target'] = 'OP-002'
        self.policy['requirements'][0]['elementId'] = 'OP-002'
        self.change['changes'].append({**self.change['changes'][0], 'id': 'CHANGE-API', 'changeType': 'api-contract',
                                       'beforeElementId': 'OP-001', 'afterElementId': 'OP-002'})
        self.bind()
        result = analyze_changes(self.before, self.pending, self.change, 'RC-001', rules=self.rules,
                                  coverage_policy=self.policy, artifact_root=self.root,
                                  baseline_artifact_root=baseline_root)
        self.assertEqual(result['unresolved'], [])
        self.assertEqual([r['status'] for r in result['resolutions']], ['resolved'] * 4)
        evidence = next(r for r in result['affected'] if r['targetRef'] == 'EVD-001')
        self.assertEqual({p['origin'] for p in evidence['paths']}, {'CHANGE-AUTHZ', 'CHANGE-API'})

    def test_output_schemas_and_task_dependency_references_match_derived_artifacts(self):
        result = self.analyze()
        for filename, output in (('impact-report.schema.json', result), ('reassessment-plan.schema.json', result['plan'])):
            with self.subTest(schema=filename):
                schema = load_json_resource(filename)
                Draft202012Validator.check_schema(schema)
                Draft202012Validator(schema).validate(output)
        ids = {task['id'] for task in result['plan']['tasks']}
        for task in result['plan']['tasks']:
            with self.subTest(task=task['id']):
                self.assertTrue(set(task['dependsOn']) <= ids - {task['id']})

    def test_cli_impact_pending_gate_completed_gate_and_blocker(self):
        for mode, command, expected, code in (('impact', 'impact', 'review', 2),
                                              ('pending', 'release-gate', 'review-required', 2),
                                              ('fresh', 'release-gate', 'ready', 0),
                                              ('blocked', 'release-gate', 'blocked', 1)):
            with self.subTest(mode=mode):
                doc = copy.deepcopy(self.fresh if mode in ('fresh', 'blocked') else self.pending)
                if mode == 'blocked':
                    node(doc, 'F-001')['attributes'].update(severity='critical', disposition='open')
                source, output = self.root / 'input.json', self.root / 'report.json'
                source.write_text(json.dumps(doc))
                args = [sys.executable, str(ROOT / 'cmd/ir/main.py'), command, str(source), '--candidate', 'RC-001',
                        '--catalogs', str(ROOT / 'testdata/catalogs.json'), '--coverage-policy', str(FIXTURES / 'coverage_policy.json'),
                        '--artifact-root', str(self.root), '--baseline', str(FIXTURES / 'baseline.json'),
                        '--change-set', str(FIXTURES / 'changes.json'), '--output', str(output)]
                if mode in ('fresh', 'blocked'):
                    args += ['--completions', str(FIXTURES / 'completions.json')]
                process = subprocess.run(args, capture_output=True, text=True)
                self.assertEqual(process.returncode, code, process.stderr)
                payload = json.loads(output.read_text())
                self.assertEqual(payload['check' if command == 'impact' else 'decision'], expected)
                if mode == 'impact':
                    expected_bytes = output.read_bytes()
                    repeated = subprocess.run(args, capture_output=True, text=True)
                    self.assertEqual(repeated.returncode, code, repeated.stderr)
                    self.assertEqual(output.read_bytes(), expected_bytes)


if __name__ == '__main__':
    unittest.main()
