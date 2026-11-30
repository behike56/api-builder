"""C6: version-bound, deterministic typed impact analysis and reassessment plans.

Inputs are reviewed declarations, not authenticated attestations. Analysis never
rewrites observations. Completion requires current C3 results and scoped records.
"""
from collections import defaultdict, deque
from datetime import datetime
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from external_traceability import RESOLVER_VERSION, resolve_external_element

ROOT = Path(__file__).resolve().parent
CHANGE_SCHEMA = json.loads((ROOT / 'change-set.schema.json').read_text())
RULE_SCHEMA = json.loads((ROOT / 'impact-rules.schema.json').read_text())
COMPLETION_SCHEMA = json.loads((ROOT / 'reassessment-completions.schema.json').read_text())
DEFAULT_RULES = json.loads((ROOT / 'impact-rules.json').read_text())
ANALYZER_VERSION = 'change-impact@0.3.0-dev.20261123'
DESIGN_KINDS = frozenset(('Asset', 'SecurityRequirement', 'ControlApplication', 'Component',
                          'VerificationCriterion', 'ThreatScenario', 'SecurityPolicy',
                          'DesignDecision', 'PatternApplication', 'Assumption', 'Defeater',
                          'AssuranceClaim', 'ExternalElement', 'ExternalArtifact', 'ReleasePolicy'))
HISTORY_KINDS = frozenset(('Evidence', 'EvidenceValidityAssessment', 'AssuranceAssessment',
                           'VerificationActivity'))
HISTORY_RELATIONS = frozenset(('generatedBy', 'verifies', 'assessesEvidence', 'forClaim', 'assessesClaim'))


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def digest(value):
    return 'sha256:' + hashlib.sha256(canonical(value).encode()).hexdigest()


def normalized_document(doc):
    return {**doc, 'nodes': sorted(doc['nodes'], key=lambda n: n['id']),
            'relations': sorted(doc['relations'], key=lambda r: r['id'])}


def change_digest(change_set):
    return digest({**change_set, 'changes': sorted(change_set['changes'], key=lambda c: c['id'])})


def rule_digest(rules):
    return digest({**rules, 'rules': sorted(rules['rules'], key=lambda r: r['id'])})


def _valid(schema, value):
    if not Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).is_valid(value):
        return False
    # jsonschema's date-time checker is optional; do not depend on installed extras.
    def timestamps_valid(item):
        if isinstance(item, dict):
            for key, field in item.items():
                if key in ('changedAt', 'completedAt'):
                    try:
                        parsed = datetime.fromisoformat(field)
                        if parsed.tzinfo is None or parsed.utcoffset() is None:
                            return False
                    except (ValueError, TypeError):
                        return False
                if not timestamps_valid(field):
                    return False
        elif isinstance(item, list):
            return all(timestamps_valid(field) for field in item)
        return True
    return timestamps_valid(value)


def _scope(doc, candidate_id):
    candidate = next((n for n in doc['nodes'] if n['id'] == candidate_id and n['kind'] == 'ReleaseCandidate'), None)
    if candidate is None:
        return None
    attrs = candidate['attributes']
    return {'designId': doc['design']['id'], 'designRevision': doc['design']['revision'],
            **{k: attrs[k] for k in ('subject', 'artifactRevision', 'environmentRef')}}


def _design_projection(doc, candidate_id):
    ids = {n['id'] for n in doc['nodes'] if n['kind'] in DESIGN_KINDS}
    candidate = next(n for n in doc['nodes'] if n['id'] == candidate_id)
    return {'design': doc['design'], 'candidate': candidate,
            'nodes': sorted((n for n in doc['nodes'] if n['id'] in ids), key=lambda n: n['id']),
            'relations': sorted((r for r in doc['relations']
                                 if r['source'] in ids and r['target'] in ids), key=lambda r: r['id'])}


def assurance_basis(doc, claim_id, candidate_id):
    """Bind a new assessment to its actual adopted argument and observed records.

    This is a content binding, not a signature or an authenticity claim.
    """
    nodes = {n['id']: n for n in doc['nodes']}
    links = defaultdict(list)
    for relation in doc['relations']:
        links[(relation['source'], relation['kind'])].append(relation['target'])
    arguments = set(links[(claim_id, 'supportedByArgument')])
    premises = {p for arg in arguments for p in links[(arg, 'hasPremise')]}
    activities = {a for p in premises for a in links[(p, 'generatedBy')]}
    criteria = {c for a in activities for c in links[(a, 'verifies')]}
    target = _scope(doc, candidate_id)
    validity = {n['id'] for n in doc['nodes'] if n['kind'] == 'EvidenceValidityAssessment'
                and set(links[(n['id'], 'assessesEvidence')]) & premises
                and claim_id in links[(n['id'], 'forClaim')]
                and n['attributes']['targetRevision'] == target['artifactRevision']}
    ids = {claim_id} | arguments | premises | activities | criteria | validity
    return digest({'target': target, 'nodes': sorted((nodes[i] for i in ids), key=lambda n: n['id']),
                   'relations': sorted((r for r in doc['relations'] if r['source'] in ids and r['target'] in ids),
                                       key=lambda r: r['id'])})


def _walk_rule(node_id, rule, graph):
    """Yield real paths in a single snapshot; there are at most two steps per rule."""
    paths = [(node_id, [])]
    for step in rule['steps']:
        next_paths = []
        for current, path in paths:
            for relation in graph['relations']:
                if relation['kind'] != step['relation']:
                    continue
                start, end = (relation['source'], relation['target']) if step['direction'] == 'forward' else (
                    relation['target'], relation['source'])
                if start == current:
                    next_paths.append((end, path + [{'relationId': relation['id'],
                                                     'relationKind': relation['kind'],
                                                     'direction': step['direction'],
                                                     'from': start, 'to': end}]))
        paths = next_paths
    return paths


def _history_errors(before, after):
    errors = []
    for node_id, node in before['nodes'].items():
        if node['kind'] in HISTORY_KINDS and after['nodes'].get(node_id) != node:
            errors.append('history-mutated-or-removed: ' + node_id)
    for relation in before['relations']:
        source = before['nodes'][relation['source']]
        if source['kind'] in HISTORY_KINDS and relation['kind'] in HISTORY_RELATIONS:
            if relation not in after['relations']:
                errors.append('history-relation-mutated-or-removed: ' + relation['id'])
    return sorted(errors)


def _obligations(evidence_id, graph, claim_ids):
    targets = defaultdict(list)
    for relation in graph['relations']:
        targets[(relation['source'], relation['kind'])].append(relation['target'])
    criteria = {criterion for activity in targets[(evidence_id, 'generatedBy')]
                for criterion in targets[(activity, 'verifies')]}
    claims = {claim_id for claim_id in claim_ids
              for argument in targets[(claim_id, 'supportedByArgument')]
              if evidence_id in targets[(argument, 'hasPremise')]}
    return [{'claimId': claim, 'criterionId': criterion}
            for claim in sorted(claims) for criterion in sorted(criteria)]


def _make_plan(report, graphs, candidate_id):
    """Plan legacy evidence reassessment; new observations do not create endless tasks."""
    required = {r['target'] for graph in graphs.values() for r in graph['relations']
                if r['kind'] == 'requiresClaim' and r['source'] == candidate_id}
    tasks = {}

    def add(target, kind, action, paths, obligations=None):
        task_id = 'TASK-' + hashlib.sha256((action + ':' + target).encode()).hexdigest()[:20]
        task = tasks.setdefault(task_id, {'id': task_id, 'targetRef': target, 'targetKind': kind,
                                         'action': action, 'dependsOn': [], 'paths': [],
                                         'obligations': obligations or [], 'reasonCodes': []})
        task['paths'].extend(p for p in paths if p not in task['paths'])
        task['reasonCodes'] = sorted(set(task['reasonCodes']) | {
            'change:' + p['origin'] if 'origin' in p else p['reason'] for p in paths})

    for row in report['affected']:
        kind, target = row['kind'], row['targetRef']
        if row['state'] == 'unaffected-verified':
            continue
        if kind in ('ControlApplication', 'SecurityRequirement', 'Component', 'SecurityPolicy'):
            add(target, kind, 'review-design', row['paths'])
        if kind == 'VerificationCriterion':
            add(target, kind, 'review-verification-criterion', row['paths'])
        if kind == 'Evidence' and target in graphs['before']['nodes']:
            obligations = _obligations(target, graphs['before'], required)
            if obligations:
                add(target, kind, 'reassess-evidence-validity', row['paths'], obligations)
        if kind == 'AssuranceClaim' and target in required:
            add(target, kind, 'reassess-assurance', row['paths'])
    for index, reason in enumerate(report['unresolved']):
        add('unresolved:' + str(index), 'UnresolvedChange', 'investigate-change',
            [{'reason': reason}])
    design = sorted(t['id'] for t in tasks.values() if t['action'].startswith('review-'))
    evidence = [t for t in tasks.values() if t['action'] == 'reassess-evidence-validity']
    for task in evidence:
        task['dependsOn'] = design
    for task in tasks.values():
        if task['action'] == 'reassess-assurance':
            task['dependsOn'] = sorted(set(design) | {t['id'] for t in evidence
                                         if any(o['claimId'] == task['targetRef'] for o in t['obligations'])})
    if tasks:
        dependencies = sorted(tasks)
        add(candidate_id, 'ReleaseCandidate', 'rerun-release-gate', [])
        next(t for t in tasks.values() if t['action'] == 'rerun-release-gate')['dependsOn'] = dependencies
    plan = {'id': 'RAP-' + report['basisDigest'].split(':')[1][:24],
            'basisDigest': report['basisDigest'], 'changeSetRef': report['changeSetRef'],
            'ruleSetRef': report['ruleSetRef'], 'candidateId': candidate_id,
            'targetRevision': report['target']['artifactRevision'],
            'evaluatedAt': report['evaluatedAt'], 'tasks': sorted(tasks.values(), key=lambda t: t['id'])}
    return plan


def analyze_changes(before_doc, after_doc, change_set, candidate_id, *, rules=None,
                    artifact_root=None, baseline_artifact_root=None, coverage_policy=None):
    """Analyze both snapshots, retain uncertainty, and return a derived plan.

    Graph changes in the design projection are also detected. Complete coverage
    of real code changes remains an input declaration, not a proven property.
    """
    from engine import validate_graph

    report = {'analyzerVersion': ANALYZER_VERSION, 'candidateId': candidate_id,
              'check': 'unknown', 'unresolved': [], 'violations': [], 'origins': [],
              'affected': [], 'resolutions': [], 'plan': None}

    def stop(reason):
        report['unresolved'].append(reason)
        return report

    rules = DEFAULT_RULES if rules is None else rules
    if not _valid(CHANGE_SCHEMA, change_set):
        return stop('change-set-invalid-or-missing')
    if not _valid(RULE_SCHEMA, rules):
        return stop('impact-rules-invalid')
    if len({r['id'] for r in rules['rules']}) != len(rules['rules']):
        return stop('duplicate-impact-rule-id')
    declared_rules = {r['id']: r for r in rules['rules']}
    for minimum in DEFAULT_RULES['rules']:
        declared_rule = declared_rules.get(minimum['id'])
        if (declared_rule is None or declared_rule['when'] == 'never'
                or '*' not in declared_rule['changeTypes']
                or any(declared_rule[k] != minimum[k]
                       for k in ('steps', 'sourceKinds', 'targetKinds', 'propagate'))):
            return stop('impact-rule-coverage-incomplete: ' + minimum['id'])
    if len({c['id'] for c in change_set['changes']}) != len(change_set['changes']):
        return stop('duplicate-change-id')
    for label, doc in (('before', before_doc), ('after', after_doc)):
        if (not isinstance(doc, dict) or doc.get('schemaVersion') != '0.3.0-dev'
                or any(p.severity == 'error' for p in validate_graph(doc, profile='draft'))):
            return stop(label + '-graph-invalid-or-missing')
    if change_set['candidateId'] != candidate_id:
        return stop('change-set-candidate-mismatch')
    if _scope(before_doc, candidate_id) != change_set['from'] or _scope(after_doc, candidate_id) != change_set['to']:
        return stop('change-set-revision-or-scope-mismatch')
    candidate = next(n for n in after_doc['nodes'] if n['id'] == candidate_id)
    attrs = candidate['attributes']
    if (attrs.get('changeSetRef') != change_set['id'] or attrs.get('changeSetDigest') != change_digest(change_set)
            or attrs.get('impactRuleSetRef') != rules['id'] + '@' + rules['version']
            or attrs.get('impactRuleSetDigest') != rule_digest(rules)):
        return stop('candidate-change-or-rules-binding-mismatch')
    evaluated_at = attrs.get('evaluatedAt')
    if not evaluated_at or datetime.fromisoformat(evaluated_at) < datetime.fromisoformat(change_set['changedAt']):
        return stop('invalid-analysis-clock')
    if attrs['designRevision'] != after_doc['design']['revision']:
        return stop('candidate-design-revision-mismatch')
    graphs = {side: {'nodes': {n['id']: n for n in doc['nodes']},
                      'relations': sorted(doc['relations'], key=lambda r: r['id'])}
              for side, doc in (('before', before_doc), ('after', after_doc))}
    report.update(changeSetRef=change_set['id'], ruleSetRef=attrs['impactRuleSetRef'],
                  target=change_set['to'], evaluatedAt=evaluated_at, changedAt=change_set['changedAt'])
    report['baselineRecordIds'] = sorted(n['id'] for n in before_doc['nodes'] if n['kind'] in HISTORY_KINDS)
    report['basisDigest'] = digest({'before': normalized_document(before_doc),
                                   'afterDesign': _design_projection(after_doc, candidate_id),
                                   'changeDigest': change_digest(change_set), 'ruleDigest': rule_digest(rules),
                                   'coveragePolicy': coverage_policy, 'analyzerVersion': ANALYZER_VERSION,
                                   'resolverVersion': RESOLVER_VERSION})
    report['inputDigests'] = {'before': digest(normalized_document(before_doc)),
                              'after': digest(normalized_document(after_doc)),
                              'changeSet': change_digest(change_set), 'rules': rule_digest(rules)}
    report['violations'] = _history_errors(graphs['before'], graphs['after'])
    if not change_set['coverage']['complete']:
        report['unresolved'].append('change-inventory-incomplete')
    roots = {'before': baseline_artifact_root if baseline_artifact_root is not None else artifact_root,
             'after': artifact_root}
    declared = {'before': set(), 'after': set()}
    seeds = []
    unaffected = []
    resolution_cache = {}

    def resolve(side, element_id):
        key = (side, element_id)
        if key not in resolution_cache:
            graph = graphs[side]
            artifact_id = next(r['target'] for r in graph['relations']
                               if r['kind'] == 'definedIn' and r['source'] == element_id)
            resolution_cache[key] = {'snapshot': side, **resolve_external_element(
                graph['nodes'][artifact_id], graph['nodes'][element_id], roots[side])}
        return resolution_cache[key]

    # Verify pinned dependencies even when an input claims that nothing changed.
    for side, graph in graphs.items():
        referenced = {r['target'] for r in graph['relations']
                      if r['kind'] in ('appliesTo', 'dependsOnExternal')
                      and graph['nodes'][r['source']]['status'] != 'retired'}
        for element_id in sorted(referenced):
            resolution = resolve(side, element_id)
            if resolution['status'] != 'resolved':
                report['unresolved'].append('dependency-unresolved: ' + side + '/' + element_id + ': ' + resolution['reason'])
    for change in sorted(change_set['changes'], key=lambda c: c['id']):
        origin = {'id': change['id'], 'changeType': change['changeType'], 'state': 'impacted'}
        certainty = 'impacted' if change['classification'] == 'confirmed' else 'potentially-impacted'
        if change['classification'] == 'unknown' or change['changeType'] == 'unknown':
            report['unresolved'].append(change['id'] + ': unknown-change-classification')
            certainty = 'potentially-impacted'
        endpoints = []
        for side, key in (('before', 'beforeElementId'), ('after', 'afterElementId')):
            if key not in change:
                continue
            element_id = change[key]
            declared[side].add(element_id)
            graph = graphs[side]
            element = graph['nodes'].get(element_id)
            if not element or element['kind'] != 'ExternalElement':
                report['unresolved'].append(change['id'] + ': unmapped-element: ' + side + '/' + element_id)
                continue
            resolution = resolve(side, element_id)
            if resolution['status'] != 'resolved':
                report['unresolved'].append(change['id'] + ': ' + side + '/' + element_id + ': ' + resolution['reason'])
                certainty = 'potentially-impacted'
            if not any(r['target'] == element_id and r['kind'] in ('appliesTo', 'dependsOnExternal')
                       for r in graph['relations']):
                report['unresolved'].append(change['id'] + ': external-dependency-mapping-missing: ' + side)
            endpoints.append((side, element_id))
        review = change.get('nonImpactReview')
        if review:
            scope = set(review['scope'])
            direct = {r['source'] for side, eid in endpoints for r in graphs[side]['relations']
                      if r['target'] == eid and r['kind'] in ('appliesTo', 'dependsOnExternal')}
            if (change['changeType'] == 'documentation' and change['classification'] == 'confirmed'
                    and endpoints and certainty == 'impacted' and direct and direct <= scope):
                origin['state'] = 'unaffected-verified'
                unaffected.extend((side, eid, change['id']) for side, eid in endpoints)
                report['origins'].append(origin)
                continue
            report['unresolved'].append(change['id'] + ': nonimpact-review-insufficient')
        origin['state'] = certainty
        report['origins'].append(origin)
        seeds.extend((side, eid, change['id'], change['changeType'], certainty) for side, eid in endpoints)
    # A declaration cannot silently omit an external delta visible in the two IR snapshots.
    external = {}
    for side, graph in graphs.items():
        for node in graph['nodes'].values():
            if node['kind'] == 'ExternalElement':
                key = node['attributes']['logicalId']
                if (side, key) in external:
                    report['unresolved'].append('ambiguous-logical-identity: ' + side + '/' + key)
                external[(side, key)] = node
    for logical_id in sorted({key for _, key in external}):
        old, new = external.get(('before', logical_id)), external.get(('after', logical_id))
        def external_basis(side, node):
            if node is None:
                return None
            artifact_id = next(r['target'] for r in graphs[side]['relations']
                               if r['kind'] == 'definedIn' and r['source'] == node['id'])
            return {'element': node, 'artifact': graphs[side]['nodes'][artifact_id]}
        if external_basis('before', old) != external_basis('after', new):
            if ((old and old['id'] not in declared['before']) or (new and new['id'] not in declared['after'])):
                report['unresolved'].append('undeclared-external-change: ' + logical_id)
    # Detect internal design-node and dependency-edge deltas independently of change labels.
    internal_ids = {node_id for graph in graphs.values() for node_id, node in graph['nodes'].items()
                    if node['kind'] in DESIGN_KINDS - {'ExternalElement', 'ExternalArtifact', 'ReleasePolicy'}}
    for node_id in sorted(internal_ids):
        old, new = graphs['before']['nodes'].get(node_id), graphs['after']['nodes'].get(node_id)
        if old and new and old['kind'] != new['kind']:
            report['unresolved'].append('identity-kind-changed: ' + node_id)
        if old != new:
            seeds.extend((side, node_id, 'IR:' + node_id, 'security-control', 'impacted')
                         for side in graphs if node_id in graphs[side]['nodes'])
    relation_kinds = {'protects', 'addresses', 'mitigates', 'enforcedAt', 'evaluates',
                      'justifies', 'realizes', 'appliesTo', 'dependsOnExternal'}
    old_rel = {r['id']: r for r in graphs['before']['relations'] if r['kind'] in relation_kinds}
    new_rel = {r['id']: r for r in graphs['after']['relations'] if r['kind'] in relation_kinds}
    for rid in sorted(set(old_rel) | set(new_rel)):
        if old_rel.get(rid) == new_rel.get(rid):
            continue
        # External version rebinding is already represented by the declared change.
        if ((old_rel.get(rid, {}).get('target') in declared['before'])
                or (new_rel.get(rid, {}).get('target') in declared['after'])):
            continue
        for side, mapping in (('before', old_rel), ('after', new_rel)):
            if rid in mapping:
                seeds.append((side, mapping[rid]['source'], 'IR-REL:' + rid, 'security-control', 'impacted'))
    queue = deque((side, node_id, origin, change_type, state, [])
                  for side, node_id, origin, change_type, state in sorted(set(seeds)))
    visited, rows = set(), {}

    def record(side, node_id, origin, state, path):
        node = graphs[side]['nodes'][node_id]
        row = rows.setdefault(node_id, {'targetRef': node_id, 'kind': node['kind'],
                                       'state': state, 'hasUncertainty': False, 'paths': []})
        if state == 'potentially-impacted':
            row['hasUncertainty'] = True
        if state == 'impacted':
            row['state'] = 'impacted'
        item = {'origin': origin, 'snapshot': side, 'state': state, 'steps': path}
        if item not in row['paths']:
            row['paths'].append(item)

    while queue:
        side, node_id, origin, change_type, state, path = queue.popleft()
        key = (side, node_id, origin, state)
        if key in visited:
            continue
        if len(visited) >= rules['maxStates']:
            report['unresolved'].append('impact-exploration-limit')
            break
        visited.add(key)
        record(side, node_id, origin, state, path)
        graph = graphs[side]
        node = graph['nodes'][node_id]
        applicable = [r for r in rules['rules'] if node['kind'] in r['sourceKinds']
                      and ('*' in r['changeTypes'] or change_type in r['changeTypes'])]
        if node['kind'] == 'ExternalElement' and not any(r['steps'][0]['relation'] in (
                'appliesTo', 'dependsOnExternal') for r in applicable):
            report['unresolved'].append(origin + ': external-impact-rule-missing')
        for rule in sorted(applicable, key=lambda r: r['id']):
            if rule['when'] == 'never':
                continue
            for target, steps in _walk_rule(node_id, rule, graph):
                if graph['nodes'][target]['kind'] not in rule['targetKinds']:
                    continue
                edge_uncertain = any(next(r for r in graph['relations'] if r['id'] == step['relationId'])
                                     .get('attributes', {}).get('certainty') == 'potential' for step in steps)
                next_state = ('potentially-impacted' if state == 'potentially-impacted'
                              or rule['when'] == 'unknown' or edge_uncertain else 'impacted')
                next_path = path + [{**step, 'ruleId': rule['id']} for step in steps]
                if rule['propagate']:
                    queue.append((side, target, origin, change_type, next_state, next_path))
                else:
                    record(side, target, origin, next_state, next_path)
    for side, node_id, origin in unaffected:
        if node_id not in rows:
            record(side, node_id, origin, 'unaffected-verified', [])
    report['affected'] = sorted(rows.values(), key=lambda row: row['targetRef'])
    report['exploredStates'] = len(visited)
    candidate_origins = {p['origin'] for row in report['affected']
                         if row['kind'] == 'ReleaseCandidate' and row['targetRef'] == candidate_id
                         for p in row['paths']}
    for origin in sorted({origin for _, _, origin, _, _ in seeds} - candidate_origins):
        report['unresolved'].append('impact-does-not-reach-candidate: ' + origin)
    for row in report['affected']:
        row['paths'].sort(key=canonical)
    report['resolutions'] = [resolution_cache[key] for key in sorted(resolution_cache)]
    report['unresolved'] = sorted(set(report['unresolved']))
    report['check'] = ('fail' if report['violations'] else 'unknown' if report['unresolved']
                       else 'review' if any(r['state'] != 'unaffected-verified' for r in report['affected']) else 'pass')
    report['plan'] = _make_plan(report, graphs, candidate_id)
    return report


def evaluate_reassessment(report, doc, completions, assurance, *, gate_checks):
    """Validate scoped completion records against actual current C3 derivations.

    Historical evidence cannot be relabelled as a new observation. Receipts cannot
    close unresolved classification/mapping work; the analysis must resolve it.
    """
    result = {'check': report['check'], 'reasons': [], 'tasks': []}
    plan = report.get('plan')
    if plan is None:
        result['reasons'] = report['unresolved']
        return result
    nodes = {n['id']: n for n in doc['nodes']}
    links = defaultdict(list)
    for relation in doc['relations']:
        links[(relation['source'], relation['kind'])].append(relation['target'])
    records = {}
    if completions is not None:
        if (not _valid(COMPLETION_SCHEMA, completions)
                or any(completions.get(k) != expected for k, expected in (
                    ('planId', plan['id']), ('basisDigest', plan['basisDigest']),
                    ('targetRevision', plan['targetRevision'])))):
            result.update(check='fail', reasons=['completion-context-invalid-or-stale'])
            return result
        manual_ids = {t['id'] for t in plan['tasks'] if t['action'].startswith('review-')
                      or t['action'] == 'reassess-evidence-validity'}
        for receipt in completions['records']:
            if (receipt['taskId'] in records or receipt['taskId'] not in manual_ids
                    or any(r['id'] == receipt['id'] for r in records.values())):
                result.update(check='fail', reasons=['duplicate-or-unknown-completion-record'])
                return result
            records[receipt['taskId']] = receipt
    start, end = datetime.fromisoformat(report['changedAt']), datetime.fromisoformat(report['evaluatedAt'])
    outcomes, remaining = {}, {t['id']: t for t in plan['tasks']}
    while remaining:
        ready = sorted(tid for tid, task in remaining.items() if all(d in outcomes for d in task['dependsOn']))
        if not ready:
            result.update(check='unknown', reasons=['reassessment-plan-cycle'])
            return result
        for task_id in ready:
            task = remaining.pop(task_id)
            action, target = task['action'], task['targetRef']
            outcome = {**task, 'status': 'pending', 'reason': 'completion-missing', 'completedAt': None}
            dependencies = [outcomes[d] for d in task['dependsOn']]
            if any(d['status'] != 'complete' for d in dependencies):
                outcome['reason'] = 'predecessor-incomplete'
                outcomes[task_id] = outcome
                continue
            earliest = max([start] + [datetime.fromisoformat(d['completedAt']) for d in dependencies])
            receipt = records.get(task_id)
            if action.startswith('review-') or action == 'reassess-evidence-validity':
                if receipt:
                    completed_at = datetime.fromisoformat(receipt['completedAt'])
                    if receipt['targetRef'] != target or not earliest <= completed_at <= end:
                        outcome.update(status='invalid', reason='completion-target-or-clock-mismatch')
                    elif receipt['result'] == 'rejected':
                        outcome.update(status='rejected', reason='review-rejected')
                    elif action.startswith('review-'):
                        outcome.update(status='complete', reason='review-recorded', completedAt=receipt['completedAt'])
                    else:
                        evidence_ids = receipt.get('evidenceIds', [])
                        valid = bool(evidence_ids)
                        for eid in evidence_ids:
                            observation = nodes.get(eid, {})
                            ea = observation.get('attributes', {})
                            activities = links[(eid, 'generatedBy')]
                            old_attrs = nodes.get(target, {}).get('attributes', {})
                            if (eid in report['baselineRecordIds'] or observation.get('kind') != 'Evidence'
                                    or observation.get('status') != 'approved'
                                    or ea.get('artifactRef') == old_attrs.get('artifactRef')
                                    or ea.get('revision') != plan['targetRevision'] or not ea.get('observedAt')
                                    or not start <= datetime.fromisoformat(ea['observedAt']) <= completed_at
                                    or not activities or any(va in report['baselineRecordIds']
                                        or nodes[va]['status'] != 'approved'
                                        or nodes[va]['attributes'].get('executionStatus') != 'completed'
                                        for va in activities)
                                    or not any(key.endswith('/' + eid) for key in assurance['evidence'])):
                                valid = False
                        for obligation in task['obligations']:
                            claim, criterion = obligation['claimId'], obligation['criterionId']
                            covered = False
                            for eid in evidence_ids:
                                node = nodes.get(eid, {})
                                attrs = node.get('attributes', {})
                                derived = assurance['evidence'].get(claim + '/' + eid, {})
                                activities = links[(eid, 'generatedBy')]
                                criteria = {vc for va in activities for vc in links[(va, 'verifies')]}
                                validity_records = [n for n in doc['nodes'] if n['kind'] == 'EvidenceValidityAssessment'
                                                    and eid in links[(n['id'], 'assessesEvidence')]
                                                    and claim in links[(n['id'], 'forClaim')]
                                                    and n['attributes']['targetRevision'] == plan['targetRevision']]
                                validity_recorded = (len(validity_records) == 1 and validity_records[0]['status'] == 'approved'
                                                     and validity_records[0]['attributes']['status'] == 'applicable')
                                observed = attrs.get('observedAt')
                                if (eid != target and node.get('kind') == 'Evidence' and node['status'] == 'approved'
                                        and attrs.get('revision') == plan['targetRevision'] and observed
                                        and start <= datetime.fromisoformat(observed) <= completed_at
                                        and criterion in criteria and derived.get('status') == 'applicable' and validity_recorded
                                        and attrs.get('result') == 'pass'):
                                    covered = True
                            valid = valid and covered
                        if valid:
                            outcome.update(status='complete', reason='new-evidence-reassessed',
                                           completedAt=receipt['completedAt'], evidenceIds=evidence_ids)
                        else:
                            outcome.update(reason='replacement-evidence-not-applicable-or-unlinked')
            elif action == 'reassess-assurance':
                derived = assurance['claims'].get(target, {})
                assessments = [n for n in doc['nodes'] if n['kind'] == 'AssuranceAssessment'
                               and target in links[(n['id'], 'assessesClaim')]
                               and n['attributes']['targetRevision'] == plan['targetRevision']
                               and n['attributes'].get('designRevision') == doc['design']['revision']]
                if len(assessments) == 1:
                    assessment = assessments[0]
                    attrs = assessment['attributes']
                    if (assessment['id'] not in report['baselineRecordIds']
                            and derived.get('status') == 'supported' and attrs['conclusion'] == 'supported'
                            and assessment['status'] == 'approved' and attrs.get('reviewedBy')
                            and attrs.get('assuranceBasisDigest') == assurance_basis(doc, target, plan['candidateId'])
                            and earliest <= datetime.fromisoformat(attrs['assessedAt']) <= end):
                        outcome.update(status='complete', reason='current-assurance-recomputed',
                                       completedAt=attrs['assessedAt'], assessmentId=assessment['id'])
                    else:
                        outcome['reason'] = 'assurance-not-current-or-supported'
            elif action == 'rerun-release-gate':
                if all(value == 'pass' for value in gate_checks.values()):
                    outcome.update(status='complete', reason='candidate-checks-recomputed', completedAt=report['evaluatedAt'])
                else:
                    outcome['reason'] = 'candidate-checks-not-passing'
            elif action == 'investigate-change':
                outcome['reason'] = 'analysis-remains-unresolved'
            outcomes[task_id] = outcome
    result['tasks'] = [outcomes[key] for key in sorted(outcomes)]
    if report['violations'] or any(t['status'] in ('invalid', 'rejected') for t in outcomes.values()):
        result['check'] = 'fail'
    elif report['unresolved']:
        result['check'] = 'unknown'
    elif any(row['hasUncertainty'] for row in report['affected']):
        result['check'] = 'review'
        result['reasons'].append('potential-impact-requires-resolution')
    elif any(t['status'] != 'complete' for t in outcomes.values()):
        result['check'] = 'review'
    else:
        result['check'] = 'pass'
    result['reasons'].extend(report['violations'] + report['unresolved'])
    result['reasons'].extend(t['id'] + ': ' + t['reason'] for t in outcomes.values() if t['status'] != 'complete')
    return result
