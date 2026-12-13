"""C5 local, content-addressed OpenAPI resolution and candidate coverage.

The profile supports JSON and YAML, with same-document Path Item references.
Structural traces are not assurance evaluations or release authorization.
"""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote

from jsonschema import Draft202012Validator

from security_design_ir.resources import load_json_resource

POLICY_SCHEMA = load_json_resource('coverage-policy.schema.json')
RESOLVER_VERSION = 'openapi-local@0.3.0-dev.20261130'
METHODS = frozenset(('get', 'put', 'post', 'delete', 'patch', 'head', 'options', 'trace'))
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON member: {key}')
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f'non-JSON constant: {value}')


class _UnsupportedReference(Exception):
    pass


class _InvalidReference(ValueError):
    pass


def _pointer_tokens(pointer):
    if (pointer and not pointer.startswith('/')) or re.search(r'~(?![01])', pointer):
        raise ValueError('invalid JSON Pointer')
    return [token.replace('~1', '/').replace('~0', '~') for token in pointer.split('/')[1:]]


def _pointer_value(value, tokens):
    for token in tokens:
        if isinstance(value, dict):
            value = value[token]
        elif isinstance(value, list) and re.fullmatch(r'0|[1-9][0-9]*', token):
            value = value[int(token)]
        else:
            raise KeyError(token)
    return value


def _contains_ref(value, resolved_refs):
    if isinstance(value, dict):
        return (('$ref' in value and id(value) not in resolved_refs)
                or any(_contains_ref(v, resolved_refs) for v in value.values()))
    if isinstance(value, list):
        return any(_contains_ref(v, resolved_refs) for v in value)
    return False


def _path_item_target(spec, reference):
    if not isinstance(reference, str) or not reference:
        raise _InvalidReference('invalid-path-item-reference')
    if not reference.startswith('#'):
        raise _UnsupportedReference
    fragment = reference[1:]
    if not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*", fragment):
        raise _InvalidReference('invalid-path-item-reference')
    try:
        pointer = unquote(fragment, errors='strict')
        if pointer and not pointer.startswith('/'):
            raise _UnsupportedReference  # named anchor
        tokens = _pointer_tokens(pointer)
    except ValueError as exc:
        raise _InvalidReference('invalid-path-item-reference') from exc
    if not tokens:
        raise _InvalidReference('invalid-path-item-reference')
    is_path = len(tokens) == 2 and tokens[0] == 'paths' and tokens[1].startswith('/')
    is_component = (spec['openapi'].startswith('3.1.') and len(tokens) == 3
                    and tokens[:2] == ['components', 'pathItems'])
    if not (is_path or is_component):
        raise _UnsupportedReference
    try:
        registry = spec['paths'] if is_path else spec['components']['pathItems']
        if not isinstance(registry, dict):
            raise _InvalidReference('invalid-path-item-reference-target')
        target = registry[tokens[-1]]
    except KeyError as exc:
        raise _InvalidReference('path-item-reference-not-found') from exc
    except TypeError as exc:
        raise _InvalidReference('invalid-path-item-reference-target') from exc
    if not isinstance(target, dict):
        raise _InvalidReference('invalid-path-item-reference-target')
    return target


def _path_items(spec):
    paths = spec.get('paths')
    if not isinstance(paths, dict):
        raise ValueError('paths must be an object')
    resolved_refs = {}
    resolved_paths = {}
    for path, item in paths.items():
        if path.startswith('x-'):
            continue
        if not path.startswith('/') or not isinstance(item, dict):
            raise ValueError('invalid path item')
        chain = set()
        while '$ref' in item:
            item_id = id(item)
            if item_id in resolved_refs:
                item = resolved_refs[item_id]
                break
            if item_id in chain:
                raise _InvalidReference('path-item-reference-cycle')
            if len(item) != 1:
                raise _UnsupportedReference
            chain.add(item_id)
            item = _path_item_target(spec, item['$ref'])
        resolved_refs.update(dict.fromkeys(chain, item))
        resolved_paths[path] = item
    if _contains_ref(spec, resolved_refs):
        raise _UnsupportedReference
    return resolved_paths


def _operations(spec):
    """Validate operation-bearing shapes, not the complete OpenAPI specification."""
    if not isinstance(spec, dict):
        raise ValueError('document must be an object')
    info = spec.get('info')
    if (not isinstance(info, dict)
            or any(not isinstance(info.get(k), str) or not info[k] for k in ('title', 'version'))):
        raise ValueError('info.title and info.version are required strings')
    operations = []
    for path, item in _path_items(spec).items():
        for method, operation in item.items():
            if method not in METHODS:
                if method not in ('summary', 'description', 'servers', 'parameters') and not method.startswith('x-'):
                    raise ValueError('unknown path item field')
                continue
            if not isinstance(operation, dict):
                raise ValueError('operation must be an object')
            operation_id = operation.get('operationId')
            if 'operationId' in operation and (not isinstance(operation_id, str) or not operation_id):
                raise ValueError('operationId must be a nonempty string')
            responses = operation.get('responses')
            if not isinstance(responses, dict) or not responses:
                raise ValueError('responses must be a nonempty object')
            if not any(not key.startswith('x-') for key in responses):
                raise ValueError('responses must contain a response, not just extensions')
            for code, response in responses.items():
                if code.startswith('x-'):
                    continue
                if (not re.fullmatch(r'default|[1-5](?:[0-9]{2}|XX)', code)
                        or not isinstance(response, dict) or not isinstance(response.get('description'), str)):
                    raise ValueError('invalid response')
            operations.append((path, method, operation))
    return operations


def resolve_external_element(artifact, element, artifact_root):
    """Resolve schema-validated ExternalArtifact/Element nodes without mutating them."""
    attrs = artifact['attributes']
    locator = element['attributes']['locator']
    result = {
        'elementId': element['id'], 'artifactId': artifact['id'],
        'resolverVersion': RESOLVER_VERSION,
        'expected': {'revision': attrs['revision'], 'contentDigest': attrs['contentDigest'],
                     'locator': dict(locator)},
        'observed': {},
    }

    def finish(status, reason):
        return {**result, 'status': status, 'reason': reason}

    if artifact['status'] == 'retired' or element['status'] == 'retired':
        return finish('invalid', 'retired-external-reference')
    if artifact_root is None:
        return finish('unavailable', 'artifact-root-required')
    uri = attrs['uri']
    if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', uri) or Path(uri).is_absolute():
        return finish('unavailable', 'artifact-source-not-allowed')
    try:
        root = Path(artifact_root).resolve(strict=True)
        source = (root / uri).resolve(strict=True)
        if not root.is_dir() or not source.is_relative_to(root) or not source.is_file():
            return finish('unavailable', 'artifact-source-not-allowed')
        with source.open('rb') as stream:
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    except (OSError, ValueError, RuntimeError):
        return finish('unavailable', 'artifact-unavailable')
    if len(raw) > MAX_ARTIFACT_BYTES:
        return finish('unsupported', 'artifact-size-limit')
    digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
    result['observed']['contentDigest'] = digest
    if attrs['contentDigest'] != digest:
        return finish('revision-mismatch', 'artifact-digest-mismatch')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', attrs['revision']):
        return finish('unsupported', 'unsupported-revision-scheme')
    if attrs['revision'] != digest:
        return finish('revision-mismatch', 'artifact-revision-mismatch')
    result['observed']['revision'] = digest
    suffix = source.suffix.lower()
    is_openapi = attrs['artifactType'] == 'openapi'
    if suffix != '.json' and not (is_openapi and suffix in ('.yaml', '.yml')):
        return finish('unsupported', 'unsupported-serialization')
    try:
        if suffix == '.json':
            spec = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        else:
            try:
                from security_design_ir.core.openapi_yaml import load_openapi_yaml
            except ModuleNotFoundError as exc:
                if exc.name != 'yaml':
                    raise
                return finish('unavailable', 'yaml-parser-unavailable')
            spec = load_openapi_yaml(raw)
        if element['attributes']['elementType'] == 'json-pointer':
            if attrs['artifactType'] != 'security-policy':
                return finish('unsupported', 'unsupported-artifact-type')
            pointer = locator['pointer']
            try:
                tokens = _pointer_tokens(pointer)
            except ValueError:
                return finish('invalid', 'invalid-json-pointer')
            try:
                value = _pointer_value(spec, tokens)
            except (KeyError, IndexError):
                return finish('not-found', 'element-not-found')
            result['observed']['elementDigest'] = 'sha256:' + hashlib.sha256(
                json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
            return finish('resolved', 'resolved')
        if not is_openapi:
            return finish('unsupported', 'unsupported-artifact-type')
        if not isinstance(spec, dict):
            return finish('invalid', 'invalid-document')
        version = spec.get('openapi')
        if not isinstance(version, str):
            return finish('invalid', 'invalid-document')
        if not re.fullmatch(r'3\.[01]\.\d+', version):
            return finish('unsupported', 'unsupported-openapi-version')
        operations = _operations(spec)
    except _UnsupportedReference:
        return finish('unsupported', 'unsupported-reference')
    except _InvalidReference as exc:
        return finish('invalid', str(exc))
    except (ValueError, UnicodeError, RecursionError):
        return finish('invalid', 'invalid-document')
    duplicates = sorted(k for k, count in Counter(op['operationId'] for _, _, op in operations
                                                  if 'operationId' in op).items() if count > 1)
    if duplicates:
        result['observed']['duplicateOperationIds'] = duplicates
        return finish('ambiguous', 'duplicate-operation-id')
    matched = [op for path, method, op in operations
               if path == locator['path'] and method == locator['method'].lower()]
    if not matched:
        return finish('not-found', 'element-not-found')
    operation_id = matched[0].get('operationId')
    result['observed']['locator'] = {'path': locator['path'], 'method': locator['method'],
                                     'operationId': operation_id}
    if 'operationId' in locator and locator['operationId'] != operation_id:
        return finish('invalid', 'locator-mismatch')
    return finish('resolved', 'resolved')


def resolve_operation(artifact, element, artifact_root):
    result = resolve_external_element(artifact, element, artifact_root)
    if element['attributes']['elementType'] != 'api-operation':
        result.update(status='unsupported', reason='coverage-requires-api-operation')
    return result


def _trace_claim(nodes, relations, candidate_id, element_id, requirement_id, claim_id):
    """Return coherent typed trace subgraphs, including the direct-requirement VC branch."""
    incoming = defaultdict(list)
    for relation in sorted(relations, key=lambda r: r['id']):
        if nodes[relation['source']]['status'] != 'retired' and nodes[relation['target']]['status'] != 'retired':
            incoming[(relation['target'], relation['kind'])].append(relation)

    def edges(target, kind):
        return incoming[(target, kind)]

    def link(source, kind, target):
        return [r for r in edges(target, kind) if r['source'] == source]

    applies = link(requirement_id, 'appliesTo', element_id)
    claims_for = link(claim_id, 'claimsFor', requirement_id)
    required = link(candidate_id, 'requiresClaim', claim_id)
    if not applies or not claims_for or not required:
        return []
    traces = []
    for addresses in edges(requirement_id, 'addresses'):
        control = addresses['source']
        criteria = edges(control, 'evaluates') + edges(requirement_id, 'evaluates')
        for evaluates in criteria:
            criterion = evaluates['source']
            for verifies in edges(criterion, 'verifies'):
                activity = verifies['source']
                for generated in edges(activity, 'generatedBy'):
                    evidence = generated['source']
                    for premise in edges(evidence, 'hasPremise'):
                        argument = premise['source']
                        adopted = link(claim_id, 'supportedByArgument', argument)
                        if not adopted:
                            continue
                        relations_used = (applies[:1] + [addresses, evaluates, verifies, generated, premise]
                                          + adopted[:1] + claims_for[:1] + required[:1])
                        traces.append({
                            'nodes': {'element': element_id, 'requirement': requirement_id,
                                      'control': control, 'criterion': criterion, 'activity': activity,
                                      'evidence': evidence, 'argument': argument,
                                      'claim': claim_id, 'candidate': candidate_id},
                            'relationIds': [r['id'] for r in relations_used],
                        })
    return traces


def audit_external_traceability(doc, candidate_id, *, coverage_policy=None, artifact_root=None):
    """Check a version-pinned external coverage policy for one candidate.

    Missing policy/source is unknown; a confirmed missing required trace is fail.
    This result is a mandatory extra Gate check for 0.3.0-dev documents.
    """
    from security_design_ir.core.engine import validate_graph

    report = {'candidateId': candidate_id, 'resolverVersion': RESOLVER_VERSION,
              'check': 'unknown', 'reasons': [], 'resolutions': [], 'rows': []}

    def stop(reason):
        report['reasons'].append(reason)
        return report

    if not isinstance(doc, dict) or doc.get('schemaVersion') != '0.3.0-dev':
        return stop('external-trace-requires-v03')
    problems = [p for p in validate_graph(doc) if p.severity == 'error']
    if problems:
        return stop('external-trace-graph-invalid')
    nodes = {node['id']: node for node in doc['nodes']}
    candidate = nodes.get(candidate_id)
    if not candidate or candidate['kind'] != 'ReleaseCandidate':
        return stop('external-trace-candidate-missing')
    if coverage_policy is None:
        return stop('coverage-policy-unresolved')
    if not Draft202012Validator(POLICY_SCHEMA).is_valid(coverage_policy):
        return stop('coverage-policy-invalid')
    report['policyRef'] = coverage_policy['id'] + '@' + coverage_policy['version']
    report['policyDigestSHA256'] = hashlib.sha256(
        json.dumps(coverage_policy, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    attrs = candidate['attributes']
    if attrs['coveragePolicyRef'] != report['policyRef']:
        return stop('coverage-policy-version-mismatch')
    scope = coverage_policy['scope']
    if (scope['candidateId'] != candidate_id
            or any(scope[k] != attrs[k] for k in ('subject', 'artifactRevision', 'designRevision', 'environmentRef'))
            or scope['designRevision'] != doc['design']['revision']):
        return stop('coverage-policy-scope-mismatch')
    requirements = coverage_policy['requirements']
    pairs = [(item['elementId'], item['requirementId']) for item in requirements]
    if len(set(pairs)) != len(pairs):
        return stop('coverage-policy-duplicate-pair')
    rank = {'pass': 0, 'unknown': 1, 'fail': 2}
    report['check'] = 'pass'
    resolved = {}
    for item in sorted(requirements, key=lambda i: (i['elementId'], i['requirementId'])):
        element_id, requirement_id = item['elementId'], item['requirementId']
        row = {'elementId': element_id, 'requirementId': requirement_id,
               'check': 'pass', 'reasons': [], 'traces': []}

        def mark(check, reason):
            if rank[check] > rank[row['check']]:
                row['check'] = check
            row['reasons'].append(reason)

        element = nodes.get(element_id)
        if not element or element['kind'] != 'ExternalElement':
            mark('fail', 'required-element-missing')
        else:
            if element_id not in resolved:
                artifact_id = next(r['target'] for r in doc['relations']
                                   if r['source'] == element_id and r['kind'] == 'definedIn')
                resolved[element_id] = resolve_operation(nodes[artifact_id], element, artifact_root)
            resolution = resolved[element_id]
            if resolution['status'] != 'resolved':
                mark('unknown' if resolution['status'] in ('unavailable', 'unsupported') else 'fail',
                     resolution['reason'])
        requirement = nodes.get(requirement_id)
        if not requirement or requirement['kind'] != 'SecurityRequirement' or requirement['status'] == 'retired':
            mark('fail', 'required-requirement-missing')
        for claim_id in sorted(item['claimIds']):
            claim = nodes.get(claim_id)
            traces = []
            if (element and element['kind'] == 'ExternalElement' and requirement
                    and requirement['kind'] == 'SecurityRequirement'
                    and claim and claim['kind'] == 'AssuranceClaim'):
                traces = _trace_claim(nodes, doc['relations'], candidate_id, element_id, requirement_id, claim_id)
            row['traces'].extend(traces)
            if not traces:
                mark('fail', f'required-trace-missing: {claim_id}')
        report['rows'].append(row)
        if rank[row['check']] > rank[report['check']]:
            report['check'] = row['check']
        report['reasons'].extend(f'{element_id}/{requirement_id}: {reason}' for reason in row['reasons'])
    report['resolutions'] = [resolved[key] for key in sorted(resolved)]
    return report
