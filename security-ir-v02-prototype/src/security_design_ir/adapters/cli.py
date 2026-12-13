"""Parse CLI inputs and write Security Design IR evaluation results."""
import argparse
import json
from pathlib import Path
from security_design_ir.core.engine import conformance_report, evaluate_release_candidate
from security_design_ir.core.external_traceability import audit_external_traceability
from security_design_ir.core.change_impact import analyze_changes


def load_optional(path):
    if path is None:
        return None
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except OSError:
        return None
    except (ValueError, UnicodeError):
        return {}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('command',choices=['validate','release-gate','trace','impact','ci-evidence'])
    parser.add_argument('document', nargs='?')
    parser.add_argument('--profile',choices=['draft','review','release','ci-pilot'],default='review')
    parser.add_argument('--catalogs')
    parser.add_argument('--evidence-registry', help='Independent evidence records for policies that require them')
    parser.add_argument('--output')
    parser.add_argument('--candidate', help='ReleaseCandidate ID for release-gate')
    parser.add_argument('--coverage-policy', help='Version-pinned C5 CoveragePolicy JSON')
    parser.add_argument('--artifact-root', help='Allowed local root for C5 artifacts (explicit, no network)')
    parser.add_argument('--baseline', help='Before-change IR snapshot for C6')
    parser.add_argument('--baseline-artifact-root', help='Before-change artifact root (defaults to --artifact-root)')
    parser.add_argument('--change-set', help='Revision-bound C6 ChangeSet JSON')
    parser.add_argument('--impact-rules', help='Versioned C6 rules (defaults to bundled rules)')
    parser.add_argument('--completions', help='Plan-bound reassessment completion records')
    parser.add_argument('--ci-manifest', help='Signed pilot observation JSON')
    parser.add_argument('--ci-bundle', help='GitHub Artifact Attestations Sigstore bundle')
    parser.add_argument('--ci-trust-policy', help='Independently supplied expected GitHub invocation JSON')
    parser.add_argument('--ci-trusted-root', help='Independently obtained Sigstore trust root')
    args=parser.parse_args()
    ci_import = args.command == 'ci-evidence'
    ci_gate = args.command == 'release-gate' and args.profile == 'ci-pilot'
    ci_inputs = (args.ci_manifest, args.ci_bundle, args.ci_trust_policy, args.ci_trusted_root)
    if not ci_import and not args.document:
        parser.error('document is required')
    if ci_import and args.document:
        parser.error('ci-evidence creates a pilot candidate and takes no document')
    if not ci_gate and (args.profile == 'ci-pilot' or (not ci_import and any(ci_inputs))):
        parser.error('pilot evidence requires ci-evidence or release-gate --profile ci-pilot')
    if ci_import:
        from security_design_ir.adapters.ci_evidence import prepare_candidate, verify_observation

        observation = verify_observation(*ci_inputs)
        report = observation.report()
        if observation.manifest is not None:
            report.update(prepare_candidate(observation))
        write_result(report, args.output)
        raise SystemExit(0 if observation.manifest is not None else {'fail': 1, 'unknown': 2}[observation.check])
    doc=json.loads(Path(args.document).read_text(encoding='utf-8'))
    catalogs=json.loads(Path(args.catalogs).read_text(encoding='utf-8')) if args.catalogs else None
    evidence_registry=json.loads(Path(args.evidence_registry).read_text(encoding='utf-8')) if args.evidence_registry else None
    coverage_policy = load_optional(args.coverage_policy)
    baseline = load_optional(args.baseline)
    change_set = load_optional(args.change_set)
    # An explicitly requested missing ruleset must not silently use the default.
    rules = load_optional(args.impact_rules) if args.impact_rules else None
    if args.impact_rules and rules is None:
        rules = {}
    completions = load_optional(args.completions)
    if args.completions and completions is None:
        completions = {}
    if args.command in ('release-gate', 'trace', 'impact'):
        if not args.candidate:
            parser.error('--candidate is required for release-gate, trace and impact')
    if args.command == 'impact':
        report = analyze_changes(baseline, doc, change_set, args.candidate, rules=rules,
                                 coverage_policy=coverage_policy, artifact_root=args.artifact_root,
                                 baseline_artifact_root=args.baseline_artifact_root)
        exit_code = {'pass': 0, 'fail': 1, 'review': 2, 'unknown': 2}[report['check']]
    elif args.command == 'trace':
        report = audit_external_traceability(doc, args.candidate, coverage_policy=coverage_policy,
                                            artifact_root=args.artifact_root)
        exit_code = {'pass': 0, 'fail': 1, 'unknown': 2}[report['check']]
    elif args.command == 'release-gate':
        report=evaluate_release_candidate(doc,args.candidate,catalogs=catalogs,
                                          evidence_registry=evidence_registry,
                                          coverage_policy=coverage_policy, artifact_root=args.artifact_root,
                                          baseline_doc=baseline, change_set=change_set, impact_rules=rules,
                                          completions=completions,
                                          baseline_artifact_root=args.baseline_artifact_root)
        if ci_gate:
            from security_design_ir.adapters.ci_evidence import apply_ci_check, verify_observation

            report = apply_ci_check(doc, args.candidate, report, verify_observation(*ci_inputs))
        exit_code={'ready':0,'blocked':1,'review-required':2,'unknown':2}[report['decision']]
    else:
        report=conformance_report(doc,args.profile,catalogs)
        exit_code={'structurally-conformant':0, 'non-conformant':1, 'indeterminate':2}[report['conclusion']]
    write_result(report, args.output)
    raise SystemExit(exit_code)


def write_result(report, output):
    payload=json.dumps(report,indent=2,ensure_ascii=False,sort_keys=True)+'\n'
    if output:
        Path(output).write_text(payload,encoding='utf-8')
    else:
        print(payload)
