#!/usr/bin/env python3
"""hallu-guard-testbed CLI.

Zero-dependency Python 3 command line for:
  * initializing an immutable baseline workspace
  * zero-trust SHA-256 / line-diff comparison against the baseline
  * multi-verifier quorum verification of AI reports
  * replay / poisoning detection on repeated inputs
  * rollback + freeze, and human-approved patches (approve-patch)
  * validating the hallucination taxonomy and case JSON files
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from hallu_guard import __version__, baseline, guard, taxonomy, verifier
from hallu_guard.replay_detector import ReplayDetector

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_ALERT = 2


def _dump(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True))


def _print_diff(diff: verifier.TreeDiff) -> None:
    print(f"reference: {diff.reference}")
    print(f"candidate: {diff.candidate}")
    print(f"unchanged: {diff.unchanged}  changes: {len(diff.changes)}")
    for change in diff.changes:
        print(
            f"  [{change.status}] {change.path} "
            f"(+{change.added}/-{change.removed})"
        )
        print(f"    ref_sha256: {change.reference_sha256}")
        print(f"    new_sha256: {change.candidate_sha256}")
        if change.diff_excerpt:
            for line in change.diff_excerpt.splitlines()[:20]:
                print(f"      {line}")


def _print_report(result: Dict[str, Any]) -> None:
    print(f"report_id: {result['report_id']}  model: {result.get('model')}")
    print(f"overall: {result['overall_status']}  quorum: {result['quorum']}")
    print(
        "claims: VERIFIED={VERIFIED} WARN={WARN} REVIEW={REVIEW} SUSPECTED={SUSPECTED}".format(
            **result["counts"]
        )
    )
    for claim in result["claims"]:
        print(
            f"  - {claim['claim_id']}: {claim['status']} "
            f"(fail={claim['fail_count']}, pass={claim['pass_count']}, "
            f"inconclusive={claim['inconclusive_count']})"
        )
        for vote in claim["votes"]:
            reasons = ",".join(vote["reasons"]) if vote["reasons"] else "-"
            print(f"      {vote['verifier']:<8} {vote['verdict']:<12} {reasons}")


def _print_cycle(cycle: Dict[str, Any]) -> None:
    print(f"status: {cycle['status']}  frozen: {cycle['frozen']}  "
          f"rollback_triggered: {cycle['rollback_triggered']}")
    print(f"anomalies recorded this cycle: {len(cycle['anomalies_recorded'])} "
          f"(in window: {cycle['anomalies_in_window']})")
    for item in cycle["anomalies_recorded"]:
        print(f"  - {item['kind']}")
    if cycle.get("report"):
        print(f"report overall: {cycle['report']['overall_status']}")
    for rep in cycle.get("replay", []):
        flag_types = ",".join(f["type"] for f in rep["flags"]) or "clean"
        print(f"replay input: {flag_types}")


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> int:
    summary = baseline.init_workspace(args.workspace, args.source, force=args.force)
    if args.json:
        _dump(summary)
    else:
        print(f"initialized workspace: {summary['workspace']}")
        print(f"immutable files: {summary['immutable_files']}  frozen: {summary['frozen']}")
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    summary = baseline.status(args.workspace)
    if args.json:
        _dump(summary)
    else:
        print(f"workspace: {summary['workspace']}")
        print(f"frozen: {summary['frozen']}  reason: {summary['freeze_reason']}")
        print(f"rollback_count: {summary['rollback_count']}")
        print(f"immutable_ok: {summary['immutable_ok']} "
              f"(files: {summary['immutable_files']}, issues: {len(summary['immutable_issues'])})")
        print(f"working_matches_last_good: {summary['working_matches_last_good']}")
        print(f"working_diff_vs_baseline: {summary['working_diff_vs_baseline']}")
        print(f"pending_patches: {summary['pending_patches']}")
        print(f"anomalies_in_window: {summary['anomalies_in_window']}")
    return EXIT_OK


def cmd_diff(args: argparse.Namespace) -> int:
    ws = Path(args.workspace)
    baseline.load_state(ws)
    candidate = Path(args.candidate) if args.candidate else None
    if candidate is not None and not candidate.is_dir():
        raise baseline.GuardError(f"candidate directory not found: {candidate}")
    if args.against == "last-good":
        candidate_dir = candidate if candidate is not None else ws / baseline.WORKING_REL
        diff = verifier.compare_trees(candidate_dir, ws / baseline.LAST_GOOD_REL)
    else:
        diff = baseline.compare_to_baseline(ws, candidate)
    if args.json:
        _dump(diff.to_dict())
    else:
        _print_diff(diff)
    return EXIT_OK if diff.is_clean else EXIT_ALERT


def cmd_verify_report(args: argparse.Namespace) -> int:
    result = guard.verify_report_file(args.workspace, args.report, quorum=args.quorum)
    if args.record:
        for claim in result["claims"]:
            entry = {
                "report_id": result["report_id"],
                "claim_id": claim["claim_id"],
                "failing_verifiers": claim["failing_verifiers"],
            }
            if claim["status"] == verifier.STATUS_SUSPECTED:
                baseline.record_anomaly(args.workspace, "hallucination_suspected", entry)
            elif claim["status"] == verifier.STATUS_WARN:
                baseline.record_anomaly(args.workspace, "hallucination_warn", entry)
    if args.json:
        _dump(result)
    else:
        _print_report(result)
    return EXIT_ALERT if result["overall_status"] == verifier.STATUS_SUSPECTED else EXIT_OK


def _read_text_arg(args: argparse.Namespace) -> str:
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise baseline.GuardError(f"input file not found: {path}")
        return path.read_text(encoding="utf-8")
    if args.text is None:
        raise baseline.GuardError("provide --text or --file")
    return args.text


def cmd_replay_check(args: argparse.Namespace) -> int:
    baseline.load_state(args.workspace)
    text = _read_text_arg(args)
    detector = ReplayDetector(Path(args.workspace) / baseline.LEDGER_REL)
    report = detector.observe(text, source=args.source)
    if report["flagged"] and args.record:
        baseline.record_anomaly(
            args.workspace,
            "replay_detected",
            {"text_sha256": report["text_sha256"], "flags": report["flags"]},
        )
    if args.json:
        _dump(report)
    else:
        print(f"flagged: {report['flagged']}  exact: {report['exact_count']}  "
              f"near: {report['near_count']}  burst: {report['burst_count']}")
        for flag in report["flags"]:
            print(f"  - {flag['type']} count={flag['count']} threshold={flag['threshold']}")
    return EXIT_ALERT if report["flagged"] else EXIT_OK


def cmd_propose_patch(args: argparse.Namespace) -> int:
    meta = baseline.propose_patch(
        args.workspace, args.source, args.id, reason=args.reason or ""
    )
    if args.json:
        _dump(meta)
    else:
        print(f"staged pending patch: {meta['id']}")
        print(f"  changed: {meta['changes']['changed']}")
        print(f"  added:   {meta['changes']['added']}")
        print(f"  removed: {meta['changes']['removed']}")
    return EXIT_OK


def cmd_apply_patch(args: argparse.Namespace) -> int:
    record = baseline.apply_patch(args.workspace, args.id)
    if args.json:
        _dump(record)
    else:
        print(f"applied patch: {record['id']} at {record['applied_at']} ({record['mode']})")
    return EXIT_OK


def cmd_approve_patch(args: argparse.Namespace) -> int:
    record = baseline.approve_patch(
        args.workspace,
        args.approver,
        patch_id=args.id,
        note=args.note or "",
    )
    if args.json:
        _dump(record)
    else:
        if record["type"] == "patch":
            print(f"human-approved patch applied: {record['id']} by {record['approved_by']}")
        else:
            print(f"workspace unfrozen by human approval: {record['approved_by']}")
    return EXIT_OK


def cmd_rollback(args: argparse.Namespace) -> int:
    state = baseline.rollback(
        args.workspace, reason=args.reason or "manual rollback"
    )
    if args.json:
        _dump(
            {
                "frozen": state["frozen"],
                "frozen_at": state["frozen_at"],
                "freeze_reason": state["freeze_reason"],
                "rollback_count": state["rollback_count"],
            }
        )
    else:
        print(f"rolled back to immutable baseline and froze: {state['freeze_reason']}")
    return EXIT_OK


def cmd_guard(args: argparse.Namespace) -> int:
    inputs: List[str] = list(args.input or [])
    for file_name in args.input_file or []:
        path = Path(file_name)
        if not path.is_file():
            raise baseline.GuardError(f"input file not found: {path}")
        inputs.append(path.read_text(encoding="utf-8"))
    cycle = guard.run_guard_cycle(
        args.workspace,
        report_path=args.report,
        candidate_dir=args.candidate,
        inputs=inputs or None,
        quorum=args.quorum,
    )
    if args.json:
        _dump(cycle)
    else:
        _print_cycle(cycle)
    return EXIT_ALERT if cycle["status"] != "CLEAN" else EXIT_OK


def cmd_taxonomy_validate(args: argparse.Namespace) -> int:
    tax = taxonomy.load_taxonomy(args.taxonomy)
    errors = taxonomy.validate_taxonomy(tax)
    case_errors: List[str] = []
    if args.case:
        case_path = Path(args.case)
        if not case_path.is_file():
            raise baseline.GuardError(f"case file not found: {case_path}")
        try:
            case = json.loads(case_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise baseline.GuardError(f"case file is not valid JSON: {exc}") from exc
        case_errors = taxonomy.validate_case(case, tax)

    result = {
        "taxonomy": str(args.taxonomy) if args.taxonomy else str(taxonomy.DEFAULT_TAXONOMY_PATH),
        "valid": not errors and not case_errors,
        "stats": taxonomy.taxonomy_stats(tax) if not errors else {},
        "errors": errors,
        "case_valid": (not case_errors) if args.case else None,
        "case_errors": case_errors,
    }
    if args.json:
        _dump(result)
    else:
        if not errors:
            stats = result["stats"]
            print(
                f"taxonomy valid: categories={stats['categories']} "
                f"subcategories={stats['subcategories']} examples={stats['examples']}"
            )
        for error in errors:
            print(f"  taxonomy error: {error}")
        if args.case:
            if not case_errors:
                print("case valid")
            for error in case_errors:
                print(f"  case error: {error}")
    return EXIT_OK if result["valid"] else EXIT_ERROR


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hallu_guard.py",
        description=(
            "hallu-guard-testbed: isolated testbed defense layer for tamper, "
            "hallucination and replay/poisoning detection with human-approved rollback."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="initialize an immutable baseline workspace")
    p.add_argument("--workspace", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--force", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("status", help="show workspace status")
    p.add_argument("--workspace", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("diff", help="SHA-256 + line diff against baseline or last-good")
    p.add_argument("--workspace", required=True)
    p.add_argument("--candidate")
    p.add_argument("--against", choices=["baseline", "last-good"], default="baseline")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("verify-report", help="verify an AI report JSON with verifier quorum")
    p.add_argument("--workspace", required=True)
    p.add_argument("--report", required=True)
    p.add_argument("--quorum", type=int, default=2)
    p.add_argument("--record", action="store_true", help="record anomalies in workspace state")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify_report)

    p = sub.add_parser("replay-check", help="record an input and check replay/poisoning flags")
    p.add_argument("--workspace", required=True)
    p.add_argument("--text")
    p.add_argument("--file")
    p.add_argument("--source", default="cli")
    p.add_argument("--record", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_replay_check)

    p = sub.add_parser("propose-patch", help="stage a candidate snapshot as a pending patch")
    p.add_argument("--workspace", required=True)
    p.add_argument("--from", dest="source", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--reason")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_propose_patch)

    p = sub.add_parser("apply-patch", help="apply a pending patch (blocked while frozen)")
    p.add_argument("--workspace", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_apply_patch)

    p = sub.add_parser("approve-patch", help="human approval: apply pending patch and unfreeze")
    p.add_argument("--workspace", required=True)
    p.add_argument("--approver", required=True)
    p.add_argument("--id")
    p.add_argument("--note")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_approve_patch)

    p = sub.add_parser("rollback", help="reset working to immutable baseline and freeze patches")
    p.add_argument("--workspace", required=True)
    p.add_argument("--reason")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_rollback)

    p = sub.add_parser("guard", help="run a full guard cycle")
    p.add_argument("--workspace", required=True)
    p.add_argument("--report")
    p.add_argument("--candidate")
    p.add_argument("--input", action="append", default=[])
    p.add_argument("--input-file", action="append", default=[])
    p.add_argument("--quorum", type=int, default=2)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_guard)

    p = sub.add_parser(
        "taxonomy-validate",
        help="validate the hallucination taxonomy JSON and optionally a case JSON",
    )
    p.add_argument("--taxonomy")
    p.add_argument("--case")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_taxonomy_validate)

    return parser


def run_cli(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        baseline.GuardError,
        taxonomy.TaxonomyError,
        FileNotFoundError,
        ValueError,
        KeyError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main(argv: Optional[List[str]] = None) -> None:
    sys.exit(run_cli(argv))


if __name__ == "__main__":
    main()
