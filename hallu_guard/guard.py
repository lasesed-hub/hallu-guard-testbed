"""Guard cycle orchestration: integrity, tamper diff, report quorum, replay check.

A single guard cycle collects anomalies from all independent layers, records
them in the workspace state, and when repeated anomalies cross the configured
threshold it rolls the working tree back to the immutable baseline and freezes
patches until a human runs ``approve-patch``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import baseline, verifier
from .replay_detector import ReplayDetector


def load_report_file(report_path: Any) -> Dict[str, Any]:
    path = Path(report_path)
    if not path.is_file():
        raise baseline.GuardError(f"report file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise baseline.GuardError(f"report file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise baseline.GuardError("report JSON must be an object")
    return data


def verify_report_file(
    workspace: Any,
    report_path: Any,
    *,
    quorum: int = 2,
) -> Dict[str, Any]:
    """Verify an AI report file against the immutable baseline (read-only)."""
    ws = Path(workspace)
    baseline.load_state(ws)  # ensure initialized
    report = load_report_file(report_path)
    manifest = verifier.load_manifest(ws / baseline.IMMUTABLE_REL)
    return verifier.verify_report(
        report,
        ws / baseline.IMMUTABLE_REL,
        manifest,
        quorum=quorum,
    )


def run_guard_cycle(
    workspace: Any,
    *,
    report_path: Optional[Any] = None,
    report: Optional[Dict[str, Any]] = None,
    candidate_dir: Optional[Any] = None,
    inputs: Optional[List[str]] = None,
    quorum: int = 2,
    now: Optional[float] = None,
    replay_detector: Optional[ReplayDetector] = None,
) -> Dict[str, Any]:
    """Run one full guard cycle and apply rollback/freeze if thresholds are met."""
    ws = Path(workspace)
    state = baseline.load_state(ws)
    ts = baseline.now_ts(now)
    immutable_root = ws / baseline.IMMUTABLE_REL

    cycle: Dict[str, Any] = {
        "ts": baseline.iso_ts(ts),
        "frozen_before": bool(state.get("frozen")),
        "anomalies_recorded": [],
        "immutable": None,
        "diff": None,
        "report": None,
        "replay": [],
        "anomalies_in_window": 0,
        "rollback_triggered": False,
        "frozen": bool(state.get("frozen")),
        "status": "CLEAN",
    }

    def _anomaly(kind: str, detail: Any) -> None:
        event = baseline.record_anomaly(ws, kind, detail, now=ts)
        cycle["anomalies_recorded"].append(
            {"kind": kind, "iso": event["iso"], "detail": detail}
        )

    def _tamper_detail(diff: verifier.TreeDiff) -> Dict[str, Any]:
        return {
            "changes": [
                {
                    "path": c.path,
                    "status": c.status,
                    "reference_sha256": c.reference_sha256,
                    "candidate_sha256": c.candidate_sha256,
                    "added": c.added,
                    "removed": c.removed,
                }
                for c in diff.changes
            ]
        }

    # 1) Immutable baseline integrity (hash vs pinned manifest digest)
    imm = baseline.verify_immutable(ws)
    cycle["immutable"] = {
        "ok": imm["ok"],
        "files_checked": imm["files_checked"],
        "issues": imm["issues"],
        "permission_warnings": imm["permission_warnings"],
    }
    if not imm["ok"]:
        _anomaly("immutable_tamper", {"issues": imm["issues"]})

    # 2) Working tree (and candidate dir, when given) vs last-good trusted snapshot
    candidate_path: Optional[Path] = None
    if candidate_dir is not None:
        candidate_path = Path(candidate_dir)
        if not candidate_path.is_dir():
            raise baseline.GuardError(f"candidate directory not found: {candidate_path}")
        diff = verifier.compare_trees(candidate_path, ws / baseline.LAST_GOOD_REL)
        cycle["diff"] = diff.to_dict()
        if not diff.is_clean:
            _anomaly("candidate_tamper", _tamper_detail(diff))
        # A candidate cycle must not hide tampering in working/: check working
        # against last-good too instead of trusting the candidate as a proxy.
        working_diff = baseline.compare_working_to_last_good(ws)
        cycle["working_diff"] = working_diff.to_dict()
        if not working_diff.is_clean:
            _anomaly("working_tamper", _tamper_detail(working_diff))
    else:
        diff = baseline.compare_working_to_last_good(ws)
        cycle["diff"] = diff.to_dict()
        if not diff.is_clean:
            _anomaly("working_tamper", _tamper_detail(diff))

    # 3) AI report verification with independent-verifier quorum
    report_data: Optional[Dict[str, Any]] = None
    if report is not None:
        report_data = report
    elif report_path is not None:
        report_data = load_report_file(report_path)
    if report_data is not None:
        manifest = verifier.load_manifest(immutable_root)
        try:
            result = verifier.verify_report(
                report_data, immutable_root, manifest, quorum=quorum
            )
        except ValueError as exc:
            raise baseline.GuardError(str(exc)) from exc
        cycle["report"] = result
        for claim in result["claims"]:
            entry = {
                "report_id": result["report_id"],
                "claim_id": claim["claim_id"],
                "failing_verifiers": claim["failing_verifiers"],
                "statement_preview": str(claim.get("statement", ""))[:160],
            }
            if claim["status"] == verifier.STATUS_SUSPECTED:
                _anomaly("hallucination_suspected", entry)
            elif claim["status"] == verifier.STATUS_WARN:
                _anomaly("hallucination_warn", entry)

    # 4) Replay / poisoning detection on submitted inputs
    if inputs:
        detector = replay_detector or ReplayDetector(ws / baseline.LEDGER_REL)
        for index, text in enumerate(inputs, start=1):
            try:
                rep = detector.observe(text, source=f"guard-input-{index}", now=ts)
            except ValueError as exc:
                raise baseline.GuardError(str(exc)) from exc
            cycle["replay"].append(rep)
            if rep["flagged"]:
                _anomaly(
                    "replay_detected",
                    {
                        "input_index": index,
                        "text_sha256": rep["text_sha256"],
                        "flags": rep["flags"],
                    },
                )

    # 5) Threshold decision: repeated anomalies -> rollback + freeze
    state = baseline.load_state(ws)
    count = baseline.count_anomalies_in_window(ws, now=ts, state=state)
    cycle["anomalies_in_window"] = count
    threshold = int(state.get("rollback_threshold", baseline.DEFAULT_ROLLBACK_THRESHOLD))

    if not state.get("frozen") and count >= threshold:
        baseline.rollback(
            ws,
            reason=f"{count} anomalies within the sliding window (threshold {threshold})",
            now=ts,
        )
        cycle["rollback_triggered"] = True
    elif not state.get("frozen") and not cycle["anomalies_recorded"]:
        # clean cycle: refresh the last-good snapshot from the verified source
        # only. In candidate mode that is the candidate directory, never the
        # working tree (which has just been verified as unchanged anyway).
        baseline.snapshot_last_good(ws, now=ts, source_dir=candidate_path)

    state = baseline.load_state(ws)
    cycle["frozen"] = bool(state.get("frozen"))
    if cycle["rollback_triggered"]:
        cycle["status"] = "ROLLED_BACK_FROZEN"
    elif cycle["frozen"]:
        cycle["status"] = "FROZEN"
    elif cycle["anomalies_recorded"]:
        cycle["status"] = "WARN"
    else:
        cycle["status"] = "CLEAN"
    return cycle
