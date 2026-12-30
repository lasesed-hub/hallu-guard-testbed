"""Immutable baseline, last-good snapshots, patch freeze and human approval.

Workspace layout::

    <workspace>/
      baseline/immutable/       pristine initial snapshot (read-only, never overwritten)
        manifest.json           SHA-256 of every immutable file (pinned in state)
      backups/last-good/        most recent trusted snapshot
        manifest.json
      working/                  active copy under test
      patches/pending/<id>/     proposed patch snapshots waiting to be applied
      patches/approved/<id>/    applied/approved patch archive
      state/guard_state.json    freeze flag, anomaly events, rollback counter
      state/replay_ledger.jsonl replay detector ledger

Rules enforced here:
* ``baseline/immutable`` is never written to after ``init`` (files are locked
  read-only and their hashes are verified against a pinned manifest digest).
* Any change to ``working/`` that does not match ``backups/last-good`` is
  tampering; repeated anomalies trigger ``rollback`` (reset to the immutable
  baseline) and ``freeze`` (patches cannot be applied).
* Only a named human running ``approve_patch`` can apply a patch or unfreeze.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import verifier

IMMUTABLE_REL = Path("baseline") / "immutable"
LAST_GOOD_REL = Path("backups") / "last-good"
WORKING_REL = Path("working")
PENDING_REL = Path("patches") / "pending"
APPROVED_REL = Path("patches") / "approved"
STATE_DIR_REL = Path("state")
STATE_REL = STATE_DIR_REL / "guard_state.json"
LEDGER_REL = STATE_DIR_REL / "replay_ledger.jsonl"
MANAGED_DIRS = ("baseline", "backups", "working", "patches", "state")
MANIFEST_NAME = "manifest.json"
PATCH_META_NAME = "patch.json"
PATCH_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

DEFAULT_ANOMALY_WINDOW_SECONDS = 3600
DEFAULT_ROLLBACK_THRESHOLD = 2


class GuardError(Exception):
    """Raised for invalid operations (frozen patch, bad patch, missing state)."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def now_ts(now: Optional[float] = None) -> float:
    return time.time() if now is None else float(now)


def iso_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ws(workspace: Any) -> Path:
    return Path(workspace)


def _make_writable_tree(root: Path) -> None:
    root = Path(root)
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
        for name in filenames:
            try:
                os.chmod(Path(dirpath) / name, 0o644)
            except OSError:
                pass


def _lock_immutable(root: Path) -> None:
    """Make the immutable tree read-only (best effort on non-POSIX systems)."""
    root = Path(root)
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            try:
                os.chmod(Path(dirpath) / name, 0o444)
            except OSError:
                pass
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        try:
            os.chmod(dirpath, 0o555)
        except OSError:
            pass


def _clear_dir(path: Path) -> None:
    path = Path(path)
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
        return
    for child in path.iterdir():
        if child.is_dir() and not child.is_symlink():
            _make_writable_tree(child)
            shutil.rmtree(child)
        else:
            try:
                child.unlink()
            except PermissionError:
                os.chmod(child, 0o644)
                child.unlink()


def _remove_managed_dirs(ws: Path) -> None:
    """Delete only the sub-directories hallu-guard owns.

    Unrelated files and folders that happen to live next to the workspace
    (for example when ``--workspace .`` is used inside a project) are left
    untouched by ``init --force``.
    """
    for name in MANAGED_DIRS:
        target = ws / name
        if target.is_symlink():
            target.unlink()
            continue
        if target.is_dir():
            _make_writable_tree(target)
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()


def _copy_tree_files(src_root: Path, dst_root: Path) -> None:
    """Copy all regular files (excluding root manifest.json) from src to dst.

    Symbolic links are refused here as well, independent of
    ``verifier.list_tree_files``, so no link target outside the tree is copied.
    """
    dst_root = Path(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    dst_resolved = dst_root.resolve()
    for rel, src_path in verifier.list_tree_files(src_root).items():
        if src_path.is_symlink():
            continue
        target = dst_root / rel
        target_resolved = target.resolve()
        try:
            target_resolved.relative_to(dst_resolved)
        except ValueError:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_path, target)


def _sync_from(src_root: Path, dst_root: Path) -> None:
    _clear_dir(dst_root)
    _copy_tree_files(src_root, dst_root)


def _build_manifest(root: Path, timestamp: float) -> Dict[str, Any]:
    files: Dict[str, Dict[str, Any]] = {}
    for rel, path in verifier.list_tree_files(root).items():
        files[rel] = {"sha256": verifier.sha256_file(path), "size": path.stat().st_size}
    return {
        "schema_version": 1,
        "algorithm": "sha256",
        "created_at": iso_ts(timestamp),
        "files": files,
    }


def _write_manifest(directory: Path, manifest: Dict[str, Any]) -> Path:
    target = Path(directory) / MANIFEST_NAME
    target.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return target


def _patch_digest(files: Dict[str, Dict[str, Any]]) -> str:
    canonical = json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return verifier.sha256_text(canonical)


# ---------------------------------------------------------------------------
# State persistence
# ---------------------------------------------------------------------------

def load_state(workspace: Any) -> Dict[str, Any]:
    ws = _ws(workspace)
    path = ws / STATE_REL
    if not path.is_file():
        raise GuardError(f"workspace is not initialized (missing {STATE_REL}): {ws}")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GuardError(f"guard state is corrupted: {exc}") from exc
    if not isinstance(state, dict):
        raise GuardError("guard state is malformed")
    return state


def _save_state(workspace: Any, state: Dict[str, Any]) -> None:
    ws = _ws(workspace)
    state_dir = ws / STATE_DIR_REL
    state_dir.mkdir(parents=True, exist_ok=True)
    target = state_dir / "guard_state.json"
    tmp = state_dir / "guard_state.json.tmp"
    tmp.write_text(
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, target)


# ---------------------------------------------------------------------------
# Init / integrity
# ---------------------------------------------------------------------------

def init_workspace(
    workspace: Any,
    source_dir: Any,
    *,
    now: Optional[float] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Initialize a workspace: lock an immutable baseline and working copies."""
    ws = _ws(workspace)
    src = Path(source_dir)
    if not src.is_dir():
        raise GuardError(f"source directory not found: {src}")
    if not verifier.list_tree_files(src):
        raise GuardError(f"source directory contains no files: {src}")

    initialized = (ws / IMMUTABLE_REL).exists() or (ws / STATE_REL).is_file()
    if initialized:
        if not force:
            raise GuardError(f"workspace already initialized: {ws} (use force=True to reset)")
        # Only reset the folders this tool manages; never delete the whole root.
        _remove_managed_dirs(ws)

    ts = now_ts(now)
    for rel_dir in (IMMUTABLE_REL, LAST_GOOD_REL, WORKING_REL, PENDING_REL, APPROVED_REL, STATE_DIR_REL):
        (ws / rel_dir).mkdir(parents=True, exist_ok=True)

    immutable = ws / IMMUTABLE_REL
    last_good = ws / LAST_GOOD_REL
    working = ws / WORKING_REL

    _copy_tree_files(src, immutable)
    immutable_manifest = _build_manifest(immutable, ts)
    manifest_path = _write_manifest(immutable, immutable_manifest)
    manifest_sha = verifier.sha256_file(manifest_path)
    _lock_immutable(immutable)

    _copy_tree_files(immutable, last_good)
    _write_manifest(last_good, _build_manifest(last_good, ts))

    _copy_tree_files(immutable, working)

    state: Dict[str, Any] = {
        "schema_version": 1,
        "initialized_at": iso_ts(ts),
        "initialized_ts": ts,
        "baseline_manifest_sha256": manifest_sha,
        "frozen": False,
        "frozen_at": None,
        "freeze_reason": None,
        "rollback_count": 0,
        "last_reset_index": 0,
        "last_clean_snapshot_at": iso_ts(ts),
        "anomaly_window_seconds": DEFAULT_ANOMALY_WINDOW_SECONDS,
        "rollback_threshold": DEFAULT_ROLLBACK_THRESHOLD,
        "anomaly_events": [],
        "approved_patches": [],
        "applied_patches": [],
        "baseline_summary": {
            "files": len(immutable_manifest["files"]),
            "manifest_sha256": manifest_sha,
        },
    }
    _save_state(ws, state)
    return status(ws, now=ts)


def verify_immutable(workspace: Any) -> Dict[str, Any]:
    """Verify the immutable baseline still matches its pinned manifest."""
    ws = _ws(workspace)
    root = ws / IMMUTABLE_REL
    issues: List[Dict[str, Any]] = []
    permission_warnings: List[str] = []

    manifest_path = root / MANIFEST_NAME
    if not manifest_path.is_file():
        return {
            "ok": False,
            "files_checked": 0,
            "issues": [{"type": "manifest_missing", "detail": str(MANIFEST_NAME)}],
            "permission_warnings": [],
        }
    try:
        manifest = verifier.load_manifest(root)
        manifest_sha = verifier.sha256_file(manifest_path)
    except (ValueError, OSError) as exc:
        return {
            "ok": False,
            "files_checked": 0,
            "issues": [{"type": "manifest_corrupt", "detail": str(exc)}],
            "permission_warnings": [],
        }

    # Cross-check the manifest file itself against the digest pinned at init.
    state_path = ws / STATE_REL
    if state_path.is_file():
        try:
            state = load_state(ws)
        except GuardError:
            state = {}
        pinned = state.get("baseline_manifest_sha256")
        if pinned and pinned != manifest_sha:
            issues.append(
                {
                    "type": "manifest_modified",
                    "detail": {"pinned_sha256": pinned, "actual_sha256": manifest_sha},
                }
            )

    manifest_files = manifest.get("files", {})
    actual_files = verifier.list_tree_files(root)
    files_checked = 0
    for rel, entry in sorted(manifest_files.items()):
        expected_sha = entry.get("sha256") if isinstance(entry, dict) else None
        actual_path = actual_files.get(rel)
        if actual_path is None:
            issues.append(
                {
                    "type": "missing_file",
                    "detail": {"path": rel, "expected_sha256": expected_sha},
                }
            )
            continue
        files_checked += 1
        actual_sha = verifier.sha256_file(actual_path)
        if actual_sha != expected_sha:
            issues.append(
                {
                    "type": "hash_mismatch",
                    "detail": {
                        "path": rel,
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                    },
                }
            )
        if os.name == "posix":
            mode = actual_path.stat().st_mode
            if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                permission_warnings.append(rel)

    for rel in sorted(set(actual_files) - set(manifest_files)):
        issues.append(
            {
                "type": "unexpected_file",
                "detail": {"path": rel, "actual_sha256": verifier.sha256_file(actual_files[rel])},
            }
        )

    return {
        "ok": not issues,
        "files_checked": files_checked,
        "issues": issues,
        "permission_warnings": permission_warnings,
    }


# ---------------------------------------------------------------------------
# Working-tree comparisons
# ---------------------------------------------------------------------------

def compare_working_to_last_good(workspace: Any) -> verifier.TreeDiff:
    ws = _ws(workspace)
    return verifier.compare_trees(ws / WORKING_REL, ws / LAST_GOOD_REL)


def compare_to_baseline(workspace: Any, candidate_dir: Optional[Any] = None) -> verifier.TreeDiff:
    ws = _ws(workspace)
    candidate = Path(candidate_dir) if candidate_dir is not None else ws / WORKING_REL
    return verifier.compare_trees(candidate, ws / IMMUTABLE_REL)


# ---------------------------------------------------------------------------
# Anomaly events
# ---------------------------------------------------------------------------

def record_anomaly(
    workspace: Any,
    kind: str,
    detail: Any = None,
    *,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    ws = _ws(workspace)
    ts = now_ts(now)
    state = load_state(ws)
    event = {"ts": ts, "iso": iso_ts(ts), "kind": kind, "detail": detail}
    state.setdefault("anomaly_events", []).append(event)
    _save_state(ws, state)
    return event


def count_anomalies_in_window(
    workspace: Any,
    *,
    now: Optional[float] = None,
    window_seconds: Optional[float] = None,
    state: Optional[Dict[str, Any]] = None,
) -> int:
    ws = _ws(workspace)
    st = state if state is not None else load_state(ws)
    ts = now_ts(now)
    window = float(
        window_seconds
        if window_seconds is not None
        else st.get("anomaly_window_seconds", DEFAULT_ANOMALY_WINDOW_SECONDS)
    )
    start = ts - window
    reset_index = int(st.get("last_reset_index", 0))
    events = st.get("anomaly_events", [])[reset_index:]
    return sum(1 for e in events if start <= float(e.get("ts", 0.0)) <= ts)


# ---------------------------------------------------------------------------
# Snapshots / rollback / freeze
# ---------------------------------------------------------------------------

def snapshot_last_good(
    workspace: Any,
    *,
    now: Optional[float] = None,
    source_dir: Optional[Any] = None,
) -> Dict[str, Any]:
    """Refresh ``backups/last-good`` from working (or source_dir) if not frozen."""
    ws = _ws(workspace)
    state = load_state(ws)
    if state.get("frozen"):
        raise GuardError("workspace is frozen: last-good snapshot is locked until approval")
    ts = now_ts(now)
    src = Path(source_dir) if source_dir is not None else ws / WORKING_REL
    last_good = ws / LAST_GOOD_REL
    _sync_from(src, last_good)
    manifest = _build_manifest(last_good, ts)
    _write_manifest(last_good, manifest)
    state["last_clean_snapshot_at"] = iso_ts(ts)
    _save_state(ws, state)
    return manifest


def rollback(
    workspace: Any,
    *,
    reason: str = "repeated anomalies",
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Reset working and last-good to the immutable baseline and freeze patches."""
    ws = _ws(workspace)
    ts = now_ts(now)
    immutable = ws / IMMUTABLE_REL
    _sync_from(immutable, ws / WORKING_REL)
    last_good = ws / LAST_GOOD_REL
    _sync_from(immutable, last_good)
    _write_manifest(last_good, _build_manifest(last_good, ts))

    state = load_state(ws)
    state["frozen"] = True
    state["frozen_at"] = iso_ts(ts)
    state["freeze_reason"] = reason
    state["rollback_count"] = int(state.get("rollback_count", 0)) + 1
    state["last_reset_index"] = len(state.get("anomaly_events", []))
    _save_state(ws, state)
    return state


# ---------------------------------------------------------------------------
# Patches: propose / apply / human approve
# ---------------------------------------------------------------------------

def _pending_dir(ws: Path, patch_id: str) -> Path:
    return ws / PENDING_REL / patch_id


def _approved_dir(ws: Path, patch_id: str) -> Path:
    return ws / APPROVED_REL / patch_id


def _validate_patch_id(patch_id: str) -> str:
    if not isinstance(patch_id, str) or not PATCH_ID_PATTERN.match(patch_id):
        raise GuardError(
            "patch id must match ^[a-z0-9][a-z0-9._-]{0,63}$ (lowercase letters, digits, . _ -)"
        )
    return patch_id


def _load_patch_meta(patch_dir: Path) -> Dict[str, Any]:
    meta_path = patch_dir / PATCH_META_NAME
    if not meta_path.is_file():
        raise GuardError(f"patch metadata missing: {meta_path}")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GuardError(f"patch metadata is corrupted: {exc}") from exc
    if not isinstance(meta, dict) or not isinstance(meta.get("files"), dict):
        raise GuardError("patch metadata is malformed")
    return meta


def _verify_patch_files(patch_dir: Path, meta: Dict[str, Any]) -> List[str]:
    """Check the staged patch files against the hashes recorded at propose time."""
    issues: List[str] = []
    files_meta = meta.get("files", {})
    if _patch_digest(files_meta) != meta.get("patch_digest"):
        issues.append("patch_digest_mismatch")
    files_dir = patch_dir / "files"
    actual = verifier.list_tree_files(files_dir)
    for rel, entry in sorted(files_meta.items()):
        expected = entry.get("sha256") if isinstance(entry, dict) else None
        path = actual.get(rel)
        if path is None:
            issues.append(f"missing_patch_file:{rel}")
        elif verifier.sha256_file(path) != expected:
            issues.append(f"patch_file_hash_mismatch:{rel}")
    for rel in sorted(set(actual) - set(files_meta)):
        issues.append(f"unexpected_patch_file:{rel}")
    return issues


def propose_patch(
    workspace: Any,
    from_dir: Any,
    patch_id: str,
    *,
    reason: str = "",
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Stage a candidate snapshot as a pending patch (does not touch working)."""
    ws = _ws(workspace)
    _validate_patch_id(patch_id)
    load_state(ws)  # ensure initialized
    src = Path(from_dir)
    if not src.is_dir():
        raise GuardError(f"candidate directory not found: {src}")

    pending = _pending_dir(ws, patch_id)
    approved = _approved_dir(ws, patch_id)
    if pending.exists() or approved.exists():
        raise GuardError(f"patch id already exists: {patch_id}")

    diff = verifier.compare_trees(src, ws / IMMUTABLE_REL)
    if diff.is_clean:
        raise GuardError("candidate is identical to the immutable baseline; nothing to stage")

    ts = now_ts(now)
    patch_dir = pending
    files_dir = patch_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    _copy_tree_files(src, files_dir)

    files_meta: Dict[str, Dict[str, Any]] = {}
    for rel, path in verifier.list_tree_files(files_dir).items():
        files_meta[rel] = {"sha256": verifier.sha256_file(path), "size": path.stat().st_size}

    meta = {
        "schema_version": 1,
        "id": patch_id,
        "created_at": iso_ts(ts),
        "created_ts": ts,
        "reason": reason,
        "base_manifest_sha256": load_state(ws).get("baseline_manifest_sha256"),
        "changes": {
            "changed": [c.path for c in diff.changes if c.status == "changed"],
            "added": [c.path for c in diff.changes if c.status == "added"],
            "removed": [c.path for c in diff.changes if c.status == "removed"],
        },
        "files": files_meta,
        "patch_digest": _patch_digest(files_meta),
    }
    (patch_dir / PATCH_META_NAME).write_text(
        json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return meta


def _apply_patch_to_working(ws: Path, patch_dir: Path, meta: Dict[str, Any], ts: float) -> None:
    files_dir = patch_dir / "files"
    _sync_from(files_dir, ws / WORKING_REL)
    last_good = ws / LAST_GOOD_REL
    _sync_from(ws / WORKING_REL, last_good)
    _write_manifest(last_good, _build_manifest(last_good, ts))


def _archive_patch(ws: Path, patch_id: str, meta: Dict[str, Any], extra: Dict[str, Any]) -> Path:
    pending = _pending_dir(ws, patch_id)
    approved = _approved_dir(ws, patch_id)
    approved.parent.mkdir(parents=True, exist_ok=True)
    if approved.exists():
        raise GuardError(f"approved patch archive already exists: {patch_id}")
    meta = dict(meta)
    meta.update(extra)
    shutil.move(str(pending), str(approved))
    (approved / PATCH_META_NAME).write_text(
        json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return approved


def apply_patch(workspace: Any, patch_id: str, *, now: Optional[float] = None) -> Dict[str, Any]:
    """Apply a pending patch to working/last-good. Blocked while frozen."""
    ws = _ws(workspace)
    _validate_patch_id(patch_id)
    state = load_state(ws)
    if state.get("frozen"):
        raise GuardError(
            "workspace is frozen: patch application is blocked until a human runs approve-patch"
        )
    pending = _pending_dir(ws, patch_id)
    if not pending.is_dir():
        if _approved_dir(ws, patch_id).exists():
            raise GuardError(f"patch already applied/approved: {patch_id}")
        raise GuardError(f"pending patch not found: {patch_id}")

    meta = _load_patch_meta(pending)
    issues = _verify_patch_files(pending, meta)
    if issues:
        raise GuardError(f"pending patch failed integrity check: {', '.join(issues)}")

    ts = now_ts(now)
    _apply_patch_to_working(ws, pending, meta, ts)
    record = {"applied_at": iso_ts(ts), "mode": "auto"}
    _archive_patch(ws, patch_id, meta, {"application": record})

    state = load_state(ws)
    state.setdefault("applied_patches", []).append(
        {"id": patch_id, "applied_at": iso_ts(ts), "mode": "auto"}
    )
    state["last_clean_snapshot_at"] = iso_ts(ts)
    _save_state(ws, state)
    return {"id": patch_id, **record}


def approve_patch(
    workspace: Any,
    approver: str,
    *,
    patch_id: Optional[str] = None,
    note: str = "",
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Human-in-the-loop approval: apply a pending patch (optional) and unfreeze."""
    ws = _ws(workspace)
    if not isinstance(approver, str) or not approver.strip():
        raise GuardError("approver is required: human approval must name a person")
    approver = approver.strip()
    state = load_state(ws)
    ts = now_ts(now)
    record: Dict[str, Any]

    if patch_id is not None:
        _validate_patch_id(patch_id)
        pending = _pending_dir(ws, patch_id)
        if not pending.is_dir():
            if _approved_dir(ws, patch_id).exists():
                raise GuardError(f"patch already applied/approved: {patch_id}")
            raise GuardError(f"pending patch not found: {patch_id}")
        meta = _load_patch_meta(pending)
        issues = _verify_patch_files(pending, meta)
        if issues:
            raise GuardError(f"pending patch failed integrity check: {', '.join(issues)}")
        _apply_patch_to_working(ws, pending, meta, ts)
        approval = {
            "approved_by": approver,
            "approved_at": iso_ts(ts),
            "note": note,
            "patch_digest": meta.get("patch_digest"),
        }
        _archive_patch(ws, patch_id, meta, {"approval": approval})
        record = {"type": "patch", "id": patch_id, **approval}
        state.setdefault("approved_patches", []).append(record)
    else:
        record = {
            "type": "unfreeze",
            "approved_by": approver,
            "approved_at": iso_ts(ts),
            "note": note,
        }
        state.setdefault("approved_patches", []).append(record)

    state["frozen"] = False
    state["frozen_at"] = None
    state["freeze_reason"] = None
    state["last_reset_index"] = len(state.get("anomaly_events", []))
    state["last_clean_snapshot_at"] = iso_ts(ts)
    _save_state(ws, state)
    return record


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def list_pending_patches(workspace: Any) -> List[str]:
    ws = _ws(workspace)
    root = ws / PENDING_REL
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir())


def status(workspace: Any, *, now: Optional[float] = None) -> Dict[str, Any]:
    """Read-only summary of the workspace state."""
    ws = _ws(workspace)
    state = load_state(ws)
    imm = verify_immutable(ws)
    working_diff = compare_working_to_last_good(ws)
    baseline_diff = compare_to_baseline(ws)
    return {
        "workspace": str(ws),
        "initialized_at": state.get("initialized_at"),
        "frozen": bool(state.get("frozen")),
        "frozen_at": state.get("frozen_at"),
        "freeze_reason": state.get("freeze_reason"),
        "rollback_count": int(state.get("rollback_count", 0)),
        "immutable_ok": imm["ok"],
        "immutable_files": imm["files_checked"],
        "immutable_issues": imm["issues"],
        "working_matches_last_good": working_diff.is_clean,
        "working_diff_vs_last_good": [c.path for c in working_diff.changes],
        "working_diff_vs_baseline": [c.path for c in baseline_diff.changes],
        "pending_patches": list_pending_patches(ws),
        "approved_patches": state.get("approved_patches", []),
        "anomalies_in_window": count_anomalies_in_window(ws, now=now, state=state),
        "last_clean_snapshot_at": state.get("last_clean_snapshot_at"),
    }
