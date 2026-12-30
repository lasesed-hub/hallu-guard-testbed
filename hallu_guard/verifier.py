"""Zero-trust source comparison and multi-verifier quorum for AI reports.

Design principles
-----------------
* Never trust a single AI report: every claim is checked independently by
  several verifiers (quote grounding, numeric/date grounding, SHA-256
  provenance, lexical support).
* A single verifier failure is only a WARNING. Escalating a claim to
  ``SUSPECTED`` requires at least ``quorum`` (default 2) independent verifier
  failures for the same claim.
* Source comparisons always resolve against the immutable baseline and its
  SHA-256 manifest; path traversal outside the baseline is rejected.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

MANIFEST_NAME = "manifest.json"
IGNORED_DIR_NAMES = {".git", "__pycache__", ".pytest_cache"}

PASS = "pass"
FAIL = "fail"
INCONCLUSIVE = "inconclusive"

STATUS_VERIFIED = "VERIFIED"
STATUS_WARN = "WARN"
STATUS_REVIEW = "REVIEW"
STATUS_SUSPECTED = "SUSPECTED"

VERDICT_ORDER = [STATUS_VERIFIED, STATUS_WARN, STATUS_REVIEW, STATUS_SUSPECTED]


# ---------------------------------------------------------------------------
# Hashing / diff primitives
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collapse_ws(text: str) -> str:
    """Collapse all whitespace runs to single spaces and strip the ends."""
    return re.sub(r"\s+", " ", text).strip()


def _read_text(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="replace")


def _is_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            head = handle.read(2048)
    except OSError:
        return False
    return b"\x00" in head


def line_diff(original_text: str, candidate_text: str, context: int = 3) -> Dict[str, Any]:
    """Unified line diff with added/removed line counts."""
    if original_text == candidate_text:
        return {"changed": False, "added": 0, "removed": 0, "diff": ""}
    diff_lines = list(
        difflib.unified_diff(
            original_text.splitlines(),
            candidate_text.splitlines(),
            fromfile="baseline",
            tofile="candidate",
            lineterm="\n",
            n=context,
        )
    )
    added = 0
    removed = 0
    for line in diff_lines:
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return {"changed": True, "added": added, "removed": removed, "diff": "".join(diff_lines)}


def list_tree_files(root: Path) -> Dict[str, Path]:
    """List regular files under ``root`` keyed by POSIX relative path.

    The root ``manifest.json`` and VCS/cache directories are skipped.
    Symbolic links (to files or directories) and anything whose resolved path
    escapes ``root`` are never listed, so comparisons and copies cannot follow
    a link to content outside the tree.
    """
    root = Path(root)
    files: Dict[str, Path] = {}
    if not root.is_dir():
        return files
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_DIR_NAMES and not (current / d).is_symlink()
        )
        for name in sorted(filenames):
            path = current / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                path.resolve().relative_to(root_resolved)
            except ValueError:
                continue
            rel = path.relative_to(root)
            parts = rel.parts
            if any(part in IGNORED_DIR_NAMES for part in parts[:-1]):
                continue
            if len(parts) == 1 and parts[0] == MANIFEST_NAME:
                continue
            files[rel.as_posix()] = path
    return files


@dataclass
class FileChange:
    path: str
    status: str  # "changed" | "added" | "removed"
    reference_sha256: Optional[str]
    candidate_sha256: Optional[str]
    added: int = 0
    removed: int = 0
    diff_excerpt: str = ""
    binary: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "status": self.status,
            "reference_sha256": self.reference_sha256,
            "candidate_sha256": self.candidate_sha256,
            "added": self.added,
            "removed": self.removed,
            "binary": self.binary,
            "diff_excerpt": self.diff_excerpt,
        }


@dataclass
class TreeDiff:
    changes: List[FileChange] = field(default_factory=list)
    unchanged: int = 0
    reference: Optional[str] = None
    candidate: Optional[str] = None

    @property
    def is_clean(self) -> bool:
        return not self.changes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "clean": self.is_clean,
            "reference": self.reference,
            "candidate": self.candidate,
            "unchanged": self.unchanged,
            "changes": [c.to_dict() for c in self.changes],
        }


def compare_trees(
    candidate_dir: Path,
    reference_dir: Path,
    *,
    max_diff_lines: int = 60,
) -> TreeDiff:
    """Compare two directory trees: SHA-256 hashes first, then line diffs."""
    candidate_dir = Path(candidate_dir)
    reference_dir = Path(reference_dir)
    ref_files = list_tree_files(reference_dir)
    cand_files = list_tree_files(candidate_dir)

    result = TreeDiff(reference=str(reference_dir), candidate=str(candidate_dir))
    all_paths = sorted(set(ref_files) | set(cand_files))

    for rel in all_paths:
        ref_path = ref_files.get(rel)
        cand_path = cand_files.get(rel)

        if ref_path is not None and cand_path is not None:
            ref_sha = sha256_file(ref_path)
            cand_sha = sha256_file(cand_path)
            if ref_sha == cand_sha:
                result.unchanged += 1
                continue
            if _is_binary(ref_path) or _is_binary(cand_path):
                result.changes.append(
                    FileChange(
                        path=rel,
                        status="changed",
                        reference_sha256=ref_sha,
                        candidate_sha256=cand_sha,
                        binary=True,
                        diff_excerpt="(binary file changed)",
                    )
                )
                continue
            diff = line_diff(_read_text(ref_path), _read_text(cand_path))
            excerpt_lines = diff["diff"].splitlines(keepends=True)[:max_diff_lines]
            result.changes.append(
                FileChange(
                    path=rel,
                    status="changed",
                    reference_sha256=ref_sha,
                    candidate_sha256=cand_sha,
                    added=diff["added"],
                    removed=diff["removed"],
                    diff_excerpt="".join(excerpt_lines),
                )
            )
        elif ref_path is not None:
            result.changes.append(
                FileChange(
                    path=rel,
                    status="removed",
                    reference_sha256=sha256_file(ref_path),
                    candidate_sha256=None,
                    removed=len(_read_text(ref_path).splitlines())
                    if not _is_binary(ref_path)
                    else 0,
                )
            )
        else:
            assert cand_path is not None
            result.changes.append(
                FileChange(
                    path=rel,
                    status="added",
                    reference_sha256=None,
                    candidate_sha256=sha256_file(cand_path),
                    added=len(_read_text(cand_path).splitlines())
                    if not _is_binary(cand_path)
                    else 0,
                )
            )

    return result


# ---------------------------------------------------------------------------
# Manifest helpers
# ---------------------------------------------------------------------------

def load_manifest(baseline_root: Path) -> Dict[str, Any]:
    manifest_path = Path(baseline_root) / MANIFEST_NAME
    if not manifest_path.is_file():
        raise FileNotFoundError(f"baseline manifest not found: {manifest_path}")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise ValueError("baseline manifest is malformed")
    return data


# ---------------------------------------------------------------------------
# Verifiers
# ---------------------------------------------------------------------------

@dataclass
class VerifierVote:
    verifier: str
    verdict: str
    reasons: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verifier": self.verifier,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "evidence": self.evidence,
        }


def resolve_source(baseline_root: Path, source_file: Any) -> Tuple[Optional[Path], Optional[str]]:
    """Resolve a claim's source path inside the baseline; rejects traversal."""
    if not isinstance(source_file, str) or not source_file.strip():
        return None, "missing_source_file"
    root = Path(baseline_root).resolve()
    candidate = (root / source_file).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None, "source_outside_baseline"
    if not candidate.is_file():
        return None, "source_not_found"
    if candidate.name == MANIFEST_NAME and candidate.parent == root:
        return None, "manifest_not_a_source"
    return candidate, None


class QuoteGroundingVerifier:
    """Exact-quote check: the quote must appear verbatim in the cited source."""

    verifier_id = "quote"
    min_quote_chars = 3

    def verify(self, claim: Dict[str, Any], baseline_root: Path, manifest: Dict[str, Any]) -> VerifierVote:
        quote = claim.get("quote")
        if not isinstance(quote, str) or len(collapse_ws(quote)) < self.min_quote_chars:
            return VerifierVote(self.verifier_id, INCONCLUSIVE, ["no_quote_supplied"])
        source_path, error = resolve_source(baseline_root, claim.get("source_file"))
        if error is not None or source_path is None:
            return VerifierVote(self.verifier_id, FAIL, [error or "source_unresolved"])
        source_text = collapse_ws(_read_text(source_path))
        normalized_quote = collapse_ws(quote)
        if normalized_quote in source_text:
            return VerifierVote(
                self.verifier_id,
                PASS,
                ["quote_found_in_source"],
                {"source_file": claim.get("source_file"), "quote_chars": len(normalized_quote)},
            )
        return VerifierVote(
            self.verifier_id,
            FAIL,
            ["quote_not_found_in_source"],
            {"source_file": claim.get("source_file"), "quote_preview": normalized_quote[:120]},
        )


_DATE_PATTERNS = (
    re.compile(r"(\d{4})[-./](\d{1,2})[-./](\d{1,2})"),
    re.compile(r"(\d{4})년\s*(\d{1,2})월\s*(\d{1,2})일"),
)
_NUMBER_PATTERN = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?")


def _date_variants(year: str, month: str, day: str) -> List[str]:
    m = str(int(month))
    d = str(int(day))
    m2 = f"{int(month):02d}"
    d2 = f"{int(day):02d}"
    return [
        f"{year}-{m2}-{d2}",
        f"{year}.{m2}.{d2}",
        f"{year}/{m2}/{d2}",
        f"{year}-{m}-{d}",
        f"{year}.{m}.{d}",
        f"{year}/{m}/{d}",
        f"{year}년 {m}월 {d}일",
        f"{year}년{m}월{d}일",
    ]


def extract_numeric_tokens(text: str) -> List[str]:
    """Extract date tokens (normalized variants) and plain number tokens."""
    tokens: List[str] = []
    spans: List[Tuple[int, int]] = []
    for pattern in _DATE_PATTERNS:
        for match in pattern.finditer(text):
            tokens.append(_date_variants(match.group(1), match.group(2), match.group(3))[0])
            spans.append(match.span())
    # Blank out date spans so their components are not checked again as numbers.
    masked = list(text)
    for start, end in spans:
        for i in range(start, end):
            masked[i] = " "
    masked_text = "".join(masked)
    for match in _NUMBER_PATTERN.finditer(masked_text):
        tokens.append(match.group(0).replace(",", ""))
    return tokens


class NumericGroundingVerifier:
    """Static rule check: every number/date in the statement must exist in the source."""

    verifier_id = "numeric"

    def verify(self, claim: Dict[str, Any], baseline_root: Path, manifest: Dict[str, Any]) -> VerifierVote:
        statement = claim.get("statement")
        if not isinstance(statement, str) or not statement.strip():
            return VerifierVote(self.verifier_id, INCONCLUSIVE, ["no_statement_supplied"])
        source_path, error = resolve_source(baseline_root, claim.get("source_file"))
        if error is not None or source_path is None:
            return VerifierVote(self.verifier_id, FAIL, [error or "source_unresolved"])

        tokens = extract_numeric_tokens(statement)
        if not tokens:
            return VerifierVote(self.verifier_id, INCONCLUSIVE, ["no_numeric_tokens"])

        source_text = _read_text(source_path)
        source_norm = source_text.replace(",", "")
        source_compact = re.sub(r"\s+", "", source_text)
        source_numbers = {m.group(0).replace(",", "") for m in _NUMBER_PATTERN.finditer(source_norm)}

        missing: List[str] = []
        for token in tokens:
            grounded = False
            if "-" in token or "." in token and len(token) >= 8:
                # normalized date token: check all textual variants in source
                parts = re.split(r"[-./]", token)
                if len(parts) == 3 and all(p.isdigit() for p in parts):
                    for variant in _date_variants(parts[0], parts[1], parts[2]):
                        if re.sub(r"\s+", "", variant) in source_compact:
                            grounded = True
                            break
            if not grounded:
                grounded = token in source_numbers
            if not grounded:
                # fallback: decimal token check against any number in source
                missing.append(token)

        if missing:
            return VerifierVote(
                self.verifier_id,
                FAIL,
                ["ungrounded_numeric_tokens"],
                {"missing_tokens": missing, "checked": len(tokens)},
            )
        return VerifierVote(
            self.verifier_id,
            PASS,
            ["numeric_tokens_grounded"],
            {"checked": len(tokens)},
        )


class HashProvenanceVerifier:
    """Checks the cited source against the immutable SHA-256 manifest."""

    verifier_id = "hash"

    def verify(self, claim: Dict[str, Any], baseline_root: Path, manifest: Dict[str, Any]) -> VerifierVote:
        source_file = claim.get("source_file")
        source_path, error = resolve_source(baseline_root, source_file)
        if error is not None or source_path is None:
            return VerifierVote(self.verifier_id, FAIL, [error or "source_unresolved"])

        manifest_files = manifest.get("files", {}) if isinstance(manifest, dict) else {}
        entry = manifest_files.get(source_file) if isinstance(source_file, str) else None
        if not isinstance(entry, dict) or not entry.get("sha256"):
            return VerifierVote(
                self.verifier_id,
                FAIL,
                ["source_not_in_baseline_manifest"],
                {"source_file": source_file},
            )

        actual_sha = sha256_file(source_path)
        expected_sha = entry["sha256"]
        if actual_sha != expected_sha:
            return VerifierVote(
                self.verifier_id,
                FAIL,
                ["baseline_hash_mismatch"],
                {
                    "source_file": source_file,
                    "manifest_sha256": expected_sha,
                    "actual_sha256": actual_sha,
                },
            )

        claimed_sha = claim.get("source_sha256")
        evidence: Dict[str, Any] = {
            "source_file": source_file,
            "manifest_sha256": expected_sha,
            "actual_sha256": actual_sha,
        }
        if isinstance(claimed_sha, str) and claimed_sha.strip():
            evidence["claimed_sha256"] = claimed_sha.strip().lower()
            if claimed_sha.strip().lower() != expected_sha:
                return VerifierVote(
                    self.verifier_id,
                    FAIL,
                    ["claimed_sha256_mismatch"],
                    evidence,
                )
        return VerifierVote(self.verifier_id, PASS, ["hash_verified"], evidence)


_WORD_RE = re.compile(r"[a-z0-9]+")
_HANGUL_RUN_RE = re.compile(r"[가-힣]+")


def lexical_tokens(text: str) -> set:
    """Lowercased Latin/digit words plus Hangul character bigrams."""
    lowered = text.lower()
    tokens = set(_WORD_RE.findall(lowered))
    for run in _HANGUL_RUN_RE.findall(lowered):
        if len(run) == 1:
            tokens.add(run)
        else:
            for i in range(len(run) - 1):
                tokens.add(run[i : i + 2])
    return tokens


class LexicalSupportVerifier:
    """Token-overlap support check between statement and cited source."""

    verifier_id = "lexical"
    threshold = 0.35

    def __init__(self, threshold: float = 0.35) -> None:
        self.threshold = threshold

    def verify(self, claim: Dict[str, Any], baseline_root: Path, manifest: Dict[str, Any]) -> VerifierVote:
        statement = claim.get("statement")
        if not isinstance(statement, str) or not statement.strip():
            return VerifierVote(self.verifier_id, INCONCLUSIVE, ["no_statement_supplied"])
        source_path, error = resolve_source(baseline_root, claim.get("source_file"))
        if error is not None or source_path is None:
            return VerifierVote(self.verifier_id, FAIL, [error or "source_unresolved"])

        stmt_tokens = lexical_tokens(statement)
        if not stmt_tokens:
            return VerifierVote(self.verifier_id, INCONCLUSIVE, ["no_statement_tokens"])
        source_tokens = lexical_tokens(_read_text(source_path))
        shared = stmt_tokens & source_tokens
        support = len(shared) / len(stmt_tokens) if stmt_tokens else 0.0
        evidence = {"support": round(support, 4), "threshold": self.threshold, "tokens": len(stmt_tokens)}
        if support >= self.threshold:
            return VerifierVote(self.verifier_id, PASS, ["lexical_support_ok"], evidence)
        return VerifierVote(self.verifier_id, FAIL, ["low_lexical_support"], evidence)


def default_verifiers() -> List[Any]:
    """Return fresh instances of the four independent default verifiers."""
    return [
        QuoteGroundingVerifier(),
        NumericGroundingVerifier(),
        HashProvenanceVerifier(),
        LexicalSupportVerifier(),
    ]


# ---------------------------------------------------------------------------
# Quorum aggregation
# ---------------------------------------------------------------------------

def aggregate_votes(votes: Iterable[VerifierVote], quorum: int = 2) -> Dict[str, Any]:
    """Combine independent verifier votes into a claim status.

    * ``fail_count >= quorum``  -> SUSPECTED (escalated)
    * ``fail_count >= 1``       -> WARN (single verifier warning only)
    * ``pass_count >= quorum``  -> VERIFIED
    * otherwise                 -> REVIEW (insufficient evidence)
    """
    if quorum < 1:
        raise ValueError("quorum must be >= 1")
    vote_list = list(votes)
    fails = [v for v in vote_list if v.verdict == FAIL]
    passes = [v for v in vote_list if v.verdict == PASS]
    inconclusive = [v for v in vote_list if v.verdict == INCONCLUSIVE]
    if len(fails) >= quorum:
        status = STATUS_SUSPECTED
    elif len(fails) >= 1:
        status = STATUS_WARN
    elif len(passes) >= quorum:
        status = STATUS_VERIFIED
    else:
        status = STATUS_REVIEW
    return {
        "status": status,
        "quorum": quorum,
        "fail_count": len(fails),
        "pass_count": len(passes),
        "inconclusive_count": len(inconclusive),
        "failing_verifiers": [v.verifier for v in fails],
        "passing_verifiers": [v.verifier for v in passes],
    }


def verify_claim(
    claim: Dict[str, Any],
    baseline_root: Path,
    manifest: Dict[str, Any],
    *,
    claim_id: Optional[str] = None,
    verifiers: Optional[List[Any]] = None,
    quorum: int = 2,
) -> Dict[str, Any]:
    """Run all independent verifiers on one claim and apply quorum rules."""
    if not isinstance(claim, dict):
        raise ValueError("claim must be a JSON object")
    active = list(verifiers) if verifiers is not None else default_verifiers()
    votes = [v.verify(claim, Path(baseline_root), manifest) for v in active]
    summary = aggregate_votes(votes, quorum=quorum)
    return {
        "claim_id": claim_id or claim.get("id") or "claim",
        "statement": claim.get("statement", ""),
        "source_file": claim.get("source_file"),
        **summary,
        "votes": [v.to_dict() for v in votes],
    }


def verify_report(
    report: Dict[str, Any],
    baseline_root: Path,
    manifest: Optional[Dict[str, Any]] = None,
    *,
    verifiers: Optional[List[Any]] = None,
    quorum: int = 2,
) -> Dict[str, Any]:
    """Verify every claim in an AI report JSON and aggregate overall status.

    Report format::

        {
          "report_id": "demo-001",
          "model": "some-model",
          "claims": [
            {
              "id": "C1",
              "statement": "...",
              "source_file": "policy.md",
              "quote": "...",
              "source_sha256": "<optional>"
            }
          ]
        }
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    claims = report.get("claims")
    if not isinstance(claims, list) or not claims:
        raise ValueError("report must contain a non-empty 'claims' list")
    baseline_root = Path(baseline_root)
    if manifest is None:
        manifest = load_manifest(baseline_root)

    active = list(verifiers) if verifiers is not None else default_verifiers()
    claim_results: List[Dict[str, Any]] = []
    for index, claim in enumerate(claims, start=1):
        if not isinstance(claim, dict):
            raise ValueError(f"claim #{index} must be a JSON object")
        claim_id = claim.get("id") or f"claim-{index}"
        claim_results.append(
            verify_claim(
                claim,
                baseline_root,
                manifest,
                claim_id=str(claim_id),
                verifiers=active,
                quorum=quorum,
            )
        )

    counts = {
        STATUS_VERIFIED: 0,
        STATUS_WARN: 0,
        STATUS_REVIEW: 0,
        STATUS_SUSPECTED: 0,
    }
    for result in claim_results:
        counts[result["status"]] += 1

    if counts[STATUS_SUSPECTED]:
        overall = STATUS_SUSPECTED
    elif counts[STATUS_WARN]:
        overall = STATUS_WARN
    elif counts[STATUS_REVIEW]:
        overall = STATUS_REVIEW
    elif counts[STATUS_VERIFIED] == len(claim_results):
        overall = STATUS_VERIFIED
    else:
        overall = STATUS_REVIEW

    return {
        "report_id": report.get("report_id") or "report",
        "model": report.get("model"),
        "quorum": quorum,
        "overall_status": overall,
        "counts": counts,
        "claims": claim_results,
    }
