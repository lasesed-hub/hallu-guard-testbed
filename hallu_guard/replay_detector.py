"""Replay / poisoning anomaly detection for repeated inputs.

Detects three patterns without persisting raw input text (only hashes and a
bottom-k shingle sketch are stored):

* ``exact_replay``          - the same SHA-256 input repeats >= threshold times
* ``near_duplicate_flood``  - near-identical variants flood the window
* ``rapid_burst``           - many submissions arrive in a short time span

Honest limit: similarity is computed on a compact token-shingle sketch, so it
catches verbatim and lightly-edited replays, not semantic paraphrases or an
attacker who varies wording systematically.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional

SHINGLE_K = 3
SKETCH_SIZE = 128
MAX_LEDGER_ENTRIES = 2000


def normalize_text(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    text = re.sub(r"\s+", " ", text).strip()
    return text


def tokenize(normalized: str) -> List[str]:
    return re.findall(r"[0-9a-z가-힣]+", normalized)


def text_sha256(text: str) -> str:
    return hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()


def shingle_sketch(
    text: str,
    *,
    k: int = SHINGLE_K,
    sketch_size: int = SKETCH_SIZE,
) -> List[str]:
    """Return a sorted bottom-k sketch of hashed token shingles."""
    tokens = tokenize(normalize_text(text))
    if not tokens:
        return []
    if len(tokens) < k:
        grams = [" ".join(tokens)]
    else:
        grams = [" ".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1)]
    hashes = sorted({hashlib.sha256(g.encode("utf-8")).hexdigest()[:16] for g in grams})
    return hashes[:sketch_size]


def jaccard(a: List[str], b: List[str]) -> float:
    """Jaccard similarity of two sketches (exact for sketches within limit)."""
    sa = set(a)
    sb = set(b)
    if not sa and not sb:
        return 0.0
    union = sa | sb
    if not union:
        return 0.0
    return len(sa & sb) / len(union)


class ReplayDetector:
    """Append-only observation ledger plus sliding-window anomaly analysis."""

    def __init__(
        self,
        ledger_path: Optional[Path] = None,
        *,
        window_seconds: float = 3600.0,
        exact_threshold: int = 3,
        near_threshold: int = 3,
        near_similarity: float = 0.85,
        burst_threshold: int = 5,
        burst_window_seconds: float = 60.0,
        k: int = SHINGLE_K,
        sketch_size: int = SKETCH_SIZE,
        max_entries: int = MAX_LEDGER_ENTRIES,
    ) -> None:
        if exact_threshold < 1 or near_threshold < 1 or burst_threshold < 1:
            raise ValueError("thresholds must be >= 1")
        if window_seconds <= 0 or burst_window_seconds <= 0:
            raise ValueError("windows must be positive")
        if not (0.0 < near_similarity <= 1.0):
            raise ValueError("near_similarity must be in (0, 1]")
        self.ledger_path = Path(ledger_path) if ledger_path is not None else None
        self.window_seconds = float(window_seconds)
        self.exact_threshold = int(exact_threshold)
        self.near_threshold = int(near_threshold)
        self.near_similarity = float(near_similarity)
        self.burst_threshold = int(burst_threshold)
        self.burst_window_seconds = float(burst_window_seconds)
        self.k = int(k)
        self.sketch_size = int(sketch_size)
        self.max_entries = int(max_entries)

    # -- ledger I/O ---------------------------------------------------------

    def _read_entries(self) -> List[Dict[str, Any]]:
        if self.ledger_path is None or not self.ledger_path.is_file():
            return []
        entries: List[Dict[str, Any]] = []
        for line in self.ledger_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue  # tolerate a partially written last line
            if isinstance(item, dict) and "ts" in item and "sha256" in item:
                entries.append(item)
        return entries

    def _append(self, entry: Dict[str, Any]) -> None:
        if self.ledger_path is None:
            return
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.ledger_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        # trim ledger if it grew too large
        entries = self._read_entries()
        if len(entries) > self.max_entries:
            entries = entries[-self.max_entries :]
            with open(self.ledger_path, "w", encoding="utf-8") as handle:
                for item in entries:
                    handle.write(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n")

    # -- public API ---------------------------------------------------------

    def build_entry(self, text: str, source: str = "unknown", now: Optional[float] = None) -> Dict[str, Any]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text must be a non-empty string")
        ts = time.time() if now is None else float(now)
        return {
            "ts": ts,
            "sha256": text_sha256(text),
            "sketch": shingle_sketch(text, k=self.k, sketch_size=self.sketch_size),
            "tokens": len(tokenize(normalize_text(text))),
            "source": str(source),
        }

    def record(self, text: str, source: str = "unknown", now: Optional[float] = None) -> Dict[str, Any]:
        """Append one observation to the ledger and return the stored entry."""
        entry = self.build_entry(text, source=source, now=now)
        self._append(entry)
        return entry

    def analyze(self, text: str, now: Optional[float] = None) -> Dict[str, Any]:
        """Analyze the text against ledger entries in the sliding window (no write)."""
        probe = self.build_entry(text, now=now)
        ts = probe["ts"]
        window_start = ts - self.window_seconds
        entries = [
            e
            for e in self._read_entries()
            if window_start <= float(e.get("ts", 0.0)) <= ts
        ]

        exact_count = 0
        near_matches = 0
        max_similarity = 0.0
        burst_count = 0
        burst_start = ts - self.burst_window_seconds

        for entry in entries:
            if entry.get("sha256") == probe["sha256"]:
                exact_count += 1
            else:
                similarity = jaccard(probe["sketch"], entry.get("sketch", []))
                if similarity > max_similarity:
                    max_similarity = similarity
                if similarity >= self.near_similarity:
                    near_matches += 1
            if float(entry.get("ts", 0.0)) >= burst_start:
                burst_count += 1

        # The probe is itself one member of a near-duplicate cluster, so count
        # it together with the matching entries (not duplicate exact replays,
        # which are reported separately as exact_replay). Three near-identical
        # submissions therefore flag on the third one, as documented.
        near_count = near_matches + 1 if near_matches > 0 else 0

        flags: List[Dict[str, Any]] = []
        if exact_count >= self.exact_threshold:
            flags.append(
                {
                    "type": "exact_replay",
                    "count": exact_count,
                    "threshold": self.exact_threshold,
                }
            )
        if near_count >= self.near_threshold:
            flags.append(
                {
                    "type": "near_duplicate_flood",
                    "count": near_count,
                    "threshold": self.near_threshold,
                    "max_similarity": round(max_similarity, 4),
                }
            )
        if burst_count >= self.burst_threshold:
            flags.append(
                {
                    "type": "rapid_burst",
                    "count": burst_count,
                    "threshold": self.burst_threshold,
                    "burst_window_seconds": self.burst_window_seconds,
                }
            )

        return {
            "flagged": bool(flags),
            "flags": flags,
            "exact_count": exact_count,
            "near_count": near_count,
            "burst_count": burst_count,
            "max_similarity": round(max_similarity, 4),
            "window_seconds": self.window_seconds,
            "text_sha256": probe["sha256"],
        }

    def observe(self, text: str, source: str = "unknown", now: Optional[float] = None) -> Dict[str, Any]:
        """Record the observation, then analyze the window including it."""
        self.record(text, source=source, now=now)
        return self.analyze(text, now=now)

    def stats(self) -> Dict[str, Any]:
        entries = self._read_entries()
        return {
            "total_entries": len(entries),
            "distinct_hashes": len({e.get("sha256") for e in entries}),
            "ledger_path": str(self.ledger_path) if self.ledger_path else None,
        }
