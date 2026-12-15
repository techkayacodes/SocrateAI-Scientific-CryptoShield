"""Findings baseline for incremental adoption: fail CI on *new* findings only.

A small team that adopts CryptoShield on an existing repository usually cannot fix every legacy finding
before turning the gate on. ``quick-protect --write-baseline FILE`` records today's findings; later runs with
``--baseline FILE`` still report everything, but only findings absent from the baseline count toward
``--fail-on``.

Fingerprints are ``sha256(rule_id, file, matched_token)`` truncated to 16 hex digits. Line numbers are left
out, so editing unrelated lines does not turn a known finding into a new one. Identical findings are counted,
so a second copy of a known weakness is new.

Secret and key-leak rules (``sec-*``) are never baselined: a leaked key must be rotated, not accepted. They
always count, matching the REX-002 rule that they cannot be suppressed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

BASELINE_SCHEMA = "cryptoshield-baseline/1"
MAX_BASELINE_BYTES = 4 * 1024 * 1024
MAX_BASELINE_ENTRIES = 100_000
_FP_RE = re.compile(r"^[0-9a-f]{16}$")
_LINE_SUFFIX_RE = re.compile(r":\d+(?=#|$)")


def is_never_baselined(finding: Dict[str, Any]) -> bool:
    return str(finding.get("rule_id", "")).strip().lower().startswith("sec-")


def finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Stable, line-independent fingerprint of one finding."""
    rule = str(finding.get("rule_id", "")).strip()
    file_part = _LINE_SUFFIX_RE.sub("", str(finding.get("location", "")).strip())
    token = str(finding.get("matched_token", "")).strip().lower()
    raw = "\x00".join((rule, file_part, token)).encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def build_baseline(findings: Iterable[Dict[str, Any]], *, aggregates: Dict[str, int] | None = None) -> Dict[str, Any]:
    counts: Counter = Counter()
    never = 0
    for f in findings:
        if is_never_baselined(f):
            never += 1
            continue
        counts[finding_fingerprint(f)] += 1
    return {
        "schema": BASELINE_SCHEMA,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": "Known findings accepted for now. Secret/key-leak findings (sec-*) are never baselined.",
        "never_baselined_count": never,
        "aggregates": {k: int(v) for k, v in sorted((aggregates or {}).items())},
        "fingerprints": dict(sorted(counts.items())),
    }


def load_baseline(path: Path) -> Dict[str, Any]:
    """Parse and validate a baseline file (fail closed on anything unexpected)."""
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BASELINE_BYTES:
        raise ValueError(f"baseline file exceeds {MAX_BASELINE_BYTES} bytes")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != BASELINE_SCHEMA:
        raise ValueError(f"not a {BASELINE_SCHEMA} baseline file")
    fps = doc.get("fingerprints")
    if not isinstance(fps, dict) or len(fps) > MAX_BASELINE_ENTRIES:
        raise ValueError("baseline fingerprints must be an object with at most %d entries" % MAX_BASELINE_ENTRIES)
    for k, v in fps.items():
        if not isinstance(k, str) or not _FP_RE.match(k) or isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError("baseline fingerprints must map 16-hex-digit keys to positive integers")
    aggs = doc.get("aggregates", {})
    if not isinstance(aggs, dict) or any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in aggs.values()):
        raise ValueError("baseline aggregates must map names to non-negative integers")
    return doc


def split_new_and_known(findings: Sequence[Dict[str, Any]], baseline: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (new, known). Each baseline entry absorbs at most its recorded count of identical findings."""
    remaining: Counter = Counter(baseline.get("fingerprints", {}))
    new: List[Dict[str, Any]] = []
    known: List[Dict[str, Any]] = []
    for f in findings:
        fp = finding_fingerprint(f)
        if not is_never_baselined(f) and remaining[fp] > 0:
            remaining[fp] -= 1
            known.append(f)
        else:
            new.append(f)
    return new, known
