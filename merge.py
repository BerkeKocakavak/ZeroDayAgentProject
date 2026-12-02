#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Faz B-3: CWE/vulnerability-family based finding deduplication and ranking.

Public API:
    merge_and_rank(findings: list[dict]) -> list[dict]

Only Python standard-library modules are used.
"""

from __future__ import annotations

import json
import math
import os
import re
from typing import Any


# Higher value means more severe. Unknown/missing severities sort below "low".
SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

# The roadmap defines a maximum distance of three source lines between findings.
MAX_LINE_GAP = 3

# Common input aliases are accepted so scanner/verifier output can evolve without
# requiring changes to this module. Canonical output fields remain line_start/end.
FILE_KEYS = ("file", "filename", "source_file", "path")
START_LINE_KEYS = ("line_start", "start_line", "start", "line", "line_number")
END_LINE_KEYS = ("line_end", "end_line", "end")
CLASS_KEYS = ("vuln_class", "vulnerability_class", "vuln_classes", "vulnerability_classes")
CWE_KEYS = ("cwe", "CWE", "cwe_id", "cwes")


# ---------------------------------------------------------------------------
# 1. NORMALIZATION AND VALIDATION HELPERS
# ---------------------------------------------------------------------------
def _first_present(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Return the first non-empty field from a list of accepted aliases."""
    for key in keys:
        value = record.get(key)
        if value is not None and value != "":
            return value
    return None


def _normalise_file(value: Any) -> str | None:
    """Normalize path separators and redundant path components for comparison."""
    if not isinstance(value, (str, os.PathLike)):
        return None
    raw = os.fspath(value).strip()
    if not raw:
        return None
    # Treat Windows and POSIX separators consistently, without changing case.
    raw = raw.replace("\\", "/")
    normalised = os.path.normpath(raw).replace("\\", "/")
    return normalised if normalised not in ("", ".") else None


def _normalise_values(value: Any, *, uppercase: bool = False) -> set[str]:
    """Convert a scalar or collection of labels into normalized non-empty strings."""
    if value is None:
        return set()
    values = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
    result: set[str] = set()
    for item in values:
        if item is None:
            continue
        token = str(item).strip()
        if not token:
            continue
        token = token.upper() if uppercase else token.casefold()
        result.add(token)
    return result


def _all_normalised_values(record: dict[str, Any], keys: tuple[str, ...],
                           *, uppercase: bool = False) -> set[str]:
    """Collect labels from every supported alias, including merged plural fields."""
    values: set[str] = set()
    for key in keys:
        values.update(_normalise_values(record.get(key), uppercase=uppercase))
    return values


def _finding_identity(record: dict[str, Any]) -> tuple[str | None, set[str], set[str]]:
    file_key = _normalise_file(_first_present(record, FILE_KEYS))
    # Include plural metadata emitted by this module. This makes a second merge
    # pass safe and preserves class/CWE identities accumulated in earlier passes.
    vuln_classes = _all_normalised_values(record, CLASS_KEYS)
    cwes = _all_normalised_values(record, CWE_KEYS, uppercase=True)
    return file_key, vuln_classes, cwes


def _to_line_number(value: Any) -> int | None:
    """Parse a positive one-based line number; reject booleans and invalid values."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer() and value > 0:
            return int(value)
        return None
    if isinstance(value, str):
        match = re.fullmatch(r"\s*(\d+)\s*", value)
        if match:
            number = int(match.group(1))
            return number if number > 0 else None
    return None


def _line_range(record: dict[str, Any]) -> tuple[int, int] | None:
    """Read a finding's line interval, supporting common field-name variants."""
    start = _to_line_number(_first_present(record, START_LINE_KEYS))
    end = _to_line_number(_first_present(record, END_LINE_KEYS))

    # A single line is a valid interval. If only one endpoint is supplied,
    # interpret the finding as referring to that one line.
    if start is None and end is None:
        return None
    if start is None:
        start = end
    if end is None:
        end = start
    assert start is not None and end is not None
    return (min(start, end), max(start, end))


def _ranges_are_near(left: tuple[int, int], right: tuple[int, int]) -> bool:
    """Return True for intersecting ranges or a gap of at most MAX_LINE_GAP."""
    left_start, left_end = left
    right_start, right_end = right
    if left_start <= right_end and right_start <= left_end:
        return True
    if left_end < right_start:
        return right_start - left_end <= MAX_LINE_GAP
    return left_start - right_end <= MAX_LINE_GAP


def _same_vulnerability(left: tuple[str | None, set[str], set[str]],
                        right: tuple[str | None, set[str], set[str]]) -> bool:
    """Match when at least one vuln_class OR one CWE is shared."""
    left_classes, left_cwes = left[1], left[2]
    right_classes, right_cwes = right[1], right[2]
    return bool((left_classes and right_classes and left_classes.intersection(right_classes))
                or (left_cwes and right_cwes and left_cwes.intersection(right_cwes)))


def _confidence_value(record: dict[str, Any]) -> float:
    """Return a finite confidence score for ranking; missing/invalid means 0."""
    value = record.get("confidence", 0.0)
    if isinstance(value, bool):
        return 0.0
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return score if math.isfinite(score) else 0.0


def _severity_value(record: dict[str, Any]) -> int:
    value = record.get("severity", "")
    if not isinstance(value, str):
        return 0
    return SEVERITY_ORDER.get(value.strip().casefold(), 0)


def _is_confirmed(record: dict[str, Any]) -> bool:
    value = record.get("verified")
    return isinstance(value, str) and value.strip().casefold() == "confirmed"


def _text_length(value: Any) -> int:
    if isinstance(value, str):
        return len(value.strip())
    if isinstance(value, (list, tuple, dict)):
        try:
            return len(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))
        except (TypeError, ValueError):
            return len(str(value))
    return 0


def _representative_score(record: dict[str, Any]) -> tuple[int, float, int]:
    """Prefer the record carrying the most useful explanation/evidence fields."""
    detail_fields = (
        "description", "reasoning", "evidence", "recommendation",
        "remediation", "fix", "tool_trace", "trace",
    )
    detail_score = sum(_text_length(record.get(key)) for key in detail_fields)
    populated = sum(1 for key in detail_fields if record.get(key) not in (None, "", [], {}))
    return detail_score + populated * 10, _confidence_value(record), _severity_value(record)


def _longest_text(records: list[dict[str, Any]], key: str) -> Any:
    """Return the longest non-empty string for a descriptive field (stable ties)."""
    candidates = [record.get(key) for record in records
                  if isinstance(record.get(key), str) and record.get(key).strip()]
    if not candidates:
        return None
    return max(candidates, key=len)


def _json_dedupe_key(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return repr(value)


def _collect_values(records: list[dict[str, Any]], keys: tuple[str, ...]) -> list[Any]:
    """Collect unique non-empty scalar/list values without changing their contents."""
    collected: list[Any] = []
    seen: set[str] = set()
    for record in records:
        for key in keys:
            value = record.get(key)
            if value in (None, "", [], {}):
                continue
            values = value if isinstance(value, (list, tuple)) else [value]
            for item in values:
                if item in (None, "", [], {}):
                    continue
                marker = _json_dedupe_key(item)
                if marker not in seen:
                    seen.add(marker)
                    collected.append(item)
    return collected


# ---------------------------------------------------------------------------
# 2. GROUPING (UNION-FIND / CONNECTED COMPONENTS)
# ---------------------------------------------------------------------------
class _UnionFind:
    """Small disjoint-set implementation used to build transitive merge groups."""

    def __init__(self, size: int) -> None:
        self.parent = list(range(size))
        self.rank = [0] * size

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: int, right: int) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root == right_root:
            return
        if self.rank[left_root] < self.rank[right_root]:
            left_root, right_root = right_root, left_root
        self.parent[right_root] = left_root
        if self.rank[left_root] == self.rank[right_root]:
            self.rank[left_root] += 1


def _build_groups(findings: list[dict[str, Any]]) -> list[list[int]]:
    """Build connected groups satisfying file, line-proximity and identity rules."""
    union_find = _UnionFind(len(findings))
    records: list[tuple[tuple[str | None, set[str], set[str]], tuple[int, int] | None]] = []
    by_file: dict[str, list[int]] = {}

    for index, finding in enumerate(findings):
        identity = _finding_identity(finding)
        line_range = _line_range(finding)
        records.append((identity, line_range))
        file_key = identity[0]
        # Findings with no usable file or line range cannot safely be deduplicated.
        if file_key is not None and line_range is not None:
            by_file.setdefault(file_key, []).append(index)

    for indexes in by_file.values():
        indexes.sort(key=lambda idx: (records[idx][1][0], records[idx][1][1], idx))  # type: ignore[index]
        for position, left_index in enumerate(indexes):
            left_identity, left_range = records[left_index]
            assert left_range is not None
            for right_index in indexes[position + 1:]:
                right_identity, right_range = records[right_index]
                assert right_range is not None
                # Since records are sorted by start line, later intervals cannot
                # be within three lines once their start is beyond this boundary.
                if right_range[0] > left_range[1] + MAX_LINE_GAP:
                    break
                if (_ranges_are_near(left_range, right_range)
                        and _same_vulnerability(left_identity, right_identity)):
                    union_find.union(left_index, right_index)

    grouped: dict[int, list[int]] = {}
    for index in range(len(findings)):
        grouped.setdefault(union_find.find(index), []).append(index)
    return sorted(grouped.values(), key=lambda group: min(group))


# ---------------------------------------------------------------------------
# 3. MERGING AND RANKING
# ---------------------------------------------------------------------------
def _positive_count(value: Any) -> int:
    """Return a valid positive merged_count, defaulting ordinary findings to 1."""
    if isinstance(value, bool):
        return 1
    if isinstance(value, int) and value > 0:
        return value
    return 1


def _set_canonical_location(merged: dict[str, Any], records: list[dict[str, Any]]) -> None:
    """Expose path and line aliases through the canonical report field names."""
    file_key = next(
        (_normalise_file(_first_present(record, FILE_KEYS))
         for record in records
         if _normalise_file(_first_present(record, FILE_KEYS)) is not None),
        None,
    )
    if file_key is not None:
        merged["file"] = file_key

    valid_ranges = [line_range for record in records
                    if (line_range := _line_range(record)) is not None]
    if valid_ranges:
        min_start = min(item[0] for item in valid_ranges)
        max_end = max(item[1] for item in valid_ranges)
        merged["line_start"] = min_start
        merged["line_end"] = max_end
        for key in ("start_line", "start", "line", "line_number"):
            if key in merged:
                merged[key] = min_start
        for key in ("end_line", "end"):
            if key in merged:
                merged[key] = max_end


def _merge_group(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge one connected group while retaining the strongest/useful fields."""
    if len(records) == 1:
        merged = dict(records[0])
        _set_canonical_location(merged, records)
        return merged

    representative = max(records, key=_representative_score)
    merged = dict(representative)
    _set_canonical_location(merged, records)

    confidence_values = [_confidence_value(record) for record in records
                         if record.get("confidence") is not None]
    if confidence_values:
        merged["confidence"] = max(confidence_values)

    strongest_severity_record = max(records, key=_severity_value)
    if strongest_severity_record.get("severity") is not None:
        merged["severity"] = strongest_severity_record.get("severity")

    if any(_is_confirmed(record) for record in records):
        merged["verified"] = "confirmed"

    # The longest explanation is retained independently for each field, so a
    # shorter reasoning string cannot replace a more complete one (or vice versa).
    for key in ("description", "reasoning", "recommendation", "remediation", "fix"):
        best_text = _longest_text(records, key)
        if best_text is not None:
            merged[key] = best_text

    all_classes = sorted(set().union(*(
        _all_normalised_values(record, CLASS_KEYS) for record in records
    )))
    all_cwes = sorted(set().union(*(
        _all_normalised_values(record, CWE_KEYS, uppercase=True)
        for record in records
    )))
    if len(all_classes) > 1:
        merged["vuln_classes"] = all_classes
    if len(all_cwes) > 1:
        merged["cwes"] = all_cwes

    # Preserve every distinct evidence/trace item alongside the representative's
    # original fields. This avoids silently discarding supporting material.
    evidence_items = _collect_values(
        records, ("evidence", "proof", "code_evidence", "merged_evidence")
    )
    if evidence_items:
        merged["merged_evidence"] = evidence_items

    trace_items = _collect_values(
        records, ("tool_trace", "tool_traces", "trace", "traces", "merged_tool_traces")
    )
    if trace_items:
        merged["merged_tool_traces"] = trace_items

    finding_ids = _collect_values(records, ("id", "finding_id", "merged_finding_ids"))
    if finding_ids:
        merged["merged_finding_ids"] = finding_ids

    # Preserve the count of original findings when already-merged records are
    # passed through this function again.
    merged["merged_count"] = sum(
        _positive_count(record.get("merged_count")) for record in records
    )
    return merged


def _rank_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    """Confirmed first, then confidence desc, severity desc, deterministic ties."""
    line_range = _line_range(finding)
    file_name = _normalise_file(_first_present(finding, FILE_KEYS)) or ""
    vuln_classes = sorted(_all_normalised_values(finding, CLASS_KEYS))
    cwes = sorted(_all_normalised_values(finding, CWE_KEYS, uppercase=True))
    description = str(finding.get("description", "")).casefold()
    return (
        0 if _is_confirmed(finding) else 1,
        -_confidence_value(finding),
        -_severity_value(finding),
        file_name,
        line_range[0] if line_range else math.inf,
        ",".join(vuln_classes),
        ",".join(cwes),
        description,
    )


def merge_and_rank(findings: list[dict]) -> list[dict]:
    """Deduplicate nearby findings from the same file and rank the results.

    Merge rule:
      * Same normalized file.
      * Line intervals intersect OR are separated by at most three lines.
      * At least one vuln_class OR one CWE value is shared.

    Merged fields:
      * line_start/line_end span the complete merged interval.
      * confidence is the highest numeric confidence.
      * severity is the strongest known severity.
      * verified becomes "confirmed" if any member is confirmed.
      * description/reasoning (and remediation text fields) keep the longest text.
      * Distinct evidence, traces and IDs are retained in merged_* metadata fields.

    The input list and its dictionaries are not modified.
    Findings without a usable file or line range are retained as standalone records.
    Invalid top-level input or non-dictionary entries raise TypeError rather than
    being silently discarded.
    """
    if not isinstance(findings, list):
        raise TypeError("findings must be a list of dictionaries")
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise TypeError(f"findings[{index}] must be a dictionary")

    if not findings:
        return []

    groups = _build_groups(findings)
    merged = [_merge_group([findings[index] for index in group]) for group in groups]
    merged.sort(key=_rank_key)
    return merged


# ---------------------------------------------------------------------------
# 4. INDEPENDENT SELF-TESTS
# ---------------------------------------------------------------------------
def _self_test() -> int:
    total = 0
    failures: list[str] = []

    def check(condition: bool, description: str) -> None:
        nonlocal total
        total += 1
        label = "PASS" if condition else "FAIL"
        print(f"[{label}] {description}")
        if not condition:
            failures.append(description)

    # Roadmap acceptance test: four nearby findings must become one finding.
    sample = [
        {
            "id": "F-1", "file": "src/demo.c", "line_start": 10, "line_end": 12,
            "vuln_class": "memory", "cwe": "CWE-787", "confidence": 0.71,
            "severity": "medium", "verified": "unverified",
            "description": "Short buffer copy description.",
            "reasoning": "Initial reasoning.", "evidence": "strcpy(buf, input);",
            "tool_trace": [{"tool": "grep", "result": "strcpy"}],
        },
        {
            "id": "F-2", "file": "src/demo.c", "line_start": 12, "line_end": 15,
            "vuln_class": "MEMORY", "cwe": "CWE-787", "confidence": 0.86,
            "severity": "high", "verified": "rejected",
            "description": "A more detailed description of the unbounded copy and its potential impact.",
            "reasoning": "A more detailed reasoning that explains the source, the sink and why the destination buffer may be too small.",
            "evidence": "The input can exceed the destination buffer capacity.",
            "tool_trace": [{"tool": "get_function", "result": "copy path"}],
        },
        {
            "id": "F-3", "file": "src/demo.c", "line_start": 18, "line_end": 20,
            "vuln_class": "memory", "cwe": "CWE-787", "confidence": 0.94,
            "severity": "critical", "verified": "confirmed",
            "description": "A detailed description that should remain in the merged record.",
            "reasoning": "The judge confirmed the unbounded write after inspecting the full function and its caller context.",
            "recommendation": "Use a capacity-aware operation and validate the input length before writing to the destination buffer.",
            "evidence": "The destination is a fixed-size stack buffer.",
        },
        {
            "id": "F-4", "file": "src/demo.c", "line_start": 23, "line_end": 24,
            "vuln_class": "memory", "cwe": "CWE-787", "confidence": 0.90,
            "severity": "low", "verified": "pending",
            "description": "Another related observation.",
            "reasoning": "Supporting reasoning from a nearby finding.",
        },
    ]
    original_snapshot = json.dumps(sample, ensure_ascii=False, sort_keys=True)
    merged = merge_and_rank(sample)

    check(len(merged) == 1, "four nearby findings are merged into one")
    combined = merged[0]
    check(combined.get("merged_count") == 4, "merged_count records all four source findings")
    check((combined.get("line_start"), combined.get("line_end")) == (10, 24),
          "merged line interval spans the earliest and latest lines")
    check(combined.get("confidence") == 0.94, "highest confidence is retained")
    check(combined.get("severity") == "critical", "highest severity is retained")
    check(combined.get("verified") == "confirmed", "confirmed status wins during merging")
    check(combined.get("description") == sample[1]["description"],
          "longest description is retained")
    check(combined.get("reasoning") == sample[1]["reasoning"],
          "longest reasoning is retained")
    check(len(combined.get("merged_evidence", [])) == 3,
          "distinct evidence from merged findings is retained")
    check(len(combined.get("merged_tool_traces", [])) == 2,
          "distinct tool traces from merged findings are retained")
    check(set(combined.get("merged_finding_ids", [])) == {"F-1", "F-2", "F-3", "F-4"},
          "source finding IDs are retained")
    check(json.dumps(sample, ensure_ascii=False, sort_keys=True) == original_snapshot,
          "input findings are not mutated")

    # Exact three-line gap is included; four-line gap is not.
    gap_three = [
        {"file": "a.c", "line_start": 1, "line_end": 2, "cwe": "CWE-120"},
        {"file": "a.c", "line_start": 5, "line_end": 6, "cwe": "CWE-120"},
    ]
    check(len(merge_and_rank(gap_three)) == 1, "a gap of exactly three lines is merged")
    gap_four = [
        {"file": "a.c", "line_start": 1, "line_end": 2, "cwe": "CWE-120"},
        {"file": "a.c", "line_start": 6, "line_end": 7, "cwe": "CWE-120"},
    ]
    check(len(merge_and_rank(gap_four)) == 2, "a gap of four lines is not merged")

    # Same vulnerability but different file must remain separate.
    different_files = [
        {"file": "a.c", "line": 10, "vuln_class": "memory"},
        {"file": "b.c", "line": 10, "vuln_class": "memory"},
    ]
    check(len(merge_and_rank(different_files)) == 2, "findings from different files are not merged")

    # Same file/lines but different class AND different CWE must remain separate.
    different_identity = [
        {"file": "a.c", "line": 10, "vuln_class": "memory", "cwe": "CWE-787"},
        {"file": "a.c", "line": 10, "vuln_class": "injection", "cwe": "CWE-89"},
    ]
    check(len(merge_and_rank(different_identity)) == 2,
          "different vuln_class and CWE are not merged")

    # CWE equality alone is sufficient even when vuln_class differs.
    same_cwe = [
        {"file": "a.c", "line_start": 20, "line_end": 21,
         "vuln_class": "memory", "cwe": "CWE-120"},
        {"file": "a.c", "line_start": 22, "line_end": 23,
         "vuln_class": "integer", "cwe": "cwe-120"},
    ]
    cwe_merged = merge_and_rank(same_cwe)
    check(len(cwe_merged) == 1 and set(cwe_merged[0].get("vuln_classes", [])) == {"integer", "memory"},
          "matching CWE merges findings and preserves distinct vuln classes")

    # vuln_class equality alone is sufficient when CWE differs.
    same_class = [
        {"file": "a.c", "line_start": 30, "line_end": 31,
         "vuln_class": "memory", "cwe": "CWE-120"},
        {"file": "a.c", "line_start": 32, "line_end": 33,
         "vuln_class": "MEMORY", "cwe": "CWE-787"},
    ]
    class_merged = merge_and_rank(same_class)
    check(len(class_merged) == 1 and len(class_merged[0].get("cwes", [])) == 2,
          "matching vuln_class merges findings and preserves distinct CWEs")

    # File and line fields can use common aliases.
    aliases = [
        {"filename": "./src\\same.c", "start_line": "40", "end_line": "41", "cwe_id": "CWE-120"},
        {"file": "src/same.c", "line": 44, "cwe": "CWE-120"},
    ]
    alias_result = merge_and_rank(aliases)
    check(len(alias_result) == 1, "common file/line/CWE aliases are normalized")
    check(alias_result[0].get("file") == "src/same.c"
          and (alias_result[0].get("line_start"), alias_result[0].get("line_end")) == (40, 44),
          "merged alias locations are exposed through canonical file/line fields")

    # The plural class/CWE metadata generated by a prior merge must participate
    # in later merge passes instead of losing identity information.
    first_pass = merge_and_rank([
        {"id": "A", "file": "chain.c", "line": 1,
         "vuln_class": "memory", "cwe": "CWE-787",
         "evidence": "proof-A", "tool_trace": [{"tool": "grep", "id": "A"}]},
        {"id": "B", "file": "chain.c", "line": 2,
         "vuln_class": "integer", "cwe": "CWE-787",
         "evidence": "proof-B", "tool_trace": [{"tool": "grep", "id": "B"}]},
    ])
    second_pass = merge_and_rank(first_pass + [
        {"id": "C", "file": "chain.c", "line": 3,
         "vuln_class": "integer", "cwe": "CWE-190"},
    ])
    check(len(second_pass) == 1 and second_pass[0].get("merged_count") == 3
          and set(second_pass[0].get("merged_finding_ids", [])) == {"A", "B", "C"}
          and set(second_pass[0].get("merged_evidence", [])) == {"proof-A", "proof-B"}
          and len(second_pass[0].get("merged_tool_traces", [])) == 2,
          "previously merged identities, counts, evidence and traces survive a later merge pass")

    # A transitive chain is one connected duplicate group.
    chain = [
        {"id": "A", "file": "chain.c", "line_start": 1, "line_end": 2, "cwe": "CWE-120"},
        {"id": "B", "file": "chain.c", "line_start": 5, "line_end": 6, "cwe": "CWE-120"},
        {"id": "C", "file": "chain.c", "line_start": 9, "line_end": 10, "cwe": "CWE-120"},
    ]
    chain_result = merge_and_rank(chain)
    check(len(chain_result) == 1 and chain_result[0].get("merged_count") == 3
          and (chain_result[0].get("line_start"), chain_result[0].get("line_end")) == (1, 10),
          "transitively connected nearby findings are merged as one group")

    # Missing locations are retained rather than guessed or silently discarded.
    no_location = [
        {"vuln_class": "memory", "cwe": "CWE-787", "confidence": 0.4},
        {"vuln_class": "memory", "cwe": "CWE-787", "confidence": 0.5},
    ]
    check(len(merge_and_rank(no_location)) == 2, "findings without file/line data remain separate")
    check(merge_and_rank([]) == [], "empty input returns an empty list")

    # Ranking: confirmed beats higher-confidence unconfirmed; then confidence;
    # then severity for equal confidence.
    ranking = [
        {"id": "unconfirmed-high", "file": "z.c", "line": 1,
         "confidence": 0.99, "severity": "critical", "verified": "pending"},
        {"id": "confirmed-low", "file": "a.c", "line": 1,
         "confidence": 0.20, "severity": "low", "verified": "confirmed"},
        {"id": "confirmed-high", "file": "b.c", "line": 1,
         "confidence": 0.90, "severity": "medium", "verified": "confirmed"},
        {"id": "confirmed-high-severity", "file": "c.c", "line": 1,
         "confidence": 0.90, "severity": "critical", "verified": "confirmed"},
    ]
    ranked = merge_and_rank(ranking)
    check([item["id"] for item in ranked] == [
        "confirmed-high-severity", "confirmed-high", "confirmed-low", "unconfirmed-high"
    ], "ranking uses confirmed, confidence descending, then severity descending")

    severity_order = [
        {"id": "low", "file": "sev.c", "line": 1, "confidence": 0.8,
         "severity": "low", "verified": "confirmed"},
        {"id": "medium", "file": "sev.c", "line": 2, "confidence": 0.8,
         "severity": "medium", "verified": "confirmed"},
        {"id": "high", "file": "sev.c", "line": 3, "confidence": 0.8,
         "severity": "high", "verified": "confirmed"},
        {"id": "critical", "file": "sev.c", "line": 4, "confidence": 0.8,
         "severity": "critical", "verified": "confirmed"},
    ]
    check([item["id"] for item in merge_and_rank(severity_order)] ==
          ["critical", "high", "medium", "low"],
          "all four severity levels follow critical > high > medium > low")

    # Bad inputs fail loudly rather than silently deleting findings.
    bad_list_rejected = False
    try:
        merge_and_rank(None)  # type: ignore[arg-type]
    except TypeError:
        bad_list_rejected = True
    check(bad_list_rejected, "invalid top-level input raises TypeError")

    bad_item_rejected = False
    try:
        merge_and_rank([{"file": "a.c"}, "not-a-dict"])  # type: ignore[list-item]
    except TypeError:
        bad_item_rejected = True
    check(bad_item_rejected, "non-dictionary finding raises TypeError")

    print()
    if failures:
        print(f"Self-test: {len(failures)}/{total} failed.")
        for failure in failures:
            print(f"  - {failure}")
        return 1

    print(f"Self-test: {total}/{total} passed.")
    print("All merge.py tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
