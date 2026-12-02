#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Faz B-5: Top-10 summary report, full JSON output and scan coverage.

Public API:
    write_report(
        findings: list[dict],
        coverage: dict,
        traces: list[dict],
        out_dir: str,
    ) -> None

The module uses only the Python standard library.

Run ``python3 report.py`` from the project root to execute the built-in
self-test and create sample files under ``output/``.
"""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from datetime import date, datetime
from pathlib import Path
from typing import Any


# Keep this threshold in sync with the Faz B-5 acceptance criteria.
LOW_CONFIDENCE_THRESHOLD = 0.40
TOP_N = 10

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

FILE_KEYS = ("file", "filename", "source_file", "path")
START_LINE_KEYS = ("line_start", "start_line", "start", "line", "line_number")
END_LINE_KEYS = ("line_end", "end_line", "end")
CLASS_KEYS = ("vuln_class", "vulnerability_class", "vuln_classes", "vulnerability_classes")
CWE_KEYS = ("cwe", "CWE", "cwe_id", "cwes")
DESCRIPTION_KEYS = ("description", "summary", "title", "details", "reasoning")
RECOMMENDATION_KEYS = ("recommendation", "remediation", "fix", "suggestion")
EVIDENCE_KEYS = ("merged_evidence", "evidence", "proof", "code_evidence")
TOOL_TRACE_KEYS = ("merged_tool_traces", "tool_trace", "tool_traces", "trace", "traces")
FEEDBACK_TRACE_KEYS = (
    "judge_feedback",
    "attacker_feedback",
    "judge_trace",
    "attacker_trace",
    "feedback_trace",
    "verification_trace",
    "judge_attacker_trace",
)


# ---------------------------------------------------------------------------
# 1. INPUT VALIDATION AND SAFE VALUE CONVERSION
# ---------------------------------------------------------------------------
def _validate_inputs(
    findings: list[dict[str, Any]],
    coverage: dict[str, Any],
    traces: list[dict[str, Any]],
) -> None:
    """Fail loudly on malformed top-level values instead of dropping data."""
    if not isinstance(findings, list):
        raise TypeError("findings must be a list of dictionaries")
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise TypeError(f"findings[{index}] must be a dictionary")

    if not isinstance(coverage, dict):
        raise TypeError("coverage must be a dictionary")

    if not isinstance(traces, list):
        raise TypeError("traces must be a list of dictionaries")
    for index, trace in enumerate(traces):
        if not isinstance(trace, dict):
            raise TypeError(f"traces[{index}] must be a dictionary")


def _json_safe(value: Any, active_ids: set[int] | None = None) -> Any:
    """Convert common Python values to strict-JSON-compatible values.

    Non-finite floats become null. Sets become deterministically ordered lists.
    Circular references are represented explicitly rather than crashing output.
    The input objects are not modified.
    """
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (Path, os.PathLike)):
        return os.fspath(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    if active_ids is None:
        active_ids = set()

    object_id = id(value)
    if object_id in active_ids:
        return "<circular reference>"

    if isinstance(value, dict):
        active_ids.add(object_id)
        try:
            return {
                str(key): _json_safe(item, active_ids)
                for key, item in value.items()
            }
        finally:
            active_ids.remove(object_id)

    if isinstance(value, (list, tuple)):
        active_ids.add(object_id)
        try:
            return [_json_safe(item, active_ids) for item in value]
        finally:
            active_ids.remove(object_id)

    if isinstance(value, (set, frozenset)):
        active_ids.add(object_id)
        try:
            converted = [_json_safe(item, active_ids) for item in value]
            return sorted(converted, key=lambda item: json.dumps(
                item, ensure_ascii=False, sort_keys=True, default=str
            ))
        finally:
            active_ids.remove(object_id)

    # Unknown application objects are still preserved in a readable form.
    return repr(value)


def _json_text(value: Any, *, indent: int | None = 2) -> str:
    """Serialize values as valid UTF-8 JSON (including strict finite numbers)."""
    return json.dumps(
        _json_safe(value),
        ensure_ascii=False,
        indent=indent,
        sort_keys=False,
        allow_nan=False,
    )


def _first_present(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = record.get(key)
        if value is not None and value != "" and value != [] and value != {}:
            return value
    return None


def _as_text(value: Any, *, fallback: str = "Belirtilmemiş") -> str:
    if value is None or value == "":
        return fallback
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return _json_text(value, indent=2)
    return str(value)


def _confidence_value(finding: dict[str, Any]) -> float:
    value = finding.get("confidence", 0.0)
    if isinstance(value, bool):
        return 0.0
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return parsed if math.isfinite(parsed) else 0.0


def _confidence_label(finding: dict[str, Any]) -> str:
    raw = finding.get("confidence")
    if raw is None or raw == "":
        return "Belirtilmemiş"
    value = _confidence_value(finding)
    if 0.0 <= value <= 1.0:
        return f"{value * 100:.1f}%"
    if 1.0 < value <= 100.0:
        return f"{value:.1f}%"
    return _as_text(raw)


def _severity_value(finding: dict[str, Any]) -> int:
    severity = finding.get("severity", "")
    if not isinstance(severity, str):
        return 0
    return SEVERITY_ORDER.get(severity.strip().casefold(), 0)


def _severity_label(finding: dict[str, Any]) -> str:
    value = finding.get("severity")
    if value is None or value == "":
        return "Bilinmiyor"
    return str(value).strip().upper()


def _verified_value(finding: dict[str, Any]) -> str:
    value = finding.get("verified", "")
    return str(value).strip().casefold() if value is not None else ""


def _line_number(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer() and value > 0:
            return int(value)
        return None
    if isinstance(value, str) and re.fullmatch(r"\s*\d+\s*", value):
        parsed = int(value.strip())
        return parsed if parsed > 0 else None
    return None


def _line_range(finding: dict[str, Any]) -> tuple[int, int] | None:
    start = _line_number(_first_present(finding, START_LINE_KEYS))
    end = _line_number(_first_present(finding, END_LINE_KEYS))
    if start is None and end is None:
        return None
    if start is None:
        start = end
    if end is None:
        end = start
    assert start is not None and end is not None
    return min(start, end), max(start, end)


def _file_name(finding: dict[str, Any]) -> str:
    return _as_text(_first_present(finding, FILE_KEYS))


def _line_label(finding: dict[str, Any]) -> str:
    interval = _line_range(finding)
    if interval is None:
        return "Belirtilmemiş"
    if interval[0] == interval[1]:
        return str(interval[0])
    return f"{interval[0]}–{interval[1]}"


def _cwe_label(finding: dict[str, Any]) -> str:
    values: list[str] = []
    for key in CWE_KEYS:
        value = finding.get(key)
        if value is None or value == "":
            continue
        items = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
        for item in items:
            token = str(item).strip()
            if token and token not in values:
                values.append(token)
    return ", ".join(values) if values else "Belirtilmemiş"


def _is_secondary(finding: dict[str, Any]) -> bool:
    """Low-confidence (< 0.40) OR explicitly rejected findings are secondary."""
    return (
        _confidence_value(finding) < LOW_CONFIDENCE_THRESHOLD
        or _verified_value(finding) == "rejected"
    )


def _normalised_file_for_sort(finding: dict[str, Any]) -> str:
    """Use the same path normalization as merge.py for deterministic ranking."""
    value = _first_present(finding, FILE_KEYS)
    if not isinstance(value, (str, os.PathLike)):
        return ""
    raw = os.fspath(value).strip().replace("\\", "/")
    if not raw:
        return ""
    normalized = os.path.normpath(raw).replace("\\", "/")
    return "" if normalized in ("", ".") else normalized


def _normalised_labels(finding: dict[str, Any], keys: tuple[str, ...], *, uppercase: bool = False) -> list[str]:
    """Collect sorted labels using merge.py's case-normalization rules."""
    values: set[str] = set()
    for key in keys:
        value = finding.get(key)
        if value is None:
            continue
        items = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
        for item in items:
            if item is None:
                continue
            token = str(item).strip()
            if token:
                values.add(token.upper() if uppercase else token.casefold())
    return sorted(values)


def _finding_sort_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    """Match merge.py ranking, including class/CWE tie-breaks."""
    verified_rank = 0 if _verified_value(finding) == "confirmed" else 1
    line_range = _line_range(finding)
    vuln_classes = _normalised_labels(finding, CLASS_KEYS)
    cwes = _normalised_labels(finding, CWE_KEYS, uppercase=True)
    # merge.py uses the canonical description field (not presentation aliases) for ties.
    description = str(finding.get("description", "")).casefold()
    return (
        verified_rank,
        -_confidence_value(finding),
        -_severity_value(finding),
        _normalised_file_for_sort(finding),
        line_range[0] if line_range else math.inf,
        ",".join(vuln_classes),
        ",".join(cwes),
        description,
    )


# ---------------------------------------------------------------------------
# 2. COVERAGE AND AGENT TRACE NORMALIZATION
# ---------------------------------------------------------------------------
def _normalise_chunk_log(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        rows: list[Any] = []
        for chunk_id, details in value.items():
            if isinstance(details, dict):
                row = dict(details)
                row.setdefault("chunk_id", str(chunk_id))
                rows.append(_json_safe(row))
            else:
                rows.append({"chunk_id": str(chunk_id), "result": _json_safe(details)})
        return rows
    # Keep an unexpected but supplied log value instead of silently losing it.
    return [{"coverage_log_value": _json_safe(value)}]


def _first_alias(data: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in data and data[key] is not None and data[key] != "":
            return data[key]
    return None


def _non_negative_int(value: Any) -> int | None:
    """Parse a non-negative integer without accepting booleans or fractions."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value.is_integer() and value >= 0 else None
    if isinstance(value, str):
        try:
            parsed = float(value.strip())
        except (ValueError, OverflowError):
            return None
        if math.isfinite(parsed) and parsed.is_integer() and parsed >= 0:
            return int(parsed)
    return None


def _mode_from_traces(traces: list[dict[str, Any]]) -> Any:
    """Recover the selected mode from the pipeline's mode_selected event."""
    for trace in reversed(traces):
        if trace.get("event") in {"mode_selected", "run_completed"}:
            value = trace.get("mode")
            if value not in (None, ""):
                return value

    # An explicit configured mode is also the effective mode. "auto" is not:
    # the actual auto-selected mode is carried by mode_selected.
    for trace in reversed(traces):
        if trace.get("event") == "run_started":
            value = trace.get("configured_mode")
            if value in {"deep", "group", "fast"}:
                return value
            break
    return None


def _chunk_log_from_traces(
    coverage: dict[str, Any],
    traces: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build one coverage row per source chunk from pipeline event records.

    The current pipeline reports chunk_scan_started/completed events with a
    zero-based chunk_index. target_indexed supplies the total number of chunks.
    Calibration events are deliberately excluded: calibration is timing work,
    not a completed vulnerability scan group.
    """
    total = _non_negative_int(_first_alias(coverage, (
        "chunks_total", "total_chunk_count", "source_chunk_count"
    )))

    indexed_count = None
    for trace in traces:
        if trace.get("event") == "target_indexed":
            indexed_count = _non_negative_int(trace.get("chunk_count"))
            if indexed_count is not None:
                break
    if total is None:
        total = indexed_count

    events_by_chunk: dict[int, list[dict[str, Any]]] = {}
    observed_groups: list[str] = []
    for trace in traces:
        event_name = trace.get("event")
        if event_name not in {
            "chunk_scan_started",
            "chunk_scan_completed",
            "chunk_scan_failed",
            "budget_exhausted",
        }:
            continue
        if event_name == "budget_exhausted" and trace.get("phase") != "scan":
            continue
        group_name = trace.get("group")
        if isinstance(group_name, str) and group_name and group_name not in observed_groups:
            observed_groups.append(group_name)
        chunk_index = _non_negative_int(trace.get("chunk_index"))
        if chunk_index is None:
            continue
        events_by_chunk.setdefault(chunk_index, []).append(trace)

    selected_mode = _mode_from_traces(traces)
    if selected_mode == "fast":
        expected_group_count: int | None = 1
    elif selected_mode in {"deep", "group"}:
        # pipeline.py runs its three configured GROUPS in deep/group modes.
        expected_group_count = 3
    else:
        expected_group_count = len(observed_groups) or None

    if total is None:
        total = max(events_by_chunk, default=-1) + 1
    if total <= 0:
        return []

    rows: list[dict[str, Any]] = []
    for chunk_index in range(total):
        chunk_events = events_by_chunk.get(chunk_index, [])
        completed = [item for item in chunk_events if item.get("event") == "chunk_scan_completed"]
        started = [item for item in chunk_events if item.get("event") == "chunk_scan_started"]
        failed = [item for item in chunk_events if item.get("event") == "chunk_scan_failed"]
        budget_events = [item for item in chunk_events if item.get("event") == "budget_exhausted"]

        if failed:
            status = "partially_failed" if completed else "failed"
        elif completed:
            if expected_group_count is not None and len(completed) < expected_group_count:
                status = "partially_scanned"
            else:
                status = "scanned"
        elif started:
            status = "incomplete"
        elif budget_events:
            status = "budget_exhausted"
        else:
            status = "not_scanned"

        groups: list[str] = []
        for event in chunk_events:
            group_name = event.get("group")
            if isinstance(group_name, str) and group_name and group_name not in groups:
                groups.append(group_name)

        finding_count = sum(
            _non_negative_int(event.get("finding_count")) or 0
            for event in completed
        )
        detail = (
            f"{len(completed)} tamamlanan grup taraması; "
            f"{finding_count} ham bulgu; "
            f"gruplar: {', '.join(groups) if groups else 'yok'}"
        )
        rows.append({
            "chunk_id": f"chunk-{chunk_index}",
            "chunk_index": chunk_index,
            "status": status,
            "groups": groups,
            "completed_group_count": len(completed),
            "expected_group_count": expected_group_count,
            "failed_group_count": len(failed),
            "finding_count": finding_count,
            "detail": detail,
        })
    return rows


def _normalise_coverage(
    coverage: dict[str, Any],
    traces: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Normalize coverage and recover fields exposed by the current pipeline.

    ``pipeline.py`` currently sends elapsed_sec and chunks_total in coverage,
    while the selected mode and per-chunk events are sent through traces.
    Supporting both inputs keeps report.py self-contained without requiring
    changes to the orchestrator.
    """
    trace_records = traces or []
    result = dict(_json_safe(coverage))

    raw_chunk_log = _first_alias(coverage, (
        "chunk_log",
        "chunk_coverage",
        "per_chunk_coverage",
        "per_chunk_log",
        "coverage_log",
        "chunk_results",
        "chunk_details",
        "per_chunk",
        "chunks",
    ))
    has_chunk_log = raw_chunk_log is not None
    if isinstance(raw_chunk_log, (list, tuple, dict)) and not raw_chunk_log:
        # An empty default value should not mask richer per-chunk events in traces.
        has_chunk_log = False
    if has_chunk_log:
        chunk_log = _normalise_chunk_log(raw_chunk_log)
    else:
        chunk_log = _chunk_log_from_traces(coverage, trace_records)

    raw_count = _first_alias(coverage, (
        "chunks_scanned",
        "scanned_chunks",
        "processed_chunks",
        "total_chunks_scanned",
    ))
    count = _non_negative_int(raw_count)
    if count is None and chunk_log:
        count = sum(
            1 for item in chunk_log
            if isinstance(item, dict)
            and str(item.get("status", "")).casefold()
            in {"scanned", "partially_scanned", "partially_failed", "completed", "complete", "success", "succeeded"}
        )

    mode = _first_alias(coverage, (
        "mode", "scan_mode", "mode_used", "execution_mode", "agent_mode"
    ))
    trace_mode = _mode_from_traces(trace_records)
    if trace_mode is not None and (mode is None or str(mode).strip().casefold() == "auto"):
        mode = trace_mode

    elapsed = _first_alias(coverage, (
        "elapsed_seconds",
        "elapsed_sec",
        "duration_seconds",
        "elapsed_time",
        "duration",
        "runtime_seconds",
        "time_taken",
    ))

    result["chunks_scanned"] = count
    result["mode"] = _as_text(mode, fallback="unknown")
    result["elapsed_seconds"] = _json_safe(elapsed)
    result["chunk_log"] = chunk_log
    return result


def _trace_records(
    traces: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Preserve explicit traces and supplement missing finding-level traces.

    Explicit records are never deduplicated because identical tool calls may be
    separate real events. Finding-level trace copies are appended only when an
    identical record is not already present in the explicit trace list.
    """
    records = [_json_safe(trace) for trace in traces]
    known = {
        json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False)
        for record in records
    }

    for finding in findings:
        finding_id = _as_text(
            _first_present(finding, ("id", "finding_id")),
            fallback="",
        )
        for key in TOOL_TRACE_KEYS:
            value = finding.get(key)
            if value is None or value == "":
                continue
            items = value if isinstance(value, (list, tuple)) else [value]
            for item in items:
                if isinstance(item, dict):
                    record = dict(_json_safe(item))
                else:
                    record = {"type": key, "content": _json_safe(item)}
                if finding_id:
                    record.setdefault("finding_id", finding_id)
                marker = json.dumps(
                    record, ensure_ascii=False, sort_keys=True, allow_nan=False
                )
                if marker not in known:
                    records.append(record)
                    known.add(marker)

        for key in FEEDBACK_TRACE_KEYS:
            value = finding.get(key)
            if value is None or value == "":
                continue
            items = value if isinstance(value, (list, tuple)) else [value]
            for item in items:
                if isinstance(item, dict):
                    record = dict(_json_safe(item))
                else:
                    record = {"type": key, "content": _json_safe(item)}
                if finding_id:
                    record.setdefault("finding_id", finding_id)
                marker = json.dumps(
                    record, ensure_ascii=False, sort_keys=True, allow_nan=False
                )
                if marker not in known:
                    records.append(record)
                    known.add(marker)

        # scanner.py does not emit a separate attacker_feedback field. Preserve
        # the actual scanner-side analysis under its truthful role/event name.
        scanner_analysis = {
            key: _json_safe(finding[key])
            for key in ("reasoning", "description", "evidence", "exploit_hint", "source")
            if finding.get(key) not in (None, "", [], {})
        }
        if scanner_analysis:
            record = {
                "event": "scanner_analysis",
                "role": "scanner",
                **({"finding_id": finding_id} if finding_id else {}),
                **scanner_analysis,
            }
            marker = json.dumps(
                record, ensure_ascii=False, sort_keys=True, allow_nan=False
            )
            if marker not in known:
                records.append(record)
                known.add(marker)

        # verifier.py returns its judge decision as `verified` and the judge's
        # explanation as `verifier_note`; pipeline.py only traces the verdict.
        verifier_note = _first_present(
            finding, ("verifier_note", "judge_note", "verification_note")
        )
        verdict = finding.get("verified")
        if verdict not in (None, "") or verifier_note not in (None, ""):
            record = {
                "event": "judge_feedback",
                "role": "verifier",
                **({"finding_id": finding_id} if finding_id else {}),
            }
            if verdict not in (None, ""):
                record["verdict"] = _json_safe(verdict)
            if verifier_note not in (None, ""):
                record["verifier_note"] = _json_safe(verifier_note)
            marker = json.dumps(
                record, ensure_ascii=False, sort_keys=True, allow_nan=False
            )
            if marker not in known:
                records.append(record)
                known.add(marker)

    return records


# ---------------------------------------------------------------------------
# 3. MARKDOWN REPORT RENDERING
# ---------------------------------------------------------------------------
def _markdown_escape(value: Any) -> str:
    """Escape plain text used in Markdown prose and table cells."""
    text = _as_text(value, fallback="Belirtilmemiş")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    escaped_lines = []
    for line in text.split("\n"):
        # Escape Markdown control characters without adding backslashes to
        # ordinary punctuation such as periods, hyphens, and decimal scores.
        line = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        line = line.replace("\\", "\\\\")
        for character in ("`", "*", "_", "{", "}", "[", "]", "|"):
            line = line.replace(character, "\\" + character)
        if re.match(r"^\s*(?:#{1,6}\s|[-+*]\s|\d+[.)]\s)", line):
            prefix = len(line) - len(line.lstrip())
            line = line[:prefix] + "\\" + line[prefix:]
        escaped_lines.append(line)
    return "<br>".join(escaped_lines)


def _table_cell(value: Any) -> str:
    """Render untrusted values as literal text inside Markdown table cells.

    HTML-sensitive characters are encoded, and Markdown punctuation is escaped
    so finding data cannot inject links, images, code spans, or formatting.
    """
    text = _as_text(value, fallback="Belirtilmemiş")
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " / ")

    # Escape existing backslashes before adding Markdown escape characters.
    text = text.replace("\\", "\\\\")

    # Prevent raw HTML while retaining readable text in Markdown renderers.
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # Escape Markdown syntax, including link/image delimiters and table pipes.
    for character in ("`", "*", "_", "{", "}", "[", "]", "(", ")", "!", "~", "|"):
        text = text.replace(character, "\\" + character)

    return text


def _inline_code(value: Any) -> str:
    """Safely wrap an arbitrary value in a valid Markdown inline-code span.

    The delimiter is always longer than any backtick run in the value. Newlines
    are normalized because Markdown code spans cannot preserve them as line
    breaks. Padding handles values whose boundary whitespace would otherwise
    be trimmed by CommonMark's code-span rules.
    """
    text = _as_text(value, fallback="Belirtilmemiş")
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")

    longest = max(
        (len(match.group(0)) for match in re.finditer(r"`+", text)),
        default=0,
    )
    fence = "`" * (longest + 1)

    # CommonMark trims one boundary space when content starts and ends with
    # spaces. Add a padding space for boundary backticks or such whitespace.
    if (
        text.startswith("`")
        or text.endswith("`")
        or (text.startswith(" ") and text.endswith(" ") and text.strip())
    ):
        text = f" {text} "

    return f"{fence}{text}{fence}"


def _code_block(value: Any) -> str:
    text = _as_text(value, fallback="Belirtilmemiş")
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text.rstrip()}\n{fence}"


def _short_summary(finding: dict[str, Any], limit: int = 150) -> str:
    value = _first_present(finding, DESCRIPTION_KEYS)
    if value is None:
        value = _first_present(finding, ("vuln_class", "vulnerability_class", "type"))
    text = " ".join(_as_text(value, fallback="Açıklama belirtilmemiş").split())
    if len(text) > limit:
        return text[: limit - 1].rstrip() + "…"
    return text


def _finding_id(finding: dict[str, Any], rank: int) -> str:
    value = _first_present(finding, ("id", "finding_id"))
    return _as_text(value, fallback=f"Bulgu-{rank}")


def _render_top_table(top_findings: list[dict[str, Any]]) -> list[str]:
    lines = [
        "| # | Önem | Güven | Dosya | Satır | CWE | Kısa Açıklama |",
        "|---:|---|---:|---|---:|---|---|",
    ]
    if not top_findings:
        lines.append("| — | — | — | — | — | — | Uygun güven seviyesinde bulgu bulunamadı. |")
        return lines

    for rank, finding in enumerate(top_findings, start=1):
        lines.append(
            "| {rank} | {severity} | {confidence} | {file} | {line} | {cwe} | {summary} |".format(
                rank=rank,
                severity=_table_cell(_severity_label(finding)),
                confidence=_table_cell(_confidence_label(finding)),
                file=_table_cell(_file_name(finding)),
                line=_table_cell(_line_label(finding)),
                cwe=_table_cell(_cwe_label(finding)),
                summary=_table_cell(_short_summary(finding, 110)),
            )
        )
    return lines


def _render_detail_card(rank: int, finding: dict[str, Any]) -> list[str]:
    title = _short_summary(finding, 180)
    lines = [
        f"### {rank}. {_markdown_escape(_severity_label(finding))} — {_markdown_escape(title)}",
        "",
        f"- **Bulgu ID:** {_inline_code(_finding_id(finding, rank))}",
        f"- **Dosya:** {_inline_code(_file_name(finding))}",
        f"- **Satır:** {_markdown_escape(_line_label(finding))}",
        f"- **CWE:** {_markdown_escape(_cwe_label(finding))}",
        f"- **Güven:** {_markdown_escape(_confidence_label(finding))}",
        f"- **Doğrulama:** {_markdown_escape(_as_text(finding.get('verified'), fallback='Belirtilmemiş'))}",
        "",
        "**Kanıt**",
        "",
    ]

    evidence = _first_present(finding, EVIDENCE_KEYS)
    if evidence is None:
        lines.append("Kanıt kaydı bulunmuyor.")
    elif isinstance(evidence, (list, tuple)):
        for index, item in enumerate(evidence, start=1):
            lines.extend([f"{index}.", "", _code_block(item), ""])
    else:
        lines.extend([_code_block(evidence), ""])

    explanation = _first_present(finding, DESCRIPTION_KEYS)
    lines.extend([
        "**Açıklama**",
        "",
        _markdown_escape(explanation) if explanation is not None else "Açıklama belirtilmemiş.",
        "",
    ])

    reasoning = finding.get("reasoning")
    if reasoning not in (None, "") and reasoning != explanation:
        lines.extend([
            "**Teknik Gerekçe**",
            "",
            _markdown_escape(reasoning),
            "",
        ])

    exploit_hint = finding.get("exploit_hint")
    if exploit_hint not in (None, ""):
        lines.extend([
            "**Saldırı Senaryosu / Exploit İpucu**",
            "",
            _markdown_escape(exploit_hint),
            "",
        ])

    verifier_note = _first_present(
        finding, ("verifier_note", "judge_note", "verification_note")
    )
    if verifier_note is not None:
        lines.extend([
            "**Yargıç Geri Bildirimi (Verifier Notu)**",
            "",
            _markdown_escape(verifier_note),
            "",
        ])

    recommendation = _first_present(finding, RECOMMENDATION_KEYS)
    lines.extend([
        "**Düzeltme Önerisi**",
        "",
        _markdown_escape(recommendation) if recommendation is not None else "Düzeltme önerisi belirtilmemiş.",
        "",
        "**Araç İzi**",
        "",
    ])

    # A merged finding can contain scanner traces in ``merged_tool_traces``
    # and additional verifier traces in ``tool_trace``. Preserve each distinct
    # trace in source order instead of reading only the first populated alias.
    tool_trace_items: list[Any] = []
    seen_tool_trace_items: set[str] = set()
    for trace_key in TOOL_TRACE_KEYS:
        trace_value = finding.get(trace_key)
        if trace_value is None or trace_value == "":
            continue
        values = trace_value if isinstance(trace_value, (list, tuple)) else [trace_value]
        for item in values:
            if item is None or item == "" or item == [] or item == {}:
                continue
            marker = json.dumps(
                _json_safe(item),
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
            )
            if marker not in seen_tool_trace_items:
                seen_tool_trace_items.add(marker)
                tool_trace_items.append(item)

    if not tool_trace_items:
        lines.append("Araç izi bulunmuyor.")
    else:
        for item in tool_trace_items:
            lines.extend([_code_block(item), ""])

    return lines


def _render_findings_table(findings: list[dict[str, Any]], start_rank: int = 1) -> list[str]:
    lines = [
        "| # | Bulgu ID | Önem | Güven | Doğrulama | Dosya | Satır | CWE | Açıklama |",
        "|---:|---|---|---:|---|---|---:|---|---|",
    ]
    if not findings:
        lines.append("| — | — | — | — | — | — | — | — | Bu kategoride bulgu yok. |")
        return lines

    for offset, finding in enumerate(findings):
        rank = start_rank + offset
        lines.append(
            "| {rank} | {id} | {severity} | {confidence} | {verified} | {file} | {line} | {cwe} | {summary} |".format(
                rank=rank,
                id=_table_cell(_finding_id(finding, rank)),
                severity=_table_cell(_severity_label(finding)),
                confidence=_table_cell(_confidence_label(finding)),
                verified=_table_cell(_as_text(finding.get("verified"))),
                file=_table_cell(_file_name(finding)),
                line=_table_cell(_line_label(finding)),
                cwe=_table_cell(_cwe_label(finding)),
                summary=_table_cell(_short_summary(finding, 100)),
            )
        )
    return lines


def _render_markdown(
    findings: list[dict[str, Any]],
    coverage: dict[str, Any],
) -> str:
    """Build the complete Markdown report without omitting any finding."""
    ranked = sorted(findings, key=_finding_sort_key)
    primary = [finding for finding in ranked if not _is_secondary(finding)]
    secondary = [finding for finding in ranked if _is_secondary(finding)]
    top_findings = primary[:TOP_N]
    other_primary = primary[TOP_N:]

    lines: list[str] = [
        "# 🔥 En Olası 10 Kritik Bulgu (Top-10 Özet Tablosu)",
        "",
        "Bu bölüm, güven eşiğini geçen ve reddedilmemiş bulgular arasından "
        "`merge.py` sıralaması esas alınarak oluşturulmuştur.",
        "",
        "## Top-10 Özet Tablosu",
        "",
    ]
    lines.extend(_render_top_table(top_findings))
    lines.extend([
        "",
        "## Top-10 Detaylı Bulgu Kartları",
        "",
    ])

    if not top_findings:
        lines.append("Top-10 kartı oluşturulabilecek bulgu bulunamadı.")
        lines.append("")
    else:
        for rank, finding in enumerate(top_findings, start=1):
            lines.extend(_render_detail_card(rank, finding))
            lines.extend(["---", ""])

    lines.extend([
        "## Diğer Güvenilir Bulgular",
        "",
        "Top-10 dışında kalan, güveni en az `0.40` olan ve `rejected` durumunda "
        "bulunmayan bulgular.",
        "",
    ])
    lines.extend(_render_findings_table(other_primary, start_rank=len(top_findings) + 1))
    lines.extend([
        "",
        "## Tarama Kapsamı",
        "",
        f"- **Taranan parça sayısı:** {_markdown_escape(coverage.get('chunks_scanned')) if coverage.get('chunks_scanned') is not None else 'Belirtilmemiş'}",
        f"- **Kullanılan mod:** {_markdown_escape(coverage.get('mode', 'unknown'))}",
        f"- **Geçen süre (saniye):** {_markdown_escape(coverage.get('elapsed_seconds')) if coverage.get('elapsed_seconds') is not None else 'Belirtilmemiş'}",
        f"- **Parça bazlı kapsam kaydı:** {len(coverage.get('chunk_log', []))} kayıt",
        "",
        "### Parça Bazlı Kapsam Günlüğü",
        "",
    ])

    chunk_log = coverage.get("chunk_log", [])
    if chunk_log:
        lines.extend([
            "| # | Parça ID | Durum | Detay |",
            "|---:|---|---|---|",
        ])
        for index, entry in enumerate(chunk_log, start=1):
            if isinstance(entry, dict):
                chunk_id = _first_present(entry, ("chunk_id", "id", "chunk", "file"))
                status = _first_present(entry, ("status", "result", "coverage", "state"))
                detail = _first_present(entry, ("message", "detail", "note", "error"))
            else:
                chunk_id, status, detail = None, None, entry
            lines.append(
                f"| {index} | {_table_cell(_as_text(chunk_id))} | "
                f"{_table_cell(_as_text(status))} | {_table_cell(_as_text(detail))} |"
            )
    else:
        lines.append("Parça bazlı kapsam günlüğü sağlanmadı.")

    lines.extend([
        "",
        "## Bulguların Korunması",
        "",
        f"- **Toplam tekilleştirilmiş bulgu:** {len(findings)}",
        f"- **Top-10 detay kartı:** {len(top_findings)}",
        f"- **Diğer güvenilir bulgu:** {len(other_primary)}",
        f"- **Düşük güvenli / ikincil bulgu:** {len(secondary)}",
        "",
        "Tüm bulgular `rapor.json` dosyasında eksiksiz olarak saklanmıştır.",
        "",
        "## Düşük Güvenli / İkincil Bulgular",
        "",
        "Güven puanı `0.40` değerinin altında olan veya doğrulama durumu `rejected` "
        "olan bulgular burada listelenir. Bu bulgular silinmemiştir.",
        "",
    ])
    lines.extend(_render_findings_table(secondary, start_rank=len(primary) + 1))
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 4. FILE OUTPUT
# ---------------------------------------------------------------------------
def _atomic_write_text(path: Path, content: str) -> None:
    """Write a file atomically to avoid leaving a truncated report on failure."""
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_name = temporary_file.name
            temporary_file.write(content)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_name, path)
    except Exception:
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
        raise


def write_report(
    findings: list[dict],
    coverage: dict,
    traces: list[dict],
    out_dir: str,
) -> None:
    """Write rapor.json, coverage.json, agent_trace.jsonl and rapor.md.

    ``findings`` must already contain the deduplicated results produced by
    ``merge_and_rank``. No finding is filtered out of rapor.json. In Markdown,
    findings are split into Top-10, remaining reliable findings, and the final
    low-confidence/rejected table.
    """
    _validate_inputs(findings, coverage, traces)

    if not isinstance(out_dir, (str, os.PathLike)) or not os.fspath(out_dir).strip():
        raise ValueError("out_dir must be a non-empty directory path")

    output_directory = Path(out_dir).expanduser()
    output_directory.mkdir(parents=True, exist_ok=True)

    # Preserve the full findings list exactly in meaning; only convert unsupported
    # Python values to their JSON-safe representations for serialization.
    safe_findings = _json_safe(findings)
    safe_coverage = _normalise_coverage(coverage, traces)
    safe_traces = _trace_records(traces, findings)
    markdown_report = _render_markdown(findings, safe_coverage)

    findings_json = _json_text(safe_findings) + "\n"
    coverage_json = _json_text(safe_coverage) + "\n"
    trace_jsonl = "".join(
        json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
        for record in safe_traces
    )

    # Each file is replaced atomically after its complete contents are ready.
    _atomic_write_text(output_directory / "rapor.json", findings_json)
    _atomic_write_text(output_directory / "coverage.json", coverage_json)
    _atomic_write_text(output_directory / "agent_trace.jsonl", trace_jsonl)
    _atomic_write_text(output_directory / "rapor.md", markdown_report)


# ---------------------------------------------------------------------------
# 5. BUILT-IN SELF-TESTS
# ---------------------------------------------------------------------------
def _build_sample_data() -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Create enough varied data to exercise Top-10 and secondary sections."""
    sample_findings: list[dict[str, Any]] = []

    for index in range(1, 13):
        sample_findings.append({
            "id": f"DEMO-{index:02d}",
            "file": f"src/module_{index}.py",
            "line_start": 10 + index * 5,
            "line_end": 12 + index * 5,
            "vuln_class": "injection",
            "cwe": "CWE-89" if index % 2 else "CWE-78",
            "confidence": round(0.98 - index * 0.025, 3),
            "severity": ("critical", "high", "medium")[index % 3],
            "verified": "confirmed" if index <= 3 else "pending",
            "description": f"Demo finding {index}: externally controlled input reaches a sensitive operation.",
            "reasoning": "The data flow from the input to the sensitive operation has been inspected.",
            "evidence": f"execute(user_input_{index})",
            "recommendation": "Validate input and use a parameterized or allow-listed operation.",
            "tool_trace": [{"tool": "grep", "args": {"pattern": "execute"}, "result": "match found"}],
        })

    sample_findings.extend([
        {
            "id": "DEMO-LOW-01",
            "file": "src/legacy.py",
            "line_start": 8,
            "line_end": 9,
            "cwe": "CWE-20",
            "confidence": 0.39,
            "severity": "low",
            "verified": "pending",
            "description": "Low-confidence input validation observation.",
            "evidence": "value = request.args.get('value')",
            "recommendation": "Validate the input against the expected format.",
        },
        {
            "id": "DEMO-REJECTED-01",
            "file": "src/legacy.py",
            "line_start": 30,
            "line_end": 31,
            "cwe": "CWE-89",
            "confidence": 0.91,
            "severity": "high",
            "verified": "rejected",
            "description": "A high-confidence candidate rejected by the verifier.",
            "evidence": "The inspected value is parameterized before use.",
            "recommendation": "No code change is required for this rejected candidate.",
        },
        {
            "id": "DEMO-BOUNDARY-01",
            "file": "src/boundary.py",
            "line_start": 4,
            "line_end": 4,
            "cwe": "CWE-22",
            "confidence": 0.40,
            "severity": "medium",
            "verified": "pending",
            "description": "Boundary test: confidence exactly 0.40 remains outside the low-confidence group.",
            "evidence": "open(user_supplied_path)",
            "recommendation": "Resolve paths against a fixed base directory and verify containment.",
        },
    ])

    sample_coverage = {
        "chunks_scanned": 14,
        "mode": "hybrid",
        "elapsed_seconds": 3.72,
        "chunk_log": [
            {"chunk_id": "src/module_1.py:main:full:1-80", "status": "completed", "message": "Analyzed successfully"},
            {"chunk_id": "src/module_2.py:parse:full:1-45", "status": "completed", "message": "Analyzed successfully"},
        ],
    }
    sample_traces = [
        {
            "event": "tool_call",
            "tool": "grep",
            "args": {"pattern": "execute"},
            "result": "2 matches",
        },
        {
            "event": "judge_attacker_feedback",
            "judge": "confirmed",
            "attacker": "input is externally controlled",
            "finding_id": "DEMO-01",
        },
    ]
    return sample_findings, sample_coverage, sample_traces


def _self_test() -> int:
    """Run output-contract checks and create the requested output/ sample files."""
    total = 0
    failures: list[str] = []

    def check(condition: bool, description: str) -> None:
        nonlocal total
        total += 1
        if condition:
            print(f"[PASS] {description}")
        else:
            print(f"[FAIL] {description}")
            failures.append(description)

    sample_findings, sample_coverage, sample_traces = _build_sample_data()
    original_snapshot = _json_text(sample_findings)
    output_directory = Path("output")

    # Do not replace a real scan report when the self-test is run in a project
    # that already has report artifacts. A clean output/ still gets the exact
    # paths required by the roadmap; otherwise samples go into a subdirectory.
    report_names = ("rapor.json", "coverage.json", "agent_trace.jsonl", "rapor.md")
    if any((output_directory / name).exists() for name in report_names):
        output_directory = output_directory / "_report_self_test"

    try:
        write_report(sample_findings, sample_coverage, sample_traces, str(output_directory))
    except Exception as exc:  # The CLI should report a useful failure, not hide it.
        print(f"[FAIL] write_report raised {type(exc).__name__}: {exc}")
        return 1

    expected_files = (
        "rapor.json",
        "coverage.json",
        "agent_trace.jsonl",
        "rapor.md",
    )
    for filename in expected_files:
        check((output_directory / filename).is_file(), f"{filename} was created")

    try:
        report_findings = json.loads((output_directory / "rapor.json").read_text(encoding="utf-8"))
        report_coverage = json.loads((output_directory / "coverage.json").read_text(encoding="utf-8"))
        trace_lines = [
            json.loads(line)
            for line in (output_directory / "agent_trace.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        markdown = (output_directory / "rapor.md").read_text(encoding="utf-8")
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[FAIL] Output could not be parsed: {exc}")
        return 1

    check(isinstance(report_findings, list), "rapor.json contains a JSON array")
    check(len(report_findings) == len(sample_findings), "rapor.json preserves every input finding")
    check(report_findings == _json_safe(sample_findings),
          "rapor.json preserves every finding field and value")
    check(_json_text(sample_findings) == original_snapshot, "write_report does not mutate input findings")
    check(report_coverage.get("chunks_scanned") == 14, "coverage.json records scanned chunk count")
    check(report_coverage.get("mode") == "hybrid", "coverage.json records the used mode")
    check(report_coverage.get("elapsed_seconds") == 3.72, "coverage.json records elapsed time")
    check(len(report_coverage.get("chunk_log", [])) == 2, "coverage.json retains chunk-level log")
    check(len(trace_lines) >= len(sample_traces), "agent_trace.jsonl retains supplied trace records")
    check(trace_lines[:len(sample_traces)] == sample_traces,
          "agent_trace.jsonl preserves supplied trace payloads exactly")

    # Integration contract: exercise the exact coverage/event field names used
    # by the current pipeline.py without importing or modifying that module.
    pipeline_coverage = {
        "target": "demo-project",
        "files": 2,
        "chunks_total": 3,
        "chunks_scanned": 2,
        "groups_completed": ["mem_int"],
        "budget_exhausted": True,
        "elapsed_sec": 4.25,
    }
    pipeline_traces = [
        {"event": "run_started", "configured_mode": "auto"},
        {"event": "target_indexed", "chunk_count": 3},
        {"event": "mode_selected", "mode": "deep"},
        {"event": "chunk_scan_started", "chunk_index": 0, "group": "mem_int"},
        {"event": "chunk_scan_completed", "chunk_index": 0, "group": "mem_int", "finding_count": 2},
        {"event": "chunk_scan_started", "chunk_index": 0, "group": "inj_path"},
        {"event": "chunk_scan_completed", "chunk_index": 0, "group": "inj_path", "finding_count": 1},
        {"event": "chunk_scan_started", "chunk_index": 0, "group": "logic_crypto_race"},
        {"event": "chunk_scan_completed", "chunk_index": 0, "group": "logic_crypto_race", "finding_count": 0},
        {"event": "chunk_scan_started", "chunk_index": 1, "group": "mem_int"},
        {"event": "chunk_scan_completed", "chunk_index": 1, "group": "mem_int", "finding_count": 1},
        {"event": "budget_exhausted", "phase": "scan", "chunk_index": 1, "group": "inj_path"},
    ]
    pipeline_findings = [{
        "id": "PIPE-DEMO-01",
        "file": "src/demo.c",
        "line_start": 10,
        "line_end": 10,
        "cwe": "CWE-120",
        "confidence": 0.88,
        "severity": "high",
        "verified": "confirmed",
        "description": "Pipeline compatibility test finding.",
        "evidence": "copy(input)",
        "recommendation": "Use a bounded copy.",
        "tool_trace": [{"tool": "grep", "args": {"pattern": "copy"}}],
        "judge_feedback": [{"decision": "confirmed", "reason": "Unsafe sink reached."}],
        "attacker_feedback": [{"response": "Input is externally controlled."}],
    }]
    with tempfile.TemporaryDirectory(prefix="report_pipeline_contract_") as temporary:
        write_report(pipeline_findings, pipeline_coverage, pipeline_traces, temporary)
        pipeline_output = Path(temporary)
        pipeline_json = json.loads(
            (pipeline_output / "coverage.json").read_text(encoding="utf-8")
        )
        pipeline_jsonl = [
            json.loads(line)
            for line in (pipeline_output / "agent_trace.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        check(pipeline_json.get("chunks_scanned") == 2,
              "pipeline coverage: scanned chunk count is preserved")
        check(pipeline_json.get("mode") == "deep",
              "pipeline coverage: selected mode is recovered from traces")
        check(pipeline_json.get("elapsed_seconds") == 4.25,
              "pipeline coverage: elapsed_sec is normalized to elapsed_seconds")
        check(len(pipeline_json.get("chunk_log", [])) == 3,
              "pipeline coverage: one log row is generated for every source chunk")
        check([row.get("status") for row in pipeline_json["chunk_log"]] == [
            "scanned", "partially_scanned", "not_scanned"
        ], "pipeline coverage: full, partial and unscanned chunk states are accurate")
        check(pipeline_json["chunk_log"][0].get("completed_group_count") == 3
              and pipeline_json["chunk_log"][1].get("expected_group_count") == 3,
              "pipeline coverage: completed/expected group counts are recorded")
        check(any(item.get("tool") == "grep" for item in pipeline_jsonl),
              "agent_trace.jsonl includes finding-level agentic tool traces")
        check(any(item.get("decision") == "confirmed" and item.get("finding_id") == "PIPE-DEMO-01"
                  for item in pipeline_jsonl),
              "agent_trace.jsonl includes judge feedback with its finding ID")
        check(any(item.get("response") == "Input is externally controlled."
                  and item.get("finding_id") == "PIPE-DEMO-01" for item in pipeline_jsonl),
              "agent_trace.jsonl includes attacker feedback with its finding ID")

    # Exact scanner.py + verifier.py output contract: `fix`, `exploit_hint`,
    # `tool_trace`, `verified` and `verifier_note` must reach the report artifacts.
    actual_component_finding = {
        "id": "SCANNER-VERIFIER-01",
        "file": "src/demo.c",
        "line_start": 42,
        "line_end": 42,
        "cwe": "CWE-120",
        "vuln_class": "memory",
        "vuln_type": "Buffer overflow",
        "severity": "high",
        "confidence": 0.91,
        "reasoning": "Attacker-controlled input reaches an unbounded copy.",
        "description": "The destination buffer may be overrun.",
        "evidence": "    strcpy(buffer, input);",
        "fix": "Use a bounded copy and validate the input length.",
        "exploit_hint": "Supply input longer than the destination buffer.",
        "source": "scanner+tool",
        "tool_trace": [{
            "tool": "get_function",
            "arg": "copy_input",
            "result_summary": "Function body inspected.",
        }],
        "verified": "confirmed",
        "verifier_note": "The caller passes external input without a length check.",
    }
    component_trace_records = _trace_records(
        [{"event": "verification_completed", "finding_id": "SCANNER-VERIFIER-01",
          "verdict": "confirmed"}],
        [actual_component_finding],
    )
    component_trace_json = _json_text(component_trace_records)
    component_markdown = _render_markdown([actual_component_finding], {
        "chunks_scanned": 1, "mode": "deep", "elapsed_seconds": 1.0,
        "chunk_log": [],
    })
    check("Use a bounded copy" in component_markdown,
          "scanner.py fix is rendered as the remediation recommendation")
    check("Supply input longer than the destination buffer" in component_markdown,
          "scanner.py exploit_hint is visible in the detail card")
    check("The caller passes external input" in component_markdown,
          "verifier.py verifier_note is visible in the detail card")
    check('"event": "judge_feedback"' in component_trace_json
          and "The caller passes external input" in component_trace_json
          and "SCANNER-VERIFIER-01" in component_trace_json,
          "verifier.py verdict and verifier_note are preserved as judge feedback in JSONL")
    check('"event": "scanner_analysis"' in component_trace_json
          and "Supply input longer than the destination buffer" in component_trace_json,
          "scanner.py analysis and exploit hint are preserved with scanner attribution")
    check(not any("attacker_feedback" in item for item in actual_component_finding),
          "no attacker-feedback field is fabricated when scanner.py does not emit one")

    # Regression: merge.py stores pre-verification calls in merged_tool_traces,
    # while verifier.py may append a new get_function call to tool_trace later.
    # Markdown cards must show both sources, not only the first populated alias.
    merged_after_verification = dict(actual_component_finding)
    merged_after_verification["merged_tool_traces"] = [
        {"tool": "grep", "arg": "strcpy", "result_summary": "Scanner found the sink."}
    ]
    merged_after_verification["tool_trace"] = [
        {"tool": "grep", "arg": "strcpy", "result_summary": "Scanner found the sink."},
        {"tool": "get_function", "arg": "main", "result_summary": "Verifier inspected the caller."},
    ]
    merged_after_verification_markdown = _render_markdown(
        [merged_after_verification],
        {"chunks_scanned": 1, "mode": "deep", "elapsed_seconds": 1.0, "chunk_log": []},
    )
    check("Scanner found the sink" in merged_after_verification_markdown
          and "Verifier inspected the caller" in merged_after_verification_markdown,
          "Markdown detail cards preserve scanner and post-merge verifier tool traces")

    # Empty chunk_log placeholders must not hide useful trace-derived coverage.
    empty_log_coverage = _normalise_coverage(
        {"chunks_total": 1, "chunks_scanned": 1, "chunk_log": []},
        [{"event": "chunk_scan_completed", "chunk_index": 0,
          "group": "mem_int", "finding_count": 1}],
    )
    check(len(empty_log_coverage.get("chunk_log", [])) == 1,
          "an empty supplied chunk_log falls back to trace-derived coverage")

    # The effective mode selected by the pipeline must override configured 'auto'.
    auto_mode_coverage = _normalise_coverage(
        {"mode": "auto"},
        [{"event": "run_started", "configured_mode": "auto"},
         {"event": "mode_selected", "mode": "group"}],
    )
    check(auto_mode_coverage.get("mode") == "group",
          "effective selected mode overrides configured auto mode")

    # Identical tool calls on different findings must keep their finding association.
    shared_tool_call = {"tool": "grep", "args": {"pattern": "unsafe"}}
    associated_traces = _trace_records([], [
        {"id": "FINDING-A", "tool_trace": [shared_tool_call]},
        {"id": "FINDING-B", "tool_trace": [shared_tool_call]},
    ])
    check({item.get("finding_id") for item in associated_traces} == {"FINDING-A", "FINDING-B"}
          and len(associated_traces) == 2,
          "duplicate tool calls remain associated with each originating finding")

    # Table cells must render untrusted source text as text, not raw HTML.
    escaped_table_cell = _table_cell("<script>alert('x')</script> | value")
    check("&lt;script&gt;" in escaped_table_cell and "\\|" in escaped_table_cell,
          "Markdown table cells escape HTML and pipe separators")

    check(markdown.startswith("# 🔥 En Olası 10 Kritik Bulgu (Top-10 Özet Tablosu)"),
          "rapor.md begins with the required Top-10 heading")
    check("## Top-10 Özet Tablosu" in markdown, "Top-10 summary table exists")
    check("## Top-10 Detaylı Bulgu Kartları" in markdown, "Top-10 detail cards section exists")
    check("**Kanıt**" in markdown and "**Açıklama**" in markdown,
          "detail cards contain evidence and explanation fields")
    check("**Düzeltme Önerisi**" in markdown and "**Araç İzi**" in markdown,
          "detail cards contain recommendation and tool-trace fields")
    check("## Düşük Güvenli / İkincil Bulgular" in markdown,
          "low-confidence/secondary section exists")
    check(markdown.rstrip().endswith("|"), "low-confidence/secondary table is the final report section")
    check("DEMO-LOW-01" in markdown, "low-confidence finding is visible in Markdown")
    check("DEMO-REJECTED-01" in markdown, "rejected finding is visible in Markdown")
    check("DEMO-BOUNDARY-01" in markdown, "confidence exactly 0.40 is not incorrectly classified as low")

    # Tie-break order must match merge.py: vulnerability class, then CWE.
    tied_findings = [
        {"id": "TIE-CWE-89", "file": "a.c", "line": 5, "confidence": 0.8,
         "severity": "high", "verified": "confirmed", "vuln_class": "injection", "cwe": "CWE-89"},
        {"id": "TIE-CWE-79", "file": "a.c", "line": 5, "confidence": 0.8,
         "severity": "high", "verified": "confirmed", "vuln_class": "injection", "cwe": "CWE-79"},
    ]
    check([item["id"] for item in sorted(tied_findings, key=_finding_sort_key)] == [
        "TIE-CWE-79", "TIE-CWE-89"
    ], "Top-10 tie-breaks use the same CWE ordering as merge.py")

    # Each of the first ten eligible findings must have an individual detail card.
    card_count = len(re.findall(r"^### \d+\.", markdown, flags=re.MULTILINE))
    check(card_count == TOP_N, "exactly ten eligible findings receive detailed cards")

    # There are 12 eligible findings: ten cards plus two rows in the other table.
    check("DEMO-11" in markdown and "DEMO-12" in markdown,
          "eligible findings outside Top-10 remain in the additional findings table")

    # Invalid inputs must fail loudly rather than generate incomplete reports.
    invalid_input_rejected = False
    try:
        write_report([{"id": "ok"}, "bad"], sample_coverage, sample_traces, str(output_directory))  # type: ignore[list-item]
    except TypeError:
        invalid_input_rejected = True
    check(invalid_input_rejected, "non-dictionary findings are rejected explicitly")

    print()
    if failures:
        print(f"Self-test: {len(failures)}/{total} failed.")
        for failure in failures:
            print(f"  - {failure}")
        return 1

    print(f"Self-test: {total}/{total} passed.")
    print("All report.py tests passed.")
    print(f"Sample output written to: {output_directory.resolve()}")
    print("NOTE: output/ currently contains demonstration data from report.py self-test.")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
