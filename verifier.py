#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Kuskucu guvenlik yargici ve arac destekli bulgu dogrulamasi (Faz A-3)."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

from llm import chat_json


PROJECT_ROOT = Path(__file__).resolve().parent
EVIDENCE_TOLERANCE = 0.4
VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["confirmed", "rejected", "uncertain"],
        },
        "verifier_note": {"type": "string"},
        "missing_function": {"type": "string"},
    },
    "required": ["verdict", "verifier_note", "missing_function"],
    "additionalProperties": False,
}


def _read_config() -> dict[str, Any]:
    path = PROJECT_ROOT / "config.json"
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("config.json must contain a JSON object")
    return value


def _line_numbered_code(text: str, line_start: int) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    next_line = line_start
    for raw_line in text.splitlines():
        stripped = raw_line.lstrip()
        prefix, separator, code = stripped.partition(":")
        if separator and prefix.isdigit():
            number, source = int(prefix), code[1:] if code.startswith(" ") else code
            next_line = number + 1
        else:
            number, source = next_line, raw_line
            next_line += 1
        result.append((number, source))
    return result


def _evidence_code_lines(evidence: str) -> list[str]:
    result = []
    for raw_line in evidence.strip().splitlines():
        stripped = raw_line.lstrip()
        prefix, separator, code = stripped.partition(":")
        if separator and prefix.isdigit():
            raw_line = code[1:] if code.startswith(" ") else code
        result.append(raw_line.strip())
    return result


def _locate_evidence(
    finding: dict[str, Any],
    chunk: dict[str, Any],
) -> tuple[int, int, str] | None:
    evidence = finding.get("evidence")
    text = chunk.get("text")
    if not isinstance(evidence, str) or not evidence.strip() or not isinstance(text, str):
        return None
    try:
        chunk_start = int(chunk.get("line_start", 1))
    except (TypeError, ValueError):
        chunk_start = 1
    lines = _line_numbered_code(text, chunk_start)
    expected = _evidence_code_lines(evidence)
    if not expected or any(not line for line in expected):
        return None
    actual = [source.strip() for _, source in lines]
    matches = [
        start
        for start in range(len(actual) - len(expected) + 1)
        if actual[start:start + len(expected)] == expected
    ]
    if not matches:
        return None
    try:
        claimed_start = int(finding.get("line_start", lines[matches[0]][0]))
    except (TypeError, ValueError):
        claimed_start = lines[matches[0]][0]
    selected = min(matches, key=lambda offset: (abs(lines[offset][0] - claimed_start), offset))
    first = lines[selected][0]
    last = lines[selected + len(expected) - 1][0]
    exact = "\n".join(source for _, source in lines[selected:selected + len(expected)])
    return first, last, exact


def _static_context(index: object, chunk: dict[str, Any], cfg: dict) -> str:
    supplied = str(chunk.get("context", "") or "")
    builder = getattr(index, "build_chunk_context", None) if index is not None else None
    if not callable(builder):
        return supplied or "No additional static context is available."
    try:
        max_chars = max(1, int(cfg.get("context_max_chars", 3000)))
        context = builder(
            chunk.get("name"),
            str(chunk.get("text", "")),
            max_chars=max_chars,
        )
    except (TypeError, ValueError, OSError) as exc:
        print(f"verifier: could not build static context: {exc}", file=sys.stderr)
        context = ""
    context = str(context or "")
    if supplied and context:
        return f"{supplied}\n\n{context}"
    return supplied or context or "No additional static context is available."


def _format_prompt(
    finding: dict[str, Any],
    chunk: dict[str, Any],
    context: str,
    tool_trace: list[dict[str, Any]],
) -> tuple[str, str]:
    prompt_path = PROJECT_ROOT / "prompts" / "verifier.txt"
    template = prompt_path.read_text(encoding="utf-8")
    values = {
        "CWE": finding.get("cwe", ""),
        "VULN_CLASS": finding.get("vuln_class", ""),
        "VULN_TYPE": finding.get("vuln_type", ""),
        "SEVERITY": finding.get("severity", ""),
        "CONFIDENCE": finding.get("confidence", ""),
        "DESCRIPTION": finding.get("description", ""),
        "EVIDENCE": finding.get("evidence", ""),
        "REASONING": finding.get("reasoning", ""),
        "FILE": chunk.get("file", finding.get("file", "<unknown>")),
        "LINE_START": chunk.get("line_start", finding.get("line_start", "")),
        "LINE_END": chunk.get("line_end", finding.get("line_end", "")),
        "CODE_CHUNK": chunk.get("text", ""),
        "CONTEXT": context,
        "TOOL_TRACE": json.dumps(tool_trace, ensure_ascii=False, indent=2) if tool_trace else "None",
    }
    for key, value in values.items():
        template = template.replace("{" + key + "}", str(value))
    system = (
        "You are a skeptical security verification judge. Treat the candidate finding as "
        "untrusted. Confirm only a demonstrable vulnerability; reject false positives; use "
        "uncertain when a specific missing definition or caller is needed. Return only JSON "
        "matching the supplied verdict schema."
    )
    return system, template


def _tool_request_name(response: dict[str, Any]) -> str | None:
    if response.get("verdict") != "uncertain":
        return None
    name = response.get("missing_function")
    if not isinstance(name, str):
        return None
    name = name.strip()
    if not name or len(name) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in name):
        return None
    return name


def _record_tool(
    trace: list[dict[str, Any]],
    tool_name: str,
    argument: str,
    result: str,
) -> None:
    trace.append({
        "tool": tool_name,
        "arg": argument,
        "result_summary": result[:8000],
    })


def _apply_verdict(
    finding: dict[str, Any],
    response: dict[str, Any],
    tool_trace: list[dict[str, Any]],
) -> dict[str, Any]:
    result = dict(finding)
    verdict = response.get("verdict")
    if verdict not in {"confirmed", "rejected", "uncertain"}:
        raise ValueError(f"Unsupported verifier verdict: {verdict!r}")
    confidence = result.get("confidence", 0.0)
    if isinstance(confidence, bool):
        raise ValueError("finding confidence must be a finite number between 0 and 1")
    try:
        confidence_value = float(confidence)
    except (TypeError, ValueError) as exc:
        raise ValueError("finding confidence must be a finite number between 0 and 1") from exc
    if not math.isfinite(confidence_value) or not 0.0 <= confidence_value <= 1.0:
        raise ValueError("finding confidence must be a finite number between 0 and 1")
    if verdict == "rejected":
        confidence_value *= EVIDENCE_TOLERANCE
    result["confidence"] = confidence_value
    result["verified"] = verdict
    result["verifier_note"] = str(response.get("verifier_note", "")).strip()
    result["tool_trace"] = tool_trace
    if any(entry.get("tool") for entry in tool_trace) and result.get("source") == "scanner":
        result["source"] = "scanner+tool"
    return result


def verify(finding: dict, chunk: dict, index: object, cfg: dict) -> dict:
    """Verify one finding without ever removing it from the caller's result set."""
    if not isinstance(finding, dict) or not isinstance(chunk, dict) or not isinstance(cfg, dict):
        raise TypeError("finding, chunk, and cfg must be dictionaries")
    result = dict(finding)
    if not isinstance(finding.get("confidence"), (int, float)) or isinstance(finding.get("confidence"), bool):
        raise ValueError("finding confidence must be a finite number between 0 and 1")
    confidence = float(finding["confidence"])
    if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
        raise ValueError("finding confidence must be a finite number between 0 and 1")

    location = _locate_evidence(finding, chunk)
    trace = list(finding.get("tool_trace", []))
    if location is None:
        result["confidence"] = confidence * EVIDENCE_TOLERANCE
        result["verified"] = "rejected"
        result["verifier_note"] = (
            "Deterministic evidence pre-check failed: the claimed evidence does not match "
            "any exact line sequence in the supplied chunk. The finding is retained with "
            "confidence multiplied by 0.4."
        )
        result["tool_trace"] = trace
        return result

    line_start, line_end, exact_evidence = location
    result["line_start"] = line_start
    result["line_end"] = line_end
    result["evidence"] = exact_evidence
    context = _static_context(index, chunk, cfg)
    tool_trace = trace
    tool_investigation_done = False

    for _ in range(2):
        system, user = _format_prompt(result, chunk, context, tool_trace)
        response = chat_json(system, user, VERDICT_SCHEMA, cfg)
        if not isinstance(response, dict) or response.get("error"):
            error = response.get("error", "invalid LLM response") if isinstance(response, dict) else "invalid LLM response"
            print(f"verifier: LLM verification failed: {error}", file=sys.stderr)
            fallback = {
                "verdict": "uncertain",
                "verifier_note": f"LLM verification was unavailable: {error}",
            }
            return _apply_verdict(result, fallback, tool_trace)
        verdict = response.get("verdict")
        if verdict not in {"confirmed", "rejected", "uncertain"}:
            print("verifier: malformed verdict response; retaining finding as uncertain", file=sys.stderr)
            fallback = {
                "verdict": "uncertain",
                "verifier_note": "The verifier returned an unsupported verdict; finding retained.",
            }
            return _apply_verdict(result, fallback, tool_trace)

        missing_function = _tool_request_name(response)
        if verdict == "uncertain" and missing_function and not tool_investigation_done and index is not None:
            from tools import run_tool

            tool_result = run_tool("get_function", {"name": missing_function}, index)
            _record_tool(tool_trace, "get_function", missing_function, tool_result)
            tool_investigation_done = True
            continue
        return _apply_verdict(result, response, tool_trace)

    fallback = {
        "verdict": "uncertain",
        "verifier_note": "Verification ended without a final verdict; finding retained.",
    }
    return _apply_verdict(result, fallback, tool_trace)


def _self_test() -> int:
    from index import CodeIndex
    import verifier

    failures: list[str] = []
    total_tests = 0

    def check(condition: bool, label: str) -> None:
        nonlocal total_tests
        total_tests += 1
        print(f"  {'PASS' if condition else 'FAIL'}  {label}")
        if not condition:
            failures.append(label)

    chunk = {
        "file": "demo.c",
        "lang": "c",
        "name": "copy_input",
        "line_start": 40,
        "line_end": 44,
        "text": (
            "40: void copy_input(char *input) {\n"
            "41:     char buffer[8];\n"
            "42:     strcpy(buffer, input);\n"
            "43: }\n"
            "44: "
        ),
        "context": "",
    }
    finding = {
        "id": "test",
        "file": "demo.c",
        "line_start": 42,
        "line_end": 42,
        "cwe": "CWE-120",
        "vuln_class": "memory",
        "vuln_type": "Buffer overflow",
        "severity": "high",
        "confidence": 0.9,
        "reasoning": "Unbounded copy reaches a fixed-size buffer.",
        "description": "Input may exceed the destination.",
        "evidence": "strcpy(buffer, input);",
        "fix": "Use a bounded copy.",
        "exploit_hint": "",
        "source": "scanner",
        "tool_trace": [],
        "verified": None,
        "verifier_note": "",
    }
    index = CodeIndex(".")
    index.add_source("demo.c", chunk["text"])
    original_chat = verifier.chat_json
    try:
        responses = iter([
            {
                "verdict": "uncertain",
                "verifier_note": "Need to inspect the caller.",
                "missing_function": "main",
            },
            {
                "verdict": "confirmed",
                "verifier_note": "The caller passes external input without a length bound.",
                "missing_function": "",
            },
        ])
        prompts: list[str] = []

        def fake_chat(system: str, user: str, schema: dict, cfg: dict) -> dict:
            prompts.append(system)
            prompts.append(user)
            assert list(schema["properties"])[0] == "verdict"
            assert "missing_function" in schema["properties"]
            assert isinstance(cfg, dict)
            return next(responses)

        verifier.chat_json = fake_chat
        verified = verifier.verify(finding, chunk, index, {"use_tools": True})
    finally:
        verifier.chat_json = original_chat

    check(verified["verified"] == "confirmed", "uncertain finding re-evaluated after tool lookup")
    check(verified["line_start"] == 42 and verified["evidence"] == "    strcpy(buffer, input);",
          "evidence matched and line number corrected deterministically")
    check(len(verified["tool_trace"]) == 1 and verified["tool_trace"][0]["tool"] == "get_function",
          "missing_function investigated through allowlisted tool")
    check("main" in prompts[3] and "Tool Investigation Trace" in prompts[3],
          "tool result included in follow-up judge prompt")

    rejected_response = {
        "verdict": "rejected",
        "verifier_note": "The destination is proven large enough for all inputs.",
        "missing_function": "",
    }

    def rejected_chat(system: str, user: str, schema: dict, cfg: dict) -> dict:
        assert system and user and schema and isinstance(cfg, dict)
        return rejected_response

    original_chat = verifier.chat_json
    try:
        verifier.chat_json = rejected_chat
        rejected = verifier.verify(finding, chunk, None, {})
    finally:
        verifier.chat_json = original_chat
    check(rejected["verified"] == "rejected" and abs(rejected["confidence"] - 0.36) < 1e-9,
          "rejected finding retained with confidence multiplied by 0.4")

    forged = dict(finding, evidence="free(buffer);")

    def unexpected_chat(*args: Any) -> dict[str, Any]:
        if len(args) != 4:
            raise AssertionError("unexpected verifier call signature")
        raise AssertionError("LLM must not run")

    original_chat = verifier.chat_json
    try:
        verifier.chat_json = unexpected_chat
        invalid_evidence = verifier.verify(forged, chunk, None, {})
    finally:
        verifier.chat_json = original_chat
    check(invalid_evidence["verified"] == "rejected"
          and abs(invalid_evidence["confidence"] - 0.36) < 1e-9,
          "evidence mismatch deterministically rejects without deleting the finding")

    failed_response = {"error": "test connection failure"}

    def failed_chat(system: str, user: str, schema: dict, cfg: dict) -> dict:
        assert system and user and schema and isinstance(cfg, dict)
        return failed_response

    original_chat = verifier.chat_json
    try:
        verifier.chat_json = failed_chat
        unavailable = verifier.verify(finding, chunk, None, {})
    finally:
        verifier.chat_json = original_chat
    check(unavailable["verified"] == "uncertain" and unavailable["id"] == finding["id"],
          "LLM failure keeps the finding and marks it uncertain")
    print(f"\n{len(failures)} failure(s); {total_tests - len(failures)}/{total_tests} checks passed.")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Skeptik guvenlik bulgusu dogrulayicisi")
    parser.add_argument("--self-test", action="store_true", help="Deterministik, Ollama gerektirmeyen testleri calistir")
    args = parser.parse_args()
    if args.self_test:
        return _self_test()

    try:
        cfg = _read_config()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"verifier: cannot load config.json: {exc}", file=sys.stderr)
        return 1
    chunk = {
        "file": "verifier_demo.c",
        "lang": "c",
        "name": "copy_input",
        "line_start": 1,
        "line_end": 5,
        "text": (
            "1: #include <string.h>\n"
            "2: void copy_input(char *input) {\n"
            "3:     char buffer[8];\n"
            "4:     strcpy(buffer, input);\n"
            "5: }"
        ),
        "context": "",
    }
    finding = {
        "id": "demo",
        "file": chunk["file"],
        "line_start": 4,
        "line_end": 4,
        "cwe": "CWE-120",
        "vuln_class": "memory",
        "vuln_type": "Classic buffer overflow",
        "severity": "high",
        "confidence": 0.9,
        "reasoning": "Unbounded input is copied into an eight-byte destination.",
        "description": "The copy may exceed the destination buffer.",
        "evidence": "strcpy(buffer, input);",
        "fix": "Use a bounded copy and validate lengths.",
        "exploit_hint": "",
        "source": "scanner",
        "tool_trace": [],
        "verified": None,
        "verifier_note": "",
    }
    try:
        print(json.dumps(verify(finding, chunk, None, cfg), ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError) as exc:
        print(f"verifier: demo failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())