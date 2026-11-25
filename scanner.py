#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RAG destekli tarayıcı ajanı (Faz A-2)."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

from hints import find_hints
from llm import chat_json
from rag_engine import retrieve_similar


PROJECT_ROOT = Path(__file__).resolve().parent
PROMPT_FILES = {
    "mem_int": "group_mem_int.txt",
    "inj_path": "group_inj_path.txt",
    "logic_crypto_race": "group_logic_crypto_race.txt",
    "fast_omni": "fast_omni.txt",
}
VALID_CLASSES = {
    "memory", "integer", "injection", "path_file",
    "auth_logic", "crypto_secret", "race",
}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
LINE_PREFIX_RE = re.compile(r"^\s*(\d+)\s*:\s?(.*)$")
CODE_EVIDENCE_PREFIX_RE = re.compile(r"^\s*\d+\s*:\s?(.*)$")


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def _group_name(vuln_group: dict[str, Any]) -> str:
    name = str(vuln_group.get("name", "")).strip()
    if name in PROMPT_FILES:
        return name
    classes = set(vuln_group.get("classes", []))
    for candidate, required in (
        ("mem_int", {"memory", "integer"}),
        ("inj_path", {"injection", "path_file"}),
        ("logic_crypto_race", {"auth_logic", "crypto_secret", "race"}),
    ):
        if classes and classes <= required:
            return candidate
    raise ValueError(f"Unsupported vulnerability group: {name or sorted(classes)}")


def _class_cwes() -> dict[str, set[str]]:
    data = _read_json(PROJECT_ROOT / "prompts" / "cwe_enum.json")
    classes = data.get("classes")
    if not isinstance(classes, dict):
        raise ValueError("prompts/cwe_enum.json is missing its 'classes' mapping")
    result: dict[str, set[str]] = {}
    for vuln_class, cwes in classes.items():
        if vuln_class not in VALID_CLASSES or not isinstance(cwes, list):
            continue
        result[vuln_class] = {str(cwe) for cwe in cwes}
    return result


def _response_schema(allowed_cwes: set[str]) -> dict[str, Any]:
    finding_properties = {
        "id": {"type": "string"},
        "file": {"type": "string"},
        "line_start": {"type": "integer"},
        "line_end": {"type": "integer"},
        "cwe": {"type": "string", "enum": sorted(allowed_cwes)},
        "vuln_class": {"type": "string", "enum": sorted(VALID_CLASSES)},
        "vuln_type": {"type": "string"},
        "severity": {"type": "string", "enum": sorted(VALID_SEVERITIES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "reasoning": {"type": "string"},
        "description": {"type": "string"},
        "evidence": {"type": "string"},
        "fix": {"type": "string"},
        "exploit_hint": {"type": "string"},
        "source": {"type": "string"},
        "tool_trace": {"type": "array", "items": {"type": "object"}},
        "verified": {
            "anyOf": [
                {"type": "string", "enum": ["confirmed", "uncertain", "rejected"]},
                {"type": "null"},
            ]
        },
        "verifier_note": {"type": "string"},
    }
    return {
        "type": "object",
        "properties": {
            "reasoning": {"type": "string"},
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": finding_properties,
                    "required": list(finding_properties),
                    "additionalProperties": False,
                },
            },
            "tool_request": {
                "anyOf": [
                    {
                        "type": "object",
                        "properties": {
                            "name": {
                                "type": "string",
                                "enum": ["get_function", "find_callers", "grep", "get_definition"],
                            },
                            "arguments": {"type": "object"},
                        },
                        "required": ["name", "arguments"],
                        "additionalProperties": False,
                    },
                    {"type": "null"},
                ]
            },
        },
        "required": ["reasoning", "findings", "tool_request"],
        "additionalProperties": False,
    }


def _static_checklist(prompt: str) -> str:
    dynamic_section = prompt.find("### RAG KNOWLEDGE BASE EXAMPLES")
    final_instruction = prompt.rfind("\nEvaluate ")
    if dynamic_section < 0 or final_instruction < dynamic_section:
        raise ValueError("Prompt is missing its RAG or final instruction section")
    return (prompt[:dynamic_section].strip() + "\n\n" + prompt[final_instruction:].strip())


def _numbered_source(text: str, line_start: int) -> list[tuple[int, str]]:
    result = []
    next_line = line_start
    for line in text.splitlines():
        match = LINE_PREFIX_RE.match(line)
        if match:
            number, source = int(match.group(1)), match.group(2)
            next_line = number + 1
        else:
            number, source = next_line, line
            next_line += 1
        result.append((number, source))
    return result


def _evidence_lines(evidence: str) -> list[str]:
    lines = evidence.strip().splitlines()
    result = []
    for line in lines:
        match = CODE_EVIDENCE_PREFIX_RE.match(line)
        result.append((match.group(1) if match else line).strip())
    return result


def _evidence_location(
    evidence: str,
    source_lines: list[tuple[int, str]],
    claimed_start: Any,
) -> tuple[int, int, str] | None:
    evidence_lines = _evidence_lines(evidence)
    if not evidence_lines or any(not line for line in evidence_lines):
        return None
    source = [line.strip() for _, line in source_lines]
    matches = []
    width = len(evidence_lines)
    for start in range(len(source) - width + 1):
        if source[start:start + width] == evidence_lines:
            matches.append(start)
    if not matches:
        return None
    try:
        claimed = int(claimed_start)
    except (TypeError, ValueError):
        claimed = source_lines[matches[0]][0]
    match_start = min(matches, key=lambda pos: (abs(source_lines[pos][0] - claimed), pos))
    first_line = source_lines[match_start][0]
    last_line = source_lines[match_start + width - 1][0]
    exact_evidence = "\n".join(line for _, line in source_lines[match_start:match_start + width])
    return first_line, last_line, exact_evidence


def _render_rag_examples(examples: list[dict[str, Any]]) -> str:
    if not examples:
        return "No similar RAG examples are available."
    return "\n\n".join(
        json.dumps(example, ensure_ascii=False, sort_keys=True)
        for example in examples
    )


def _indexed_context(index: Any, chunk: dict[str, Any], max_chars: int) -> str:
    supplied = str(chunk.get("context", "") or "")
    builder = getattr(index, "build_chunk_context", None) if index is not None else None
    if not callable(builder):
        return supplied or "No additional static context is available."
    indexed = builder(
        chunk.get("name"),
        str(chunk.get("text", "")),
        max_chars=max_chars,
    )
    indexed = str(indexed or "")
    if supplied and indexed:
        return f"{supplied}\n\n{indexed}"
    return supplied or indexed or "No additional static context is available."


def _make_messages(
    prompt: str,
    chunk: dict[str, Any],
    context: str,
    hints: list[dict[str, Any]],
    rag_examples: list[dict[str, Any]],
    tool_notes: list[dict[str, str]],
) -> tuple[str, str]:
    start = int(chunk.get("line_start", 1))
    end = int(chunk.get("line_end", start))
    code = str(chunk.get("text", ""))
    system = (
        "You are a careful security-analysis assistant. Analyze only the user-provided code and "
        "the vulnerability classes in the checklist. Return JSON matching the supplied schema. "
        "The first JSON key must be reasoning. Report only findings with exact evidence from the "
        "target code. If additional index investigation is useful, request one allowlisted tool "
        "using tool_request; otherwise set tool_request to null."
    )
    sections = [
        "### STATIC CONTEXT & DEFINITIONS\n" + context,
        "### STATIC ANALYSIS HINTS\n" + (
            json.dumps(hints, ensure_ascii=False, indent=2) if hints else "No static hints."
        ),
        "### RAG KNOWLEDGE BASE EXAMPLES\n" + _render_rag_examples(rag_examples),
        (
            f"### TARGET CODE CHUNK (File: {chunk.get('file', '<unknown>')}, "
            f"Lines: {start}-{end})\n```\n{code}\n```"
        ),
    ]
    if tool_notes:
        sections.append(
            "### TOOL INVESTIGATION RESULTS\n"
            + "\n".join(
                f"{note['tool']}({note['arg']}):\n{note['result_summary']}"
                for note in tool_notes
            )
        )
    sections.append("### CLASS-SPECIFIC CHECKLIST AND ANALYSIS RULES\n" + _static_checklist(prompt))
    if tool_notes:
        sections.append(
            "Continue analysis using the investigation results. Return final findings and set "
            "tool_request to null unless another investigation is necessary."
        )
    return system, "\n\n".join(sections)


def _normalize_finding(
    raw: dict[str, Any],
    root_reasoning: str,
    chunk: dict[str, Any],
    source_lines: list[tuple[int, str]],
    allowed_cwes: set[str],
    class_by_cwe: dict[str, str],
    min_confidence: float,
    tool_trace: list[dict[str, str]],
) -> dict[str, Any] | None:
    cwe = str(raw.get("cwe", "")).strip().upper()
    vuln_class = class_by_cwe.get(cwe)
    if not vuln_class or cwe not in allowed_cwes:
        print(f"scanner: ignored finding with CWE outside this group: {cwe or '<missing>'}", file=sys.stderr)
        return None
    confidence_value = raw.get("confidence")
    if isinstance(confidence_value, bool):
        return None
    try:
        confidence = float(confidence_value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0 or confidence < min_confidence:
        return None
    evidence = raw.get("evidence")
    if not isinstance(evidence, str) or not evidence.strip():
        print(f"scanner: ignored {cwe} finding without exact evidence", file=sys.stderr)
        return None
    location = _evidence_location(evidence, source_lines, raw.get("line_start"))
    if location is None:
        print(f"scanner: ignored {cwe} finding; evidence did not match target code", file=sys.stderr)
        return None
    line_start, line_end, exact_evidence = location
    severity = str(raw.get("severity", "medium")).lower()
    if severity not in VALID_SEVERITIES:
        severity = "medium"
    file_name = str(chunk.get("file", ""))
    finding_id = hashlib.sha1(f"{file_name}:{line_start}:{cwe}".encode("utf-8")).hexdigest()[:8]
    return {
        "id": finding_id,
        "file": file_name,
        "line_start": line_start,
        "line_end": line_end,
        "cwe": cwe,
        "vuln_class": vuln_class,
        "vuln_type": str(raw.get("vuln_type", cwe)),
        "severity": severity,
        "confidence": confidence,
        "reasoning": str(raw.get("reasoning") or root_reasoning or ""),
        "description": str(raw.get("description", "")),
        "evidence": exact_evidence,
        "fix": str(raw.get("fix", "")),
        "exploit_hint": str(raw.get("exploit_hint", "")),
        "source": "scanner+tool" if tool_trace else "scanner",
        "tool_trace": list(tool_trace),
        "verified": None,
        "verifier_note": "",
    }


def scan_chunk(
    chunk: dict,
    vuln_group: dict,
    index: object,
    cfg: dict,
) -> list[dict]:
    """Analyze one code chunk and return contract-compatible findings."""
    if not isinstance(chunk, dict) or not isinstance(vuln_group, dict) or not isinstance(cfg, dict):
        raise TypeError("chunk, vuln_group, and cfg must be dictionaries")
    if not isinstance(chunk.get("text"), str):
        raise ValueError("chunk['text'] must be a string")

    group = _group_name(vuln_group)
    prompt_path = PROJECT_ROOT / "prompts" / PROMPT_FILES[group]
    prompt = prompt_path.read_text(encoding="utf-8")
    cwe_classes = _class_cwes()
    selected_classes = vuln_group.get("classes", [])
    if not isinstance(selected_classes, list) or not selected_classes:
        selected_classes = {
            "mem_int": ["memory", "integer"],
            "inj_path": ["injection", "path_file"],
            "logic_crypto_race": ["auth_logic", "crypto_secret", "race"],
            "fast_omni": sorted(VALID_CLASSES),
        }[group]
    selected_classes = [name for name in selected_classes if name in VALID_CLASSES]
    class_by_cwe = {
        cwe: vuln_class
        for vuln_class in selected_classes
        for cwe in cwe_classes.get(vuln_class, set())
    }
    allowed_cwes = set(class_by_cwe)
    if not allowed_cwes:
        raise ValueError(f"No valid CWE definitions found for vulnerability group {group}")

    examples = retrieve_similar(
        chunk["text"],
        top_k=max(0, int(cfg.get("rag_top_k", 2))),
    )
    if not isinstance(examples, list):
        raise TypeError("rag_engine.retrieve_similar must return a list")
    hints = (
        find_hints(chunk["text"], str(chunk.get("lang", "unknown")))
        if cfg.get("use_hints", True)
        else []
    )
    context = _indexed_context(index, chunk, max(1, int(cfg.get("context_max_chars", 3000))))
    source_lines = _numbered_source(chunk["text"], int(chunk.get("line_start", 1)))
    schema = _response_schema(allowed_cwes)
    notes: list[dict[str, str]] = []
    findings: dict[str, dict[str, Any]] = {}
    max_tool_steps = max(0, int(cfg.get("max_tool_steps", 3))) if cfg.get("use_tools", True) else 0

    for tool_step in range(max_tool_steps + 1):
        system, user = _make_messages(prompt, chunk, context, hints, examples, notes)
        response = chat_json(system, user, schema, cfg)
        if not isinstance(response, dict) or response.get("error"):
            error = response.get("error", "invalid LLM response") if isinstance(response, dict) else "invalid LLM response"
            print(f"scanner: LLM analysis failed: {error}", file=sys.stderr)
            break
        root_reasoning = str(response.get("reasoning", ""))
        raw_findings = response.get("findings", [])
        if not isinstance(raw_findings, list):
            print("scanner: ignored malformed findings payload", file=sys.stderr)
            raw_findings = []
        min_confidence = float(cfg.get("verify_min_confidence", 0.35))
        for raw in raw_findings:
            if not isinstance(raw, dict):
                continue
            finding = _normalize_finding(
                raw, root_reasoning, chunk, source_lines, allowed_cwes,
                class_by_cwe, min_confidence, notes,
            )
            if finding is None:
                continue
            previous = findings.get(finding["id"])
            if previous is None or finding["confidence"] > previous["confidence"]:
                findings[finding["id"]] = finding

        request = response.get("tool_request")
        if request is None:
            break
        if tool_step >= max_tool_steps or index is None or not cfg.get("use_tools", True):
            break
        if not isinstance(request, dict):
            print("scanner: ignored malformed tool request", file=sys.stderr)
            break
        tool_name = request.get("name")
        arguments = request.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            print("scanner: ignored malformed tool request", file=sys.stderr)
            break
        from tools import run_tool

        tool_result = run_tool(tool_name, arguments, index)
        notes.append({
            "tool": tool_name,
            "arg": json.dumps(arguments, ensure_ascii=False, sort_keys=True),
            "result_summary": tool_result,
        })

    return list(findings.values())


def _self_test() -> int:
    import scanner

    chunk = {
        "file": "demo.c",
        "lang": "c",
        "name": "copy_input",
        "line_start": 41,
        "line_end": 43,
        "text": "41: void copy_input(char *src) {\n42:     strcpy(dst, src);\n43: }",
        "context": "",
    }
    rag_example = {
        "id": "test-example",
        "cwe": "CWE-120",
        "vuln_class": "memory",
        "rule_summary": "Unbounded copy can overflow the destination.",
        "secure_code": "strncpy(dst, src, sizeof(dst) - 1);",
        "score": 0.9,
    }
    response = {
        "reasoning": "Unbounded strcpy copies attacker-controlled src into dst.",
        "findings": [{
            "id": "",
            "file": "demo.c",
            "line_start": 42,
            "line_end": 42,
            "cwe": "CWE-120",
            "vuln_class": "memory",
            "vuln_type": "Buffer overflow",
            "severity": "high",
            "confidence": 0.95,
            "reasoning": "src is copied without a destination bound.",
            "description": "Unbounded copy can exceed the destination buffer.",
            "evidence": "strcpy(dst, src);",
            "fix": "Use a bounded copy and validate the source length.",
            "exploit_hint": "",
            "source": "scanner",
            "tool_trace": [],
            "verified": None,
            "verifier_note": "",
        }],
        "tool_request": None,
    }
    original_chat, original_retrieve = scanner.chat_json, scanner.retrieve_similar
    seen: dict[str, str] = {}

    def fake_chat(system: str, user: str, schema: dict, _cfg: dict) -> dict:
        assert isinstance(_cfg, dict)
        seen["system"] = system
        seen["user"] = user
        seen["schema_first_key"] = next(iter(schema["properties"]))
        return response

    def fake_retrieve(_query_text: str, top_k: int = 2) -> list[dict[str, Any]]:
        return [rag_example] if _query_text and top_k > 0 else []

    try:
        scanner.chat_json = fake_chat
        scanner.retrieve_similar = fake_retrieve
        results = scanner.scan_chunk(
            chunk,
            {"name": "mem_int", "classes": ["memory", "integer"]},
            None,
            {"use_tools": False, "verify_min_confidence": 0.35},
        )
        fast_results = scanner.scan_chunk(
            chunk,
            {"name": "fast_omni", "classes": sorted(VALID_CLASSES)},
            None,
            {"use_tools": False, "verify_min_confidence": 0.35},
        )
    finally:
        scanner.chat_json = original_chat
        scanner.retrieve_similar = original_retrieve

    assert results and results[0]["cwe"] == "CWE-120", "expected CWE-120 finding"
    assert results[0]["line_start"] == 42 and results[0]["line_end"] == 42, "evidence line mapping failed"
    assert results[0]["evidence"] == "    strcpy(dst, src);", "evidence was not normalized to exact source"
    assert rag_example["rule_summary"] in seen["user"], "RAG example was not injected into the prompt"
    assert seen["schema_first_key"] == "reasoning", "reasoning is not the first schema property"
    print("PASS: RAG example reached the prompt")
    print("PASS: exact evidence mapped to demo.c:42")
    print("PASS: reason-first output schema")
    assert fast_results and fast_results[0]["cwe"] == "CWE-120", "fast_omni group was not accepted"
    assert "high-throughput" in seen["user"], "fast_omni prompt was not loaded"
    print("PASS: fast_omni prompt and all-class CWE group are supported")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="RAG destekli kod guvenlik tarayicisi")
    parser.add_argument("--self-test", action="store_true", help="Yerel, deterministik scanner testi")
    args = parser.parse_args()
    if args.self_test:
        return _self_test()

    config_path = PROJECT_ROOT / "config.json"
    try:
        cfg = _read_json(config_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"scanner: cannot load config.json: {exc}", file=sys.stderr)
        return 1
    demo_chunk = {
        "file": "scanner_demo.c",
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
    findings = scan_chunk(
        demo_chunk,
        {"name": "mem_int", "classes": ["memory", "integer"]},
        None,
        cfg,
    )
    if findings:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
        return 0
    print(
        "Scanner returned no findings. Check the configured Ollama model and build "
        "data/rag_index.json if RAG examples are expected.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())