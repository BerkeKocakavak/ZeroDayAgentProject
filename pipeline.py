#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zaman butceli, breadth-first guvenlik tarama orkestratoru (Faz A-4).

Auto kalibrasyonunda ilk iki chunk mem_int grubu ile birer kez taranir.
Ortalama sure 20 saniyenin altindaysa deep, 60 saniyenin altindaysa group,
daha yavas ise fast mod secilir. Esikler config ile degistirilebilir.
"""
from __future__ import annotations

import argparse
import importlib
import json
import math
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent
GROUPS = (
    {"name": "mem_int", "classes": ["memory", "integer"]},
    {"name": "inj_path", "classes": ["injection", "path_file"]},
    {"name": "logic_crypto_race", "classes": ["auth_logic", "crypto_secret", "race"]},
)
FAST_GROUP = {"name": "fast_omni", "classes": [
    "memory", "integer", "injection", "path_file", "auth_logic", "crypto_secret", "race",
]}
REQUIRED_COMPONENTS = {
    "chunker": "chunk_path",
    "index": "build_index",
    "scanner": "scan_chunk",
    "verifier": "verify",
    "merge": "merge_and_rank",
    "report": "write_report",
}


def _load_components() -> dict[str, Any]:
    modules: dict[str, Any] = {}
    missing = []
    for module_name, function_name in REQUIRED_COMPONENTS.items():
        module = importlib.import_module(module_name)
        function = getattr(module, function_name, None)
        if not callable(function):
            missing.append(f"{module_name}.{function_name}")
        modules[module_name] = module
    if missing:
        raise RuntimeError(
            "A-4 dependencies are incomplete; implement the required B-3/A modules first: "
            + ", ".join(missing)
        )
    return modules


def _project_path(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _ordered_groups(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    configured = cfg.get("vuln_groups", [])
    if not isinstance(configured, list):
        raise ValueError("config['vuln_groups'] must be a list")
    by_name = {
        str(group.get("name")): group
        for group in configured
        if isinstance(group, dict) and group.get("name")
    }
    ordered = []
    for default in GROUPS:
        configured_group = by_name.get(default["name"], default)
        classes = configured_group.get("classes", default["classes"])
        if not isinstance(classes, list) or any(not isinstance(item, str) for item in classes):
            raise ValueError(f"classes for group {default['name']} must be a list of strings")
        ordered.append({"name": default["name"], "classes": list(classes)})
    return ordered


def _select_mode(samples: list[float], cfg: dict[str, Any]) -> str:
    if not samples:
        return "deep"
    average = sum(samples) / len(samples)
    deep_limit = float(cfg.get("auto_deep_max_sec", 20.0))
    group_limit = float(cfg.get("auto_group_max_sec", 60.0))
    if (
        not math.isfinite(deep_limit)
        or not math.isfinite(group_limit)
        or deep_limit < 0
        or group_limit < deep_limit
    ):
        raise ValueError("auto mode thresholds must satisfy 0 <= deep <= group")
    if average < deep_limit:
        return "deep"
    if average < group_limit:
        return "group"
    return "fast"


def _mode_config(cfg: dict[str, Any], mode: str) -> dict[str, Any]:
    result = dict(cfg)
    if mode == "fast":
        result["use_tools"] = False
        result["max_tool_steps"] = 0
        result["verify"] = False
    elif mode == "group":
        result["max_tool_steps"] = min(1, max(0, int(cfg.get("max_tool_steps", 3))))
    return result


def _finding_key(finding: dict[str, Any]) -> str:
    finding_id = finding.get("id")
    if finding_id:
        return str(finding_id)
    return "|".join(str(finding.get(key, "")) for key in ("file", "line_start", "cwe"))


def run(target_path: str, cfg: dict) -> dict:
    """Scan ``target_path`` and return findings, coverage, and execution traces."""
    if not isinstance(target_path, str) or not target_path.strip():
        raise ValueError("target_path must be a non-empty path")
    if not isinstance(cfg, dict):
        raise TypeError("cfg must be a dictionary")

    target = Path(target_path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")
    if not target.is_file() and not target.is_dir():
        raise ValueError(f"Scan target must be a file or directory: {target}")

    budget = float(cfg.get("total_budget_sec", 1800))
    if not math.isfinite(budget) or budget <= 0:
        raise ValueError("total_budget_sec must be greater than zero")
    configured_mode = str(cfg.get("scan_mode", "auto")).strip().lower()
    if configured_mode not in {"auto", "deep", "group", "fast"}:
        raise ValueError("scan_mode must be one of: auto, deep, group, fast")

    modules = _load_components()
    start = time.monotonic()
    deadline = start + budget
    run_id = uuid.uuid4().hex
    started_at = datetime.now(timezone.utc).isoformat()
    output_dir = _project_path(str(cfg.get("output_dir", "./output")))
    output_dir.mkdir(parents=True, exist_ok=True)
    trace_path = output_dir / "agent_trace.jsonl"
    traces: list[dict[str, Any]] = []

    def record(event: str, **fields: Any) -> None:
        entry = {
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **fields,
        }
        traces.append(entry)
        try:
            with trace_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
                handle.flush()
        except OSError as exc:
            raise OSError(f"Could not write agent trace to {trace_path}: {exc}") from exc

    record("run_started", target=str(target), configured_mode=configured_mode, budget_sec=budget)
    index = modules["index"].build_index(str(target))
    chunks = modules["chunker"].chunk_path(str(target), cfg, index)
    if not isinstance(chunks, list):
        raise TypeError("chunker.chunk_path must return a list")
    record("target_indexed", chunk_count=len(chunks))
    groups = _ordered_groups(cfg)
    samples: list[float] = []

    if configured_mode == "auto":
        calibration_cfg = dict(cfg)
        calibration_cfg["use_tools"] = False
        calibration_cfg["max_tool_steps"] = 0
        for chunk_index, chunk in enumerate(chunks[:2]):
            if time.monotonic() >= deadline:
                break
            call_start = time.monotonic()
            record("calibration_started", chunk_index=chunk_index, group="mem_int")
            try:
                modules["scanner"].scan_chunk(chunk, groups[0], index, calibration_cfg)
            except Exception as exc:
                record(
                    "calibration_failed",
                    chunk_index=chunk_index,
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                raise
            elapsed = time.monotonic() - call_start
            samples.append(elapsed)
            record("calibration_completed", chunk_index=chunk_index, group="mem_int", elapsed_sec=elapsed)
        mode = _select_mode(samples, cfg)
    else:
        mode = configured_mode

    effective_cfg = _mode_config(cfg, mode)
    record(
        "mode_selected",
        mode=mode,
        calibration_samples=len(samples),
        average_call_sec=(sum(samples) / len(samples)) if samples else None,
    )
    findings_by_key: dict[str, dict[str, Any]] = {}
    chunks_scanned: set[int] = set()
    groups_completed: list[str] = []
    budget_exhausted = False
    selected_groups = [FAST_GROUP] if mode == "fast" else groups

    for vuln_group in selected_groups:
        group_completed = True
        for chunk_index, chunk in enumerate(chunks):
            if time.monotonic() >= deadline:
                budget_exhausted = True
                group_completed = False
                record("budget_exhausted", phase="scan", group=vuln_group["name"], chunk_index=chunk_index)
                break
            call_start = time.monotonic()
            record("chunk_scan_started", chunk_index=chunk_index, group=vuln_group["name"])
            try:
                found = modules["scanner"].scan_chunk(chunk, vuln_group, index, effective_cfg)
            except Exception as exc:
                record(
                    "chunk_scan_failed",
                    chunk_index=chunk_index,
                    group=vuln_group["name"],
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                raise
            if not isinstance(found, list):
                raise TypeError("scanner.scan_chunk must return a list")
            for finding in found:
                if not isinstance(finding, dict):
                    raise TypeError("scanner.scan_chunk returned a non-dictionary finding")
                key = _finding_key(finding)
                previous = findings_by_key.get(key)
                if previous is None or float(finding.get("confidence", 0.0)) > float(previous.get("confidence", 0.0)):
                    findings_by_key[key] = finding
            chunks_scanned.add(chunk_index)
            record(
                "chunk_scan_completed",
                chunk_index=chunk_index,
                group=vuln_group["name"],
                finding_count=len(found),
                elapsed_sec=time.monotonic() - call_start,
            )
        if group_completed:
            groups_completed.append(vuln_group["name"])
        if budget_exhausted:
            break

    try:
        ranked = modules["merge"].merge_and_rank(list(findings_by_key.values()))
    except Exception as exc:
        record("merge_failed", error_type=type(exc).__name__, error=str(exc))
        raise
    if not isinstance(ranked, list) or any(not isinstance(item, dict) for item in ranked):
        raise TypeError("merge.merge_and_rank must return a list of finding dictionaries")

    findings = ranked
    verify_enabled = bool(effective_cfg.get("verify", True)) and mode != "fast"
    if verify_enabled:
        verified_findings = []
        for finding_index, finding in enumerate(findings):
            if time.monotonic() >= deadline:
                budget_exhausted = True
                record("budget_exhausted", phase="verify", finding_index=finding_index)
                verified_findings.extend(findings[finding_index:])
                break
            chunk = _matching_chunk(finding, chunks)
            if chunk is None:
                record(
                    "verification_skipped",
                    finding_id=finding.get("id", ""),
                    reason="source chunk not found",
                )
                verified_findings.append(finding)
                continue
            record("verification_started", finding_id=finding.get("id", ""))
            try:
                verified = modules["verifier"].verify(finding, chunk, index, effective_cfg)
            except Exception as exc:
                record(
                    "verification_failed",
                    finding_id=finding.get("id", ""),
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                raise
            if not isinstance(verified, dict):
                raise TypeError("verifier.verify must return a finding dictionary")
            verified_findings.append(verified)
            record(
                "verification_completed",
                finding_id=finding.get("id", ""),
                verdict=verified.get("verified"),
            )
        findings = verified_findings

    elapsed_total = time.monotonic() - start
    coverage = {
        "target": str(target),
        "files": len({str(chunk.get("file", "")) for chunk in chunks}),
        "chunks_total": len(chunks),
        "chunks_scanned": len(chunks_scanned),
        "groups_completed": groups_completed,
        "budget_exhausted": budget_exhausted,
        "elapsed_sec": elapsed_total,
    }
    try:
        modules["report"].write_report(findings, coverage, traces, str(output_dir))
    except Exception as exc:
        record("report_failed", error_type=type(exc).__name__, error=str(exc))
        raise
    record("run_completed", mode=mode, finding_count=len(findings), elapsed_sec=elapsed_total)
    return {
        "run_id": run_id,
        "target": str(target),
        "mode": mode,
        "findings": findings,
        "coverage": coverage,
        "traces": traces,
        "agent_trace_path": str(trace_path),
        "report_path": str(output_dir / "rapor.md"),
        "started_at": started_at,
    }


def _matching_chunk(finding: dict[str, Any], chunks: list[dict[str, Any]]) -> dict[str, Any] | None:
    file_name = str(finding.get("file", ""))
    line = finding.get("line_start")
    for chunk in chunks:
        if str(chunk.get("file", "")) != file_name:
            continue
        try:
            if int(chunk.get("line_start", 0)) <= int(line) <= int(chunk.get("line_end", 0)):
                return chunk
        except (TypeError, ValueError):
            continue
    return None


def _self_test() -> int:
    import tempfile
    import types
    from unittest.mock import patch

    failures: list[str] = []
    total_tests = 0

    def check(condition: bool, label: str) -> None:
        nonlocal total_tests
        total_tests += 1
        print(f"  {'PASS' if condition else 'FAIL'}  {label}")
        if not condition:
            failures.append(label)

    chunks = [
        {"file": "demo.c", "name": f"func_{i}", "line_start": i + 1, "line_end": i + 2, "text": f"{i + 1}: return {i};"}
        for i in range(3)
    ]
    calls: list[tuple[str, str]] = []
    report_calls: list[dict[str, Any]] = []

    def fake_chunk_path(path: str, cfg: dict, index: object) -> list[dict[str, Any]]:
        assert Path(path).is_file() and isinstance(cfg, dict) and index is not None
        return chunks

    def fake_build_index(path: str) -> object:
        assert Path(path).exists()
        return object()

    def fake_scan_chunk(
        chunk: dict[str, Any],
        group: dict[str, Any],
        index: object,
        cfg: dict,
    ) -> list[dict[str, Any]]:
        assert index is not None and isinstance(cfg, dict)
        calls.append((group["name"], chunk["name"]))
        return [{
            "id": chunk["name"],
            "file": chunk["file"],
            "line_start": chunk["line_start"],
            "line_end": chunk["line_end"],
            "confidence": 0.8,
            "verified": None,
        }]

    def fake_verify(
        finding: dict[str, Any],
        chunk: dict[str, Any],
        index: object,
        cfg: dict,
    ) -> dict[str, Any]:
        assert chunk["file"] == finding["file"] and index is not None and isinstance(cfg, dict)
        return {**finding, "verified": "confirmed"}

    fake_modules = {
        "chunker": types.SimpleNamespace(chunk_path=fake_chunk_path),
        "index": types.SimpleNamespace(build_index=fake_build_index),
        "scanner": types.SimpleNamespace(scan_chunk=fake_scan_chunk),
        "verifier": types.SimpleNamespace(verify=fake_verify),
        "merge": types.SimpleNamespace(
            merge_and_rank=lambda findings: findings
        ),
        "report": types.SimpleNamespace(
            write_report=lambda findings, coverage, traces, out_dir: report_calls.append({
                "findings": findings, "coverage": coverage, "traces": traces, "out_dir": out_dir,
            })
        ),
    }

    with tempfile.TemporaryDirectory() as temporary:
        target = Path(temporary) / "demo.c"
        target.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        cfg = {
            "scan_mode": "deep",
            "total_budget_sec": 20,
            "output_dir": str(Path(temporary) / "output"),
            "verify": True,
            "use_tools": True,
            "max_tool_steps": 3,
        }
        with patch.dict(sys.modules, fake_modules):
            result = run(str(target), cfg)
        trace_exists = Path(result["agent_trace_path"]).is_file()
    expected_order = [
        (group["name"], chunk["name"])
        for group in GROUPS
        for chunk in chunks
    ]
    check(calls == expected_order, "groups scanned breadth-first in the required order")
    check(result["mode"] == "deep" and len(result["findings"]) == 3,
          "explicit mode scans, verifies, and returns all findings")
    check(result["coverage"]["groups_completed"] == [g["name"] for g in GROUPS],
          "coverage records completed groups")
    check(trace_exists and report_calls,
          "agent_trace.jsonl and report writer are invoked")

    calls.clear()
    with tempfile.TemporaryDirectory() as temporary:
        target = Path(temporary) / "demo.c"
        target.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        cfg.update({
            "scan_mode": "auto",
            "auto_deep_max_sec": 0,
            "auto_group_max_sec": 0,
            "output_dir": str(Path(temporary) / "output"),
        })
        with patch.dict(sys.modules, fake_modules):
            result = run(str(target), cfg)
    fast_calls = [name for name, _ in calls if name == "fast_omni"]
    calibration_calls = [name for name, _ in calls if name == "mem_int"]
    check(result["mode"] == "fast" and len(fast_calls) == len(chunks),
          "auto mode selects fast and runs the omnibus prompt for every chunk")
    check(len(calibration_calls) == 2 and result["findings"][0]["verified"] is None,
          "auto mode times the first two calls and skips verification in fast mode")
    print(f"\n{len(failures)} failure(s); {total_tests - len(failures)}/{total_tests} checks passed.")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Breadth-first kod guvenlik tarama orkestratoru")
    parser.add_argument("target", nargs="?", help="Taranacak dosya veya klasor")
    parser.add_argument("--self-test", action="store_true", help="Deterministik pipeline testlerini calistir")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.json"), help="JSON config yolu")
    args = parser.parse_args()
    if args.self_test:
        return _self_test()
    if not args.target:
        parser.error("target is required unless --self-test is used")
    try:
        with Path(args.config).open("r", encoding="utf-8") as handle:
            cfg = json.load(handle)
        if not isinstance(cfg, dict):
            raise ValueError("config file must contain a JSON object")
        result = run(args.target, cfg)
    except (OSError, json.JSONDecodeError, ValueError, TypeError, RuntimeError) as exc:
        print(f"pipeline: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())