#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Faz C-3: Precision, Recall, F1 ve RAG Ablation (RAG Acik vs Kapali) kiyaslama modulu.

Sifir harici bagimlilik (stdlib only) ilkesine uygundur.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent
EXT_BY_LANG = {
    "c": ".c",
    "cpp": ".cpp",
    "python": ".py",
    "java": ".java",
    "php": ".php",
    "js": ".js",
}


def _color(text: str, code: str) -> str:
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def _project_path(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _load_config(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Gecersiz config dosyasi: {path}")
    return data


def compute_metrics(tp: int, fp: int, fn: int, tn: int = 0) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def load_eval_cases(
    cfg: dict[str, Any],
    limit: int = 7,
    seed_only: bool = True,
    cases_path: str | None = None,
) -> list[dict[str, Any]]:
    """Degerlendirme vakalarini yukler (her vaka vulnerable + secure kod ciftidir)."""
    if cases_path:
        data = json.loads(Path(cases_path).read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("--cases dosyasi JSON dizisi olmalidir")
        return data[:limit] if limit > 0 else data

    corpus_path = _project_path(cfg.get("rag_corpus_path", "./data/rag_corpus.jsonl"))
    split_path = _project_path(cfg.get("rag_split_path", "./data/rag_split.json"))
    seed_path = _project_path(cfg.get("seed_corpus_path", "./data/seed_rag_corpus.json"))

    eval_ids: set[str] = set()
    if split_path.is_file():
        try:
            split = json.loads(split_path.read_text(encoding="utf-8"))
            eval_ids = set(split.get("eval", []))
        except (OSError, json.JSONDecodeError):
            eval_ids = set()

    rows: list[dict[str, Any]] = []
    if seed_only and seed_path.is_file():
        seed_rows = json.loads(seed_path.read_text(encoding="utf-8"))
        if eval_ids:
            rows = [r for r in seed_rows if isinstance(r, dict) and r.get("id") in eval_ids]
        if not rows:
            rows = [r for r in seed_rows if isinstance(r, dict)]
    elif corpus_path.is_file():
        with corpus_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict) and (not eval_ids or row.get("id") in eval_ids):
                    rows.append(row)

    # 7 siniftan dengeli ornek sec (round-robin)
    by_class: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        vc = str(row.get("vuln_class", ""))
        if vc and row.get("vulnerable_code") and row.get("secure_code"):
            by_class[vc].append(row)

    selected: list[dict[str, Any]] = []
    classes = sorted(by_class)
    idx = 0
    while classes and (limit <= 0 or len(selected) < limit):
        progressed = False
        for vc in classes:
            if idx < len(by_class[vc]):
                selected.append(by_class[vc][idx])
                progressed = True
                if limit > 0 and len(selected) >= limit:
                    break
        if not progressed:
            break
        idx += 1
    return selected


def _scan_snippet(code: str, lang: str, vuln_class: str, cfg: dict[str, Any]) -> list[dict[str, Any]]:
    import index as index_mod
    import scanner
    import verifier

    ext = EXT_BY_LANG.get(lang.lower(), ".c")
    with tempfile.TemporaryDirectory() as tmp:
        file_path = Path(tmp) / f"case{ext}"
        file_path.write_text(code.rstrip() + "\n", encoding="utf-8")
        code_index = index_mod.build_index(str(file_path))
        numbered = "\n".join(
            f"{i}: {line}" for i, line in enumerate(code.splitlines(), start=1)
        )
        chunk = {
            "file": file_path.name,
            "lang": lang,
            "name": "benchmark_case",
            "line_start": 1,
            "line_end": max(1, len(code.splitlines())),
            "text": numbered,
            "context": "",
            "file_summary": "",
            "hints": [],
            "priority": 0,
        }
        target_group = _group_for_class(vuln_class, cfg)
        findings = scanner.scan_chunk(chunk, target_group, code_index, cfg)
        if cfg.get("verify", False) and findings:
            findings = [verifier.verify(f, chunk, code_index, cfg) for f in findings]
            findings = [
                f for f in findings
                if f.get("verified") != "rejected"
                and float(f.get("confidence", 0.0)) >= float(cfg.get("verify_min_confidence", 0.35))
            ]
        return findings


def _group_for_class(vuln_class: str, cfg: dict[str, Any]) -> dict[str, Any]:
    for group in cfg.get("vuln_groups", []):
        if isinstance(group, dict) and vuln_class in group.get("classes", []):
            return group
    return {
        "name": "fast_omni",
        "classes": ["memory", "integer", "injection", "path_file", "auth_logic", "crypto_secret", "race"],
    }


def evaluate_configuration(
    label: str,
    cases: list[dict[str, Any]],
    cfg: dict[str, Any],
    include_negatives: bool = True,
) -> dict[str, Any]:
    """Bir yapilandirmayi (orn. RAG Acik / RAG Kapali) vakalar uzerinde olcer."""
    class_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    cwe_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    details: list[dict[str, Any]] = []
    started = time.monotonic()

    for case in cases:
        expected_cwe = str(case.get("cwe", "")).upper()
        expected_class = str(case.get("vuln_class", ""))
        lang = str(case.get("lang", "c"))

        # 1. Zafiyetli kod (Pozitif vaka)
        pos_findings = _scan_snippet(str(case["vulnerable_code"]), lang, expected_class, cfg)
        found_classes = {str(f.get("vuln_class", "")) for f in pos_findings}
        found_cwes = {str(f.get("cwe", "")).upper() for f in pos_findings}

        class_hit = expected_class in found_classes
        cwe_hit = expected_cwe in found_cwes
        if class_hit:
            class_counts["tp"] += 1
        else:
            class_counts["fn"] += 1
        if cwe_hit:
            cwe_counts["tp"] += 1
        else:
            cwe_counts["fn"] += 1

        # 2. Guvenli kod (Negatif vaka - False Positive olcumu)
        neg_fp = False
        if include_negatives and case.get("secure_code"):
            neg_findings = _scan_snippet(str(case["secure_code"]), lang, expected_class, cfg)
            neg_classes = {str(f.get("vuln_class", "")) for f in neg_findings}
            neg_cwes = {str(f.get("cwe", "")).upper() for f in neg_findings}
            if expected_class in neg_classes:
                class_counts["fp"] += 1
                neg_fp = True
            else:
                class_counts["tn"] += 1
            if expected_cwe in neg_cwes:
                cwe_counts["fp"] += 1
            else:
                cwe_counts["tn"] += 1

        details.append({
            "id": case.get("id", ""),
            "expected_cwe": expected_cwe,
            "expected_class": expected_class,
            "class_hit": class_hit,
            "cwe_hit": cwe_hit,
            "negative_fp": neg_fp,
        })

    elapsed = time.monotonic() - started
    return {
        "label": label,
        "cases": len(cases),
        "rag_top_k": int(cfg.get("rag_top_k", 0)),
        "use_hints": bool(cfg.get("use_hints", True)),
        "verify": bool(cfg.get("verify", False)),
        "elapsed_sec": round(elapsed, 2),
        "avg_sec_per_case": round(elapsed / max(1, len(cases)), 2),
        "class_metrics": compute_metrics(**class_counts),
        "cwe_metrics": compute_metrics(**cwe_counts),
        "details": details,
    }


def format_ablation_markdown(results: list[dict[str, Any]]) -> str:
    lines = [
        "# ZeroDayAgent Benchmark & Ablation Raporu",
        "",
        f"Olusturulma: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Sinif Bazli Ablation Tablosu (vuln_class)",
        "",
        "| Yapilandirma | RAG (top_k) | Hints | Verify | TP | FP | FN | Precision | Recall | F1 | Ort. Sure (sn) |",
        "|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for res in results:
        m = res["class_metrics"]
        lines.append(
            f"| {res['label']} | {res['rag_top_k']} | {'Acik' if res['use_hints'] else 'Kapali'} "
            f"| {'Acik' if res['verify'] else 'Kapali'} | {m['tp']} | {m['fp']} | {m['fn']} "
            f"| {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.2%} | {res['avg_sec_per_case']:.2f} |"
        )

    lines.extend([
        "",
        "## CWE Bazli Ablation Tablosu (Exact CWE)",
        "",
        "| Yapilandirma | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for res in results:
        m = res["cwe_metrics"]
        lines.append(
            f"| {res['label']} | {m['tp']} | {m['fp']} | {m['fn']} "
            f"| {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.2%} |"
        )
    lines.append("")
    return "\n".join(lines)


def _print_ablation_table(results: list[dict[str, Any]]) -> None:
    print(_color("=== ZeroDayAgent Benchmark & Ablation Tablosu ===", "1;36"))
    header = f"{'Yapilandirma':<18} {'RAG':<5} {'TP':>3} {'FP':>3} {'FN':>3} {'Prec':>8} {'Recall':>8} {'F1':>8} {'Sure(s)':>8}"
    print(_color(header, "1"))
    print("-" * len(header))
    for res in results:
        m = res["class_metrics"]
        rag_str = "Acik" if res["rag_top_k"] > 0 else "Yok"
        print(
            f"{res['label']:<18} {rag_str:<5} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3} "
            f"{m['precision']*100:>7.1f}% {m['recall']*100:>7.1f}% {m['f1']*100:>7.1f}% {res['elapsed_sec']:>8.2f}"
        )

    if len(results) >= 2:
        rag_on = next((r for r in results if r["label"] == "RAG_Acik"), None)
        rag_off = next((r for r in results if r["label"] == "RAG_Kapali"), None)
        if rag_on and rag_off:
            delta_f1 = (rag_on["class_metrics"]["f1"] - rag_off["class_metrics"]["f1"]) * 100.0
            sign = "+" if delta_f1 >= 0 else ""
            print()
            print(_color(f"RAG Etkisi (F1 farki): {sign}{delta_f1:.1f} puan", "1;32" if delta_f1 >= 0 else "1;33"))


def run_ablation(
    cfg: dict[str, Any],
    cases: list[dict[str, Any]],
    full_ablation: bool = False,
    include_negatives: bool = True,
) -> list[dict[str, Any]]:
    base_top_k = max(1, int(cfg.get("rag_top_k", 2)))
    configs: list[tuple[str, dict[str, Any]]] = [
        ("RAG_Acik", {**cfg, "rag_top_k": base_top_k, "use_tools": False}),
        ("RAG_Kapali", {**cfg, "rag_top_k": 0, "use_tools": False}),
    ]
    if full_ablation:
        configs.append(("Hints_Kapali", {**cfg, "rag_top_k": base_top_k, "use_hints": False, "use_tools": False}))
        configs.append(("Verify_Kapali", {**cfg, "rag_top_k": base_top_k, "verify": False, "use_tools": False}))

    return [
        evaluate_configuration(label, cases, run_cfg, include_negatives=include_negatives)
        for label, run_cfg in configs
    ]


def _self_test() -> int:
    from unittest.mock import patch
    import scanner

    cfg = _load_config(PROJECT_ROOT / "config.json")
    cfg["verify"] = False
    cases = load_eval_cases(cfg, limit=4, seed_only=True)
    assert len(cases) >= 2, "Eval vakalari yuklenemedi"

    def fake_chat(system: str, user: str, schema: dict[str, Any], run_cfg: dict[str, Any]) -> dict[str, Any]:
        has_rag = int(run_cfg.get("rag_top_k", 0)) > 0
        # Guvenli orneklerde bulgu uretme; zafiyetli ornekte RAG acikken tam eslesme, kapaliyken kismi eslesme
        for case in cases:
            if case["vulnerable_code"].splitlines()[0].strip() in user:
                if not has_rag and case["id"] == cases[-1]["id"]:
                    return {"reasoning": "No RAG context; missed subtle issue.", "findings": [], "tool_request": None}
                return {
                    "reasoning": "Matched vulnerable pattern.",
                    "findings": [{
                        "id": "bench", "file": "case.c", "line_start": 1, "line_end": 1,
                        "cwe": case["cwe"], "vuln_class": case["vuln_class"], "vuln_type": case["cwe"],
                        "severity": "high", "confidence": 0.88,
                        "reasoning": "Vulnerable flow detected.",
                        "description": case["rule_summary"],
                        "evidence": case["vulnerable_code"].splitlines()[0].strip(),
                        "fix": case["secure_code"],
                        "exploit_hint": "Controlled input",
                        "source": "scanner", "tool_trace": [], "verified": None, "verifier_note": "",
                    }],
                    "tool_request": None,
                }
        return {"reasoning": "Code appears safe.", "findings": [], "tool_request": None}

    with patch.object(scanner, "chat_json", side_effect=fake_chat):
        results = run_ablation(cfg, cases, full_ablation=False, include_negatives=True)

    _print_ablation_table(results)
    md = format_ablation_markdown(results)
    assert "RAG_Acik" in md and "RAG_Kapali" in md
    assert results[0]["class_metrics"]["f1"] >= results[1]["class_metrics"]["f1"]
    print(_color("\n[PASS] benchmark.py self-test basarili (Precision/Recall/F1 + RAG Ablation).", "1;32"))
    return 0


def main() -> int:
    os.system("")
    os.environ["HF_HUB_OFFLINE"] = "1"
    parser = argparse.ArgumentParser(description="ZeroDayAgent Precision/Recall/F1 ve RAG Ablation Benchmark")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.json"), help="Konfigurasyon JSON yolu")
    parser.add_argument("--cases", help="Ozel etiketli test vakalari JSON dosyasi")
    parser.add_argument("--limit", type=int, default=7, help="Test edilecek vaka sayisi (varsayilan: 7)")
    parser.add_argument("--all-corpus", action="store_true", help="Seed disindaki Juliet eval orneklerini de dahil et")
    parser.add_argument("--full-ablation", action="store_true", help="Hints ve Verify ablation satirlarini da ekle")
    parser.add_argument("--no-negatives", action="store_true", help="Guvenli (negatif) ornekleri atla")
    parser.add_argument("--out-dir", help="Benchmark cikti klasoru (varsayilan: config output_dir)")
    parser.add_argument("--self-test", action="store_true", help="Deterministik benchmark self-testini calistir")
    args = parser.parse_args()

    if args.self_test:
        return _self_test()

    cfg = _load_config(Path(args.config))
    cases = load_eval_cases(
        cfg,
        limit=args.limit,
        seed_only=not args.all_corpus,
        cases_path=args.cases,
    )
    if not cases:
        print("Degerlendirilecek vaka bulunamadi.", file=sys.stderr)
        return 1

    print(f"Benchmark basliyor: {len(cases)} etiketli vaka (RAG Acik vs RAG Kapali)...")
    results = run_ablation(
        cfg,
        cases,
        full_ablation=args.full_ablation,
        include_negatives=not args.no_negatives,
    )
    _print_ablation_table(results)

    out_dir = _project_path(args.out_dir or cfg.get("output_dir", "./output"))
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "benchmark_results.json"
    md_path = out_dir / "benchmark_ablation.md"
    json_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(format_ablation_markdown(results), encoding="utf-8")
    print(f"\nKaydedildi: {md_path} ve {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
