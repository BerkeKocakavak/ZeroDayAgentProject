#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Faz C-3: Cevrimdisi (air-gapped) ortam kilitli, canli ilerleme cubuklu ana CLI.

Sifir harici bagimlilik (stdlib only) ilkesine uygundur.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any


# Dis ag erisimini onlemek icin ortam degiskenlerini program basinda kilitle
OFFLINE_ENV_LOCKS = {
    "HF_HUB_OFFLINE": "1",
    "TRANSFORMERS_OFFLINE": "1",
    "HF_DATASETS_OFFLINE": "1",
    "OLLAMA_NO_CLOUD": "1",
    "NO_PROXY": "127.0.0.1,localhost",
    "no_proxy": "127.0.0.1,localhost",
}


def lock_offline_environment() -> None:
    for key, value in OFFLINE_ENV_LOCKS.items():
        os.environ[key] = value


lock_offline_environment()

PROJECT_ROOT = Path(__file__).resolve().parent


def _is_tty() -> bool:
    return bool(hasattr(sys.stdout, "isatty") and sys.stdout.isatty())


def _color(text: str, code: str) -> str:
    if not _is_tty():
        return text
    return f"\033[{code}m{text}\033[0m"


class LiveProgressBar:
    """Stdlib-only ANSI canli ilerleme cubugu."""

    def __init__(self, width: int = 28) -> None:
        self.width = max(10, width)
        self.started_at = time.monotonic()
        self.total_steps = 1
        self.completed_steps = 0
        self.phase = "Hazirlaniyor"
        self._last_line_len = 0

    def set_total(self, total: int) -> None:
        self.total_steps = max(1, total)

    def advance(self, phase: str, delta: int = 1) -> None:
        self.completed_steps += delta
        if self.completed_steps > self.total_steps:
            self.total_steps = self.completed_steps
        self.phase = phase
        self.render()

    def update(self, phase: str) -> None:
        self.phase = phase
        self.render()

    def render(self, done: bool = False) -> None:
        ratio = 1.0 if done else min(1.0, self.completed_steps / max(1, self.total_steps))
        filled = int(round(self.width * ratio))
        bar = "#" * filled + "-" * (self.width - filled)
        percent = int(round(ratio * 100))
        elapsed = time.monotonic() - self.started_at
        line = f"[{bar}] {percent:3d}% ({self.completed_steps}/{self.total_steps}) | {elapsed:5.1f}s | {self.phase}"

        if _is_tty():
            pad = max(0, self._last_line_len - len(line))
            sys.stdout.write("\r" + line + (" " * pad))
            if done:
                sys.stdout.write("\n")
            sys.stdout.flush()
            self._last_line_len = len(line)
        elif done or self.completed_steps == self.total_steps:
            print(line)

    def finish(self, phase: str = "Tamamlandi") -> None:
        self.completed_steps = self.total_steps
        self.phase = phase
        self.render(done=True)


def _load_config(config_path: Path) -> dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Gecersiz config dosyasi: {config_path}")
    return data


def _run_with_progress(target_path: str, cfg: dict[str, Any]) -> dict[str, Any]:
    import chunker
    import pipeline
    import scanner
    import verifier

    bar = LiveProgressBar()
    bar.update("Hedef indeksleniyor ve parcalaniyor")

    orig_chunk_path = chunker.chunk_path
    orig_scan_chunk = scanner.scan_chunk
    orig_verify = verifier.verify

    num_groups = 1 if str(cfg.get("scan_mode", "auto")).lower() == "fast" else len(cfg.get("vuln_groups", [])) or 3
    verify_enabled = bool(cfg.get("verify", True)) and str(cfg.get("scan_mode", "auto")).lower() != "fast"

    def wrapped_chunk_path(path: str, c: dict[str, Any], idx: object = None) -> list[dict[str, Any]]:
        chunks = orig_chunk_path(path, c, idx)
        est_scans = max(1, len(chunks) * num_groups)
        if str(c.get("scan_mode", "auto")).lower() == "auto":
            est_scans += min(2, len(chunks))
        bar.set_total(est_scans + (len(chunks) if verify_enabled else 0))
        bar.update(f"{len(chunks)} kod parcasi hazirlandi")
        return chunks

    def wrapped_scan_chunk(chunk: dict[str, Any], vuln_group: dict[str, Any], idx: object, c: dict[str, Any]) -> list[dict[str, Any]]:
        gname = str(vuln_group.get("name", "group"))
        cname = str(chunk.get("name", chunk.get("file", "chunk")))
        bar.update(f"Taraniyor [{gname}] -> {cname}")
        found = orig_scan_chunk(chunk, vuln_group, idx, c)
        bar.advance(f"Tarandi [{gname}] -> {cname} ({len(found)} bulgu)")
        return found

    def wrapped_verify(finding: dict[str, Any], chunk: dict[str, Any], idx: object, c: dict[str, Any]) -> dict[str, Any]:
        cwe = str(finding.get("cwe", "CWE"))
        bar.update(f"Dogrulaniyor -> {cwe} ({finding.get('file', '')}:{finding.get('line_start', '?')})")
        verified = orig_verify(finding, chunk, idx, c)
        bar.advance(f"Dogrulandi -> {cwe} [{verified.get('verified', 'none')}]")
        return verified

    chunker.chunk_path = wrapped_chunk_path
    scanner.scan_chunk = wrapped_scan_chunk
    verifier.verify = wrapped_verify
    try:
        result = pipeline.run(target_path, cfg)
        bar.finish("Tarama ve raporlama tamamlandi")
        return result
    finally:
        chunker.chunk_path = orig_chunk_path
        scanner.scan_chunk = orig_scan_chunk
        verifier.verify = orig_verify


def _print_summary(result: dict[str, Any]) -> None:
    findings = result.get("findings", [])
    coverage = result.get("coverage", {})
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        sev = str(item.get("severity", "medium")).lower()
        if sev in sev_counts:
            sev_counts[sev] += 1

    print()
    print(_color("=== Tarama Ozeti ===", "1;36"))
    print(f"  Hedef         : {result.get('target')}")
    print(f"  Mod           : {result.get('mode')}")
    print(f"  Kapsam        : {coverage.get('files', 0)} dosya, {coverage.get('chunks_scanned', 0)}/{coverage.get('chunks_total', 0)} parca")
    print(f"  Sure          : {float(coverage.get('elapsed_sec', 0.0)):.2f} sn")
    crit_s = _color(f"critical={sev_counts['critical']}", "1;31")
    high_s = _color(f"high={sev_counts['high']}", "31")
    med_s = _color(f"medium={sev_counts['medium']}", "33")
    low_s = _color(f"low={sev_counts['low']}", "36")
    print(f"  Bulgular ({len(findings)}) : {crit_s}, {high_s}, {med_s}, {low_s}")
    print(f"  Rapor         : {result.get('report_path')}")
    print(f"  Ajan Izi      : {result.get('agent_trace_path')}")

    if findings:
        print()
        print(_color("En Onemli Bulgular:", "1"))
        for idx, item in enumerate(findings[:10], start=1):
            verdict = item.get("verified") or "unverified"
            print(
                f"  {idx:2d}. [{item.get('severity', 'medium').upper():<8}] "
                f"{item.get('cwe', '?'):<8} {item.get('file', '?')}:{item.get('line_start', '?')} "
                f"(conf={float(item.get('confidence', 0.0)):.2f}, {verdict})"
            )


def _self_test() -> int:
    import tempfile
    from unittest.mock import patch
    import scanner
    import verifier

    assert os.environ.get("HF_HUB_OFFLINE") == "1", "HF_HUB_OFFLINE=1 kilitlenemedi"
    assert os.environ.get("TRANSFORMERS_OFFLINE") == "1", "TRANSFORMERS_OFFLINE=1 kilitlenemedi"

    def fake_scan(system: str, user: str, schema: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
        return {
            "reasoning": "Unbounded strcpy into stack buffer.",
            "findings": [{
                "id": "demo", "file": "sample.c", "line_start": 4, "line_end": 4,
                "cwe": "CWE-787", "vuln_class": "memory", "vuln_type": "Out-of-bounds Write",
                "severity": "high", "confidence": 0.9,
                "reasoning": "strcpy writes without length bound.",
                "description": "Stack buffer overflow via strcpy.",
                "evidence": "strcpy(buf, src);",
                "fix": "Use snprintf(buf, sizeof(buf), \"%s\", src);",
                "exploit_hint": "Input longer than 16 bytes.",
                "source": "scanner", "tool_trace": [], "verified": None, "verifier_note": "",
            }],
            "tool_request": None,
        }

    def fake_verify(system: str, user: str, schema: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
        return {"verdict": "confirmed", "verifier_note": "Confirmed overflow.", "missing_function": None}

    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.c"
        sample.write_text(
            "#include <string.h>\nvoid f(char *src) {\n  char buf[16];\n  strcpy(buf, src);\n}\n",
            encoding="utf-8",
        )
        cfg = _load_config(PROJECT_ROOT / "config.json")
        cfg["scan_mode"] = "deep"
        cfg["output_dir"] = str(Path(tmp) / "out")
        cfg["verify"] = True
        with patch.object(scanner, "chat_json", side_effect=fake_scan), \
             patch.object(verifier, "chat_json", side_effect=fake_verify):
            result = _run_with_progress(str(sample), cfg)
        _print_summary(result)
        assert Path(result["report_path"]).is_file(), "rapor.md olusturulamadi"
        assert len(result["findings"]) >= 1, "Bulgu bekleniyordu"
    print(_color("\n[PASS] main.py self-test basarili (HF_HUB_OFFLINE=1 kilitli).", "1;32"))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ZeroDayAgent - Yerel, Cevrimdisi (Air-Gapped) Agentic Zafiyet Tarayici CLI"
    )
    parser.add_argument("target", nargs="?", help="Taranacak kaynak kod dosyasi veya proje klasoru")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.json"), help="Konfigurasyon JSON yolu")
    parser.add_argument("--mode", choices=("auto", "deep", "group", "fast"), help="Tarama modu (config'i ezer)")
    parser.add_argument("--out", help="Rapor cikti klasoru (config'i ezer)")
    parser.add_argument("--budget", type=float, help="Toplam zaman butcesi (saniye)")
    parser.add_argument("--no-rag", action="store_true", help="RAG ornek enjeksiyonunu kapat (rag_top_k=0)")
    parser.add_argument("--no-verify", action="store_true", help="Yargic ajan dogrulamasini kapat")
    parser.add_argument("--no-tools", action="store_true", help="Agentic kod inceleme araclarini kapat")
    parser.add_argument("--check-env", action="store_true", help="Cevrimdisi ortam kontrolunu calistir ve cik")
    parser.add_argument("--self-test", action="store_true", help="Deterministik CLI self-testini calistir")
    return parser


def main() -> int:
    os.system("")
    lock_offline_environment()
    parser = build_parser()
    args = parser.parse_args()

    if args.self_test:
        return _self_test()

    if args.check_env:
        sys.path.insert(0, str(PROJECT_ROOT / "setup"))
        import check_offline_env
        results = check_offline_env.run_checks()
        check_offline_env._print_report(results)
        return 1 if any(r["status"] == "FAIL" for r in results) else 0

    if not args.target:
        parser.print_help()
        return 0

    print(_color("=== ZeroDayAgent (Offline / Air-Gapped Mode) ===", "1;36"))
    print(f"Ortam kilidi: HF_HUB_OFFLINE={os.environ.get('HF_HUB_OFFLINE')} | Hedef: {args.target}")

    try:
        cfg = _load_config(Path(args.config))
        if args.mode:
            cfg["scan_mode"] = args.mode
        if args.out:
            cfg["output_dir"] = args.out
        if args.budget is not None:
            cfg["total_budget_sec"] = args.budget
        if args.no_rag:
            cfg["rag_top_k"] = 0
        if args.no_verify:
            cfg["verify"] = False
        if args.no_tools:
            cfg["use_tools"] = False

        result = _run_with_progress(args.target, cfg)
        _print_summary(result)
        return 0
    except KeyboardInterrupt:
        print(_color("\nTarama kullanici tarafindan durduruldu.", "1;33"), file=sys.stderr)
        return 130
    except (OSError, ValueError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
        print(_color(f"\nHata: {exc}", "1;31"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
