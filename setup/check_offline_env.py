#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Faz C-3: Cevrimdisi (air-gapped) ortam ve proje butunlugu dogrulama betigi.

Sifir harici bagimlilik (stdlib only) ilkesine uygundur.
Tek ag cagrisi yerel Ollama uc noktasidir (http://127.0.0.1:11434/api/tags).
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REQUIRED_DIRS = ("data", "data/raw", "prompts", "setup", "output")
REQUIRED_PROMPTS = (
    "cwe_enum.json",
    "group_mem_int.txt",
    "group_inj_path.txt",
    "group_logic_crypto_race.txt",
    "fast_omni.txt",
    "verifier.txt",
)
RAG_PLACEHOLDER_PROMPTS = (
    "group_mem_int.txt",
    "group_inj_path.txt",
    "group_logic_crypto_race.txt",
    "fast_omni.txt",
)
REQUIRED_CONFIG_KEYS = (
    "model",
    "embed_model",
    "ollama_url",
    "ollama_options",
    "vuln_groups",
    "output_dir",
    "seed_corpus_path",
    "rag_corpus_path",
    "rag_split_path",
    "rag_index_path",
)


def _color(text: str, code: str) -> str:
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def _project_path(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _check_python_version() -> dict[str, Any]:
    ok = sys.version_info >= (3, 10)
    ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    return {
        "name": "python_version",
        "status": "PASS" if ok else "FAIL",
        "detail": f"Python {ver} (minimum 3.10)",
    }


def _check_directories() -> dict[str, Any]:
    missing = [rel for rel in REQUIRED_DIRS if not (PROJECT_ROOT / rel).is_dir()]
    return {
        "name": "directories",
        "status": "PASS" if not missing else "FAIL",
        "detail": "Tum gerekli klasorler mevcut" if not missing else f"Eksik klasorler: {', '.join(missing)}",
    }


def _check_config() -> tuple[dict[str, Any], dict[str, Any]]:
    cfg_path = PROJECT_ROOT / "config.json"
    if not cfg_path.is_file():
        return {
            "name": "config_json",
            "status": "FAIL",
            "detail": "config.json bulunamadi",
        }, {}
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "name": "config_json",
            "status": "FAIL",
            "detail": f"config.json okunamadi: {exc}",
        }, {}
    if not isinstance(cfg, dict):
        return {
            "name": "config_json",
            "status": "FAIL",
            "detail": "config.json bir JSON nesnesi degil",
        }, {}
    missing = [key for key in REQUIRED_CONFIG_KEYS if key not in cfg]
    ollama_url = str(cfg.get("ollama_url", ""))
    is_local = ollama_url.startswith("http://127.0.0.1") or ollama_url.startswith("http://localhost")
    if missing:
        return {
            "name": "config_json",
            "status": "FAIL",
            "detail": f"Eksik anahtarlar: {', '.join(missing)}",
        }, cfg
    if not is_local:
        return {
            "name": "config_json",
            "status": "FAIL",
            "detail": f"ollama_url yerel adres degil: {ollama_url}",
        }, cfg
    return {
        "name": "config_json",
        "status": "PASS",
        "detail": f"Gecerli (model={cfg.get('model')}, embed={cfg.get('embed_model')}, url={ollama_url})",
    }, cfg


def _check_prompts() -> dict[str, Any]:
    prompts_dir = PROJECT_ROOT / "prompts"
    missing = []
    empty = []
    no_rag = []
    for fname in REQUIRED_PROMPTS:
        path = prompts_dir / fname
        if not path.is_file():
            missing.append(fname)
            continue
        content = path.read_text(encoding="utf-8", errors="replace").strip()
        if not content:
            empty.append(fname)
            continue
        if fname in RAG_PLACEHOLDER_PROMPTS and "{RAG_EXAMPLES}" not in content:
            no_rag.append(fname)

    cwe_ok = True
    cwe_count = 0
    enum_path = prompts_dir / "cwe_enum.json"
    if enum_path.is_file():
        try:
            enum_data = json.loads(enum_path.read_text(encoding="utf-8"))
            cwe_count = len(enum_data.get("all_cwes", []))
            cwe_ok = cwe_count > 0 and isinstance(enum_data.get("classes"), dict)
        except (OSError, json.JSONDecodeError):
            cwe_ok = False

    issues = []
    if missing:
        issues.append(f"eksik: {', '.join(missing)}")
    if empty:
        issues.append(f"bos: {', '.join(empty)}")
    if no_rag:
        issues.append(f"{{RAG_EXAMPLES}} eksik: {', '.join(no_rag)}")
    if not cwe_ok:
        issues.append("cwe_enum.json gecersiz")

    return {
        "name": "prompts",
        "status": "PASS" if not issues else "FAIL",
        "detail": f"Tum promptlar hazir ({cwe_count} CWE)" if not issues else "; ".join(issues),
    }


def _check_rag_artifacts(cfg: dict[str, Any]) -> dict[str, Any]:
    seed_path = _project_path(cfg.get("seed_corpus_path", "./data/seed_rag_corpus.json"))
    corpus_path = _project_path(cfg.get("rag_corpus_path", "./data/rag_corpus.jsonl"))
    split_path = _project_path(cfg.get("rag_split_path", "./data/rag_split.json"))
    index_path = _project_path(cfg.get("rag_index_path", "./data/rag_index.json"))

    if not seed_path.is_file():
        return {
            "name": "rag_data",
            "status": "FAIL",
            "detail": f"Seed corpus bulunamadi: {seed_path.name}",
        }
    warnings = []
    if not corpus_path.is_file():
        warnings.append("rag_corpus.jsonl yok (python data_prep.py calistirin)")
    if not split_path.is_file():
        warnings.append("rag_split.json yok (python data_prep.py calistirin)")
    if not index_path.is_file():
        warnings.append("rag_index.json yok (python rag_engine.py --train calistirin)")

    if warnings:
        return {
            "name": "rag_data",
            "status": "WARN",
            "detail": "; ".join(warnings),
        }
    try:
        split = json.loads(split_path.read_text(encoding="utf-8"))
        train_n = len(split.get("train", []))
        eval_n = len(split.get("eval", []))
    except (OSError, json.JSONDecodeError):
        train_n, eval_n = 0, 0
    return {
        "name": "rag_data",
        "status": "PASS",
        "detail": f"Seed, corpus, split (train={train_n}, eval={eval_n}) ve indeks hazir",
    }


def _check_stdlib_only() -> dict[str, Any]:
    py_files = sorted(PROJECT_ROOT.glob("*.py")) + sorted((PROJECT_ROOT / "setup").glob("*.py"))
    stdlib = set(getattr(sys, "stdlib_module_names", set()))
    local_mods = {path.stem for path in py_files}
    external_found: dict[str, list[str]] = {}
    syntax_errors: list[str] = []

    for path in py_files:
        if path.stat().st_size == 0:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:
            syntax_errors.append(f"{path.name}:{exc.lineno}")
            continue
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imports.add(node.module.split(".")[0])
        ext = sorted(imports - stdlib - local_mods)
        if ext:
            external_found[path.relative_to(PROJECT_ROOT).as_posix()] = ext

    if syntax_errors:
        return {
            "name": "stdlib_only",
            "status": "FAIL",
            "detail": f"Sozdizimi hatasi: {', '.join(syntax_errors)}",
        }
    if external_found:
        formatted = ", ".join(f"{file}: {mods}" for file, mods in external_found.items())
        return {
            "name": "stdlib_only",
            "status": "FAIL",
            "detail": f"Yasakli harici paket tespit edildi -> {formatted}",
        }
    return {
        "name": "stdlib_only",
        "status": "PASS",
        "detail": f"{len(py_files)} Python dosyasinda harici bagimlilik yok (stdlib-only)",
    }


def _model_present(target: str, installed: list[str]) -> bool:
    if not target:
        return False
    return any(
        name == target or (":" not in target and name.startswith(target + ":"))
        for name in installed
    )


def _check_ollama(cfg: dict[str, Any]) -> dict[str, Any]:
    base_url = str(cfg.get("ollama_url", "http://127.0.0.1:11434")).rstrip("/")
    chat_model = str(cfg.get("model", "qwen2.5-coder:7b"))
    embed_model = str(cfg.get("embed_model", "nomic-embed-text"))
    request = urllib.request.Request(base_url + "/api/tags")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=4) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {
            "name": "ollama_local",
            "status": "WARN",
            "detail": f"Yerel Ollama erisilemiyor ({base_url}): {exc}",
        }

    installed = [
        str(item.get("name", ""))
        for item in payload.get("models", [])
        if isinstance(item, dict) and item.get("name")
    ]
    missing = []
    if not _model_present(chat_model, installed):
        missing.append(chat_model)
    if not _model_present(embed_model, installed):
        missing.append(embed_model)

    if missing:
        return {
            "name": "ollama_local",
            "status": "WARN",
            "detail": f"Ollama aktif, eksik modeller: {', '.join(missing)}",
        }
    return {
        "name": "ollama_local",
        "status": "PASS",
        "detail": f"Ollama aktif; {chat_model} ve {embed_model} yuklu ({len(installed)} yerel model)",
    }


def _check_offline_env_vars() -> dict[str, Any]:
    locks = ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "OLLAMA_NO_CLOUD")
    active = [var for var in locks if os.environ.get(var) == "1"]
    return {
        "name": "offline_env_locks",
        "status": "PASS",
        "detail": (
            f"Aktif kilitler: {', '.join(active)}"
            if active
            else "main.py calisirken HF_HUB_OFFLINE=1 otomatik kilitlenir"
        ),
    }


def run_checks() -> list[dict[str, Any]]:
    cfg_check, cfg = _check_config()
    return [
        _check_python_version(),
        _check_directories(),
        cfg_check,
        _check_prompts(),
        _check_rag_artifacts(cfg),
        _check_stdlib_only(),
        _check_ollama(cfg),
        _check_offline_env_vars(),
    ]


def _print_report(results: list[dict[str, Any]]) -> None:
    print(_color("=== ZeroDayAgent Cevrimdisi Ortam Kontrolu ===", "1;36"))
    status_colors = {"PASS": "1;32", "WARN": "1;33", "FAIL": "1;31"}
    for item in results:
        tag = _color(f"[{item['status']}]", status_colors.get(item["status"], "0"))
        print(f"  {tag} {item['name']:<20} {item['detail']}")

    pass_n = sum(1 for r in results if r["status"] == "PASS")
    warn_n = sum(1 for r in results if r["status"] == "WARN")
    fail_n = sum(1 for r in results if r["status"] == "FAIL")
    print()
    print(f"Ozet: {pass_n} PASS, {warn_n} WARN, {fail_n} FAIL (toplam {len(results)})")


def main() -> int:
    os.system("")
    parser = argparse.ArgumentParser(description="ZeroDayAgent cevrimdisi ortam dogrulama araci")
    parser.add_argument("--json", action="store_true", help="Sonuclari JSON olarak yazdir")
    parser.add_argument("--strict", action="store_true", help="WARN durumlarinda da sifirdan farkli cikis kodu don")
    args = parser.parse_args()

    results = run_checks()
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        _print_report(results)

    has_fail = any(r["status"] == "FAIL" for r in results)
    has_warn = any(r["status"] == "WARN" for r in results)
    if has_fail or (args.strict and has_warn):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
