#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Faz B-3: String-korumalı yorum temizleme ve fonksiyon bazli chunk uretimi.

Dis arayuz:
    chunk_path(path: str, cfg: dict, index: object = None) -> list[dict]

Yalnizca Python standart kutuphanesini kullanir. Yorumlar silinmez; satir sonlari
korunarak boslukla maskelenir. Boylece hem karakter offset'leri hem de gercek satir
numaralari degismez.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any


# CodeIndex ile ayni kaynak uzantilari. Bilinmeyen uzantilar da tek bir dosya
# kapsami chunk'i olarak islenebilir; ancak klasor taramasina dahil edilmez.
SOURCE_EXTENSIONS = {
    ".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cxx", ".hxx", ".ipp",
    ".inl", ".tpp", ".m", ".mm", ".py", ".js", ".jsx", ".ts", ".tsx",
    ".java", ".cs", ".php",
}
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", "build", "dist",
}
DEFAULT_CHUNK_MAX_LINES = 110
DEFAULT_CHUNK_OVERLAP_LINES = 20
DEFAULT_CONTEXT_MAX_CHARS = 3000

LANG_BY_EXTENSION = {
    ".c": "c", ".h": "c", ".m": "c", ".mm": "cpp",
    ".cc": "cpp", ".hh": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".cxx": "cpp", ".hxx": "cpp", ".ipp": "cpp", ".inl": "cpp", ".tpp": "cpp",
    ".py": "python", ".java": "java", ".php": "php",
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
}

PYTHON_EXTENSIONS = {".py"}
PHP_EXTENSIONS = {".php"}
C_FAMILY_EXTENSIONS = {
    ".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cxx", ".hxx", ".ipp",
    ".inl", ".tpp", ".m", ".mm", ".java", ".cs", ".js", ".jsx", ".ts", ".tsx",
}


def _language_for(path: Path, record: dict[str, Any] | None = None) -> str:
    """Dosya uzantisindan hints.py'nin bekledigi dil adini dondurur."""
    if record and isinstance(record.get("lang"), str):
        value = record["lang"].strip().lower()
        aliases = {"c++": "cpp", "cc": "cpp", "cxx": "cpp", "py": "python",
                   "javascript": "js", "typescript": "js", "node": "js"}
        value = aliases.get(value, value)
        if value in {"c", "cpp", "python", "java", "php", "js", "unknown"}:
            return value
    return LANG_BY_EXTENSION.get(path.suffix.lower(), "unknown")


def _cpp_raw_string_end(source: str, start: int) -> int | None:
    """C++ raw string literalinin bitis offset'ini bulur (bulunamazsa None)."""
    n = len(source)
    # R"delimiter( ... )delimiter" ve u8R/uR/UR/LR on ekleri.
    prefix_start = start
    if source.startswith("u8R\"", start):
        quote_pos = start + 3
    elif start + 1 < n and source[start] in "uUL" and source.startswith('R"', start + 1):
        quote_pos = start + 2
    elif source.startswith('R"', start):
        quote_pos = start + 1
    else:
        return None

    open_paren = source.find("(", quote_pos + 1, min(n, quote_pos + 19))
    if open_paren == -1:
        return None
    delimiter = source[quote_pos + 1:open_paren]
    if len(delimiter) > 16 or any(ch.isspace() or ch in "\\()" for ch in delimiter):
        return None
    terminator = ")" + delimiter + '"'
    close_pos = source.find(terminator, open_paren + 1)
    if close_pos == -1:
        return n
    return close_pos + len(terminator)


def _blank_comments(source: str, language: str) -> str:
    """Yorum karakterlerini boslukla degistirir; stringleri ve '\\n'leri korur.

    Desteklenen yorumlar:
      - C/C++/Java/JS/PHP: // ve /* ... */
      - Python/PHP: # satir yorumu

    C/C++ raw stringleri, Python uc tirnakli stringleri ve JS template literal'lari
    da string kabul edilir. Maskeleme kaynak metinle bire bir ayni uzunluktadir.
    """
    if not isinstance(source, str) or not source:
        return source if isinstance(source, str) else ""

    lang = language.lower()
    hash_comments = lang in {"python", "php"}
    c_family = lang in {"c", "cpp", "java", "js", "php", "unknown"}
    out = list(source)
    n = len(source)
    i = 0
    state = "normal"
    quote = ""
    triple = False

    while i < n:
        ch = source[i]

        if state == "normal":
            # C++ raw string literal:  R"tag(... )tag"
            if lang in {"c", "cpp"}:
                raw_end = _cpp_raw_string_end(source, i)
                if raw_end is not None:
                    i = raw_end
                    continue

            if c_family and source.startswith("//", i):
                out[i] = out[i + 1] = " "
                i += 2
                state = "line_comment"
                continue
            if c_family and source.startswith("/*", i):
                out[i] = out[i + 1] = " "
                i += 2
                state = "block_comment"
                continue
            if hash_comments and ch == "#":
                out[i] = " "
                i += 1
                state = "line_comment"
                continue
            if ch in ("'", '"', "`"):
                quote = ch
                triple = (
                    (lang == "python" and ch in ("'", '"') and source.startswith(ch * 3, i))
                    or (lang == "java" and ch == '"' and source.startswith('\"\"\"', i))
                )
                width = 3 if triple else 1
                # String delimiters remain untouched; only their contents are skipped.
                i += width
                state = "string"
                continue
            i += 1
            continue

        if state == "line_comment":
            # CRLF satir sonundaki hem CR hem LF karakterini aynen koru.
            if ch == "\n":
                state = "normal"
            elif ch != "\r":
                out[i] = " "
            i += 1
            continue

        if state == "block_comment":
            if source.startswith("*/", i):
                out[i] = out[i + 1] = " "
                i += 2
                state = "normal"
            else:
                if ch not in "\r\n":
                    out[i] = " "
                i += 1
            continue

        # state == string
        terminator = quote * (3 if triple else 1)
        if ch == "\\":
            # Escaped quote/comment marker is part of the string. Do not alter it.
            i += 2 if i + 1 < n else 1
            continue
        if source.startswith(terminator, i):
            i += len(terminator)
            state = "normal"
            continue
        if ch == "\n" and not triple and quote != "`":
            # Kapanmamis tek satirli string: bozuk kaynakta sonraki satirlari yutma.
            state = "normal"
        i += 1

    return "".join(out)


def _blank_strings_for_parsing(source: str, language: str) -> str:
    """Brace/def tespiti icin stringleri maskeler; satir ve offset'leri korur."""
    out = list(source)
    n = len(source)
    i = 0
    lang = language.lower()
    state = "normal"
    quote = ""
    triple = False

    while i < n:
        ch = source[i]
        if state == "normal":
            if lang in {"c", "cpp"}:
                raw_end = _cpp_raw_string_end(source, i)
                if raw_end is not None:
                    for p in range(i, raw_end):
                        if source[p] not in "\r\n":
                            out[p] = " "
                    i = raw_end
                    continue
            if ch in ("'", '"', "`"):
                quote = ch
                triple = (
                    (lang == "python" and ch in ("'", '"') and source.startswith(ch * 3, i))
                    or (lang == "java" and ch == '"' and source.startswith('\"\"\"', i))
                )
                width = 3 if triple else 1
                for p in range(i, min(i + width, n)):
                    if source[p] not in "\r\n":
                        out[p] = " "
                i += width
                state = "string"
            else:
                i += 1
            continue

        terminator = quote * (3 if triple else 1)
        if ch == "\\":
            if ch not in "\r\n":
                out[i] = " "
            if i + 1 < n:
                if source[i + 1] not in "\r\n":
                    out[i + 1] = " "
                i += 2
            else:
                i += 1
            continue
        if source.startswith(terminator, i):
            for p in range(i, min(i + len(terminator), n)):
                if source[p] not in "\r\n":
                    out[p] = " "
            i += len(terminator)
            state = "normal"
            continue
        if ch == "\n" and not triple and quote != "`":
            state = "normal"
            i += 1
            continue
        if ch not in "\r\n":
            out[i] = " "
        i += 1

    return "".join(out)


def _source_lines(source: str) -> list[str]:
    """Kaynak satirlarini 1-tabanli fiziksel satir numaralarina uygun ayirir."""
    if not source:
        return []
    lines = source.split("\n")
    if source.endswith("\n"):
        lines.pop()  # son newline yeni bir kod satiri yaratmaz
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def _line_of(source: str, offset: int) -> int:
    return source.count("\n", 0, max(0, min(offset, len(source)))) + 1


def _fallback_spans(source: str, language: str) -> list[dict[str, Any]]:
    """index.py kullanilamazsa temel Python ve C-benzeri fonksiyon sinirlari bulur."""
    spans: list[dict[str, Any]] = []
    if language == "python":
        lines = _source_lines(source)
        def_re = __import__("re").compile(r"^(?P<indent>[ \t]*)(?:async[ \t]+)?def[ \t]+(?P<name>[A-Za-z_]\w*)\s*\(")
        for idx, line in enumerate(lines):
            match = def_re.match(line)
            if not match:
                continue
            indent = len(match.group("indent").expandtabs(8))
            start_idx = idx
            # Fonksiyona bitisik decorator satirlari da parcaya dahil edilir.
            while start_idx > 0 and lines[start_idx - 1].lstrip().startswith("@"):
                start_idx -= 1
            end_idx = len(lines) - 1
            for j in range(idx + 1, len(lines)):
                candidate = lines[j]
                if not candidate.strip():
                    continue
                candidate_indent = len(candidate) - len(candidate.lstrip(" \t"))
                candidate_indent = len(candidate[:candidate_indent].expandtabs(8))
                if candidate_indent <= indent:
                    end_idx = j - 1
                    break
            spans.append({"name": match.group("name"), "line_start": start_idx + 1,
                          "line_end": max(idx + 1, end_idx + 1), "lang": "python"})
        return spans

    if language not in {"c", "cpp", "java", "js", "php", "unknown"}:
        return spans

    code = _blank_strings_for_parsing(source, language)
    stack: list[int] = []
    brace_pairs: dict[int, int] = {}
    for pos, char in enumerate(code):
        if char == "{":
            stack.append(pos)
        elif char == "}" and stack:
            brace_pairs[stack.pop()] = pos

    control_words = {"if", "for", "while", "switch", "catch", "do", "try", "else", "class",
                     "struct", "union", "enum", "namespace", "sizeof", "return"}
    import re
    for open_pos, close_pos in sorted(brace_pairs.items()):
        boundary = max(code.rfind(";", 0, open_pos), code.rfind("{", 0, open_pos),
                       code.rfind("}", 0, open_pos)) + 1
        header = code[boundary:open_pos].strip()
        # Basit fonksiyon imzasi: isim(parametreler) ve ardindan opsiyonel qualifier.
        candidates = list(re.finditer(
            r"(~?[A-Za-z_]\w*(?:::[~A-Za-z_]\w*)*|operator\s*[^\s(]+)\s*\([^;{}]*\)"
            r"\s*(?:(?:const|noexcept|override|final|volatile|\&\&|\&)\s*)*$", header
        ))
        if not candidates:
            continue
        name = candidates[-1].group(1).replace(" ", "")
        if name in control_words or name.split("::")[-1] in control_words:
            continue
        # Struct/class/namespace govdelerini fonksiyon olarak kabul etme.
        if re.search(r"\b(class|struct|union|enum|namespace)\b", header):
            continue
        # Start at the function identifier, not at the previous top-level
        # semicolon/brace (which may be many lines earlier, e.g. after #include).
        raw_header = code[boundary:open_pos]
        leading = len(raw_header) - len(raw_header.lstrip())
        function_offset = boundary + leading + candidates[-1].start()
        spans.append({"name": name, "line_start": _line_of(source, function_offset),
                      "line_end": _line_of(source, close_pos), "lang": language})
    return spans


def _normalise_spans(spans: list[dict[str, Any]], total_lines: int) -> list[dict[str, Any]]:
    """Gecersiz/tekrarlanan araliklari ayiklar; ic ice span'lerde dis fonksiyonu korur."""
    valid: list[dict[str, Any]] = []
    seen: set[tuple[int, int, str]] = set()
    for original in spans:
        try:
            start = int(original.get("line_start", 0))
            end = int(original.get("line_end", 0))
        except (TypeError, ValueError):
            continue
        if start < 1 or end < start or start > total_lines:
            continue
        end = min(end, total_lines)
        name = str(original.get("name") or original.get("function") or "<function>")
        key = (start, end, name)
        if key in seen:
            continue
        seen.add(key)
        valid.append({**original, "name": name, "line_start": start, "line_end": end})

    # En dis aralik onceliklidir. Ic ice tanimlar dis fonksiyon chunk'inda yer alir;
    # boylece ayni satirlar iki kez taranip yinelenen bulgu uretilmez.
    valid.sort(key=lambda item: (item["line_start"], -item["line_end"], item["name"]))
    result: list[dict[str, Any]] = []
    occupied_until = 0
    for item in valid:
        if item["line_start"] <= occupied_until:
            continue
        result.append(item)
        occupied_until = item["line_end"]
    return result


def _get_file_records(index: object, file_path: Path, root: Path) -> list[dict[str, Any]]:
    """CodeIndex.functions icinden yalnizca ilgili dosyanin fonksiyonlarini secer."""
    records_map = getattr(index, "functions", None)
    if not isinstance(records_map, dict):
        return []

    try:
        label = file_path.resolve().relative_to(root.resolve()).as_posix() if root.is_dir() else file_path.name
    except (ValueError, OSError):
        label = file_path.name
    absolute = str(file_path.resolve())

    candidates: list[dict[str, Any]] = []
    for record in records_map.values():
        if not isinstance(record, dict):
            continue
        record_file = str(record.get("file", "")).replace("\\", "/")
        if record_file == label or record_file == absolute.replace("\\", "/"):
            candidates.append(record)
    if not candidates:
        # Tek dosya indekslerinde root dosya olabilir; basename eslesmesi guvenlidir
        # ancak ayni isimli birden fazla dosya varsa uygulanmaz.
        basename_matches = [r for r in records_map.values()
                            if isinstance(r, dict) and Path(str(r.get("file", ""))).name == file_path.name]
        if len(basename_matches) == 1:
            candidates = basename_matches
    return candidates


def _split_range(start: int, end: int, max_lines: int, overlap: int) -> list[tuple[int, int]]:
    """Inclusive line araligini maksimum boyut ve overlap ile parcalara ayirir."""
    if end < start:
        return []
    if end - start + 1 <= max_lines:
        return [(start, end)]
    step = max_lines - overlap
    ranges: list[tuple[int, int]] = []
    current = start
    while current <= end:
        chunk_end = min(end, current + max_lines - 1)
        ranges.append((current, chunk_end))
        if chunk_end == end:
            break
        current = chunk_end - overlap + 1
    return ranges


def _load_hint_functions():
    """Mevcut hints.py arayuzunu tembel yukler; farkli modullere bagimli kalmaz."""
    try:
        from hints import find_hints, calculate_priority
    except Exception as exc:  # import hatasini kullaniciya acikca bildir
        raise ImportError(
            "chunker.py, ayni proje klasorundeki hints.py dosyasindan "
            "find_hints ve calculate_priority fonksiyonlarini yukleyemedi."
        ) from exc
    return find_hints, calculate_priority


def _iter_source_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in SOURCE_EXTENSIONS else [target]
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(name for name in dirnames
                             if name not in SKIP_DIRS and not name.startswith("."))
        for filename in sorted(filenames):
            candidate = Path(dirpath) / filename
            if candidate.suffix.lower() in SOURCE_EXTENSIONS:
                found.append(candidate)
    return sorted(found, key=lambda item: item.as_posix())


def _chunk_one_file(file_path: Path, root: Path, cfg: dict[str, Any],
                    context_index: object | None, boundary_index: object | None,
                    find_hints, calculate_priority) -> list[dict[str, Any]]:
    try:
        source = file_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise OSError(f"Kaynak dosya okunamadi: {file_path}: {exc}") from exc

    lines_original = _source_lines(source)
    if not lines_original:
        return []

    language = _language_for(file_path)
    cleaned = _blank_comments(source, language)
    lines_clean = _source_lines(cleaned)
    if len(lines_clean) != len(lines_original):
        raise RuntimeError(f"Yorum temizleme satir sayisini degistirdi: {file_path}")

    records = _get_file_records(boundary_index, file_path, root) if boundary_index is not None else []
    if records:
        spans = records
    else:
        # index.py mevcut degilse veya ilgili dosyada kayit yoksa best-effort parser.
        spans = _fallback_spans(cleaned, language)
    spans = _normalise_spans(spans, len(lines_clean))

    # Fonksiyon disindaki global kodu da kaybetme: bosluk olmayan her bolgeyi module
    # chunk'i olarak ekle. Cikti boylece dosyanin tamamini kapsar.
    units: list[dict[str, Any]] = []
    cursor = 1
    for span in spans:
        start, end = span["line_start"], span["line_end"]
        if cursor < start:
            gap = "\n".join(lines_clean[cursor - 1:start - 1])
            if gap.strip():
                units.append({"name": "<module>", "line_start": cursor, "line_end": start - 1,
                              "lang": language})
        units.append({**span, "lang": _language_for(file_path, span)})
        cursor = end + 1
    if cursor <= len(lines_clean):
        tail = "\n".join(lines_clean[cursor - 1:])
        if tail.strip():
            units.append({"name": "<module>", "line_start": cursor, "line_end": len(lines_clean),
                          "lang": language})
    if not units:
        units = [{"name": "<module>", "line_start": 1, "line_end": len(lines_clean),
                  "lang": language}]

    max_lines = cfg.get("chunk_max_lines", DEFAULT_CHUNK_MAX_LINES)
    overlap = cfg.get("chunk_overlap_lines", DEFAULT_CHUNK_OVERLAP_LINES)
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1:
        raise ValueError("cfg['chunk_max_lines'] pozitif bir tam sayi olmalidir.")
    if isinstance(overlap, bool) or not isinstance(overlap, int) or overlap < 0:
        raise ValueError("cfg['chunk_overlap_lines'] negatif olmayan bir tam sayi olmalidir.")
    if overlap >= max_lines:
        raise ValueError("cfg['chunk_overlap_lines'], chunk_max_lines degerinden kucuk olmalidir.")

    context_max_chars = cfg.get("context_max_chars", DEFAULT_CONTEXT_MAX_CHARS)
    if isinstance(context_max_chars, bool) or not isinstance(context_max_chars, int) or context_max_chars < 1:
        context_max_chars = DEFAULT_CONTEXT_MAX_CHARS

    try:
        file_label = file_path.resolve().relative_to(root.resolve()).as_posix() if root.is_dir() else file_path.name
    except (ValueError, OSError):
        file_label = file_path.as_posix()

    results: list[dict[str, Any]] = []
    for unit in units:
        function_name = str(unit.get("name") or "<module>")
        unit_start, unit_end = unit["line_start"], unit["line_end"]
        ranges = _split_range(unit_start, unit_end, max_lines, overlap)
        is_split = len(ranges) > 1
        part_count = len(ranges)

        for part_index, (start, end) in enumerate(ranges, start=1):
            raw_text = "\n".join(lines_clean[start - 1:end])
            numbered_text = "\n".join(f"{line_no}: {line}"
                                      for line_no, line in enumerate(lines_clean[start - 1:end], start=start))
            hints = find_hints(numbered_text, _language_for(file_path, unit))
            if not isinstance(hints, list):
                raise TypeError("hints.find_hints() list[dict] dondurmelidir.")
            priority = calculate_priority(hints)
            if isinstance(priority, bool) or not isinstance(priority, int) or priority not in (0, 1, 2):
                raise ValueError("hints.calculate_priority() yalnizca 0, 1 veya 2 dondurmelidir.")

            context = ""
            context_error = ""
            if context_index is not None:
                builder = getattr(context_index, "build_chunk_context", None)
                if callable(builder):
                    try:
                        context = builder(None if function_name == "<module>" else function_name,
                                          raw_text, max_chars=context_max_chars)
                        if not isinstance(context, str):
                            context = str(context)
                    except Exception as exc:
                        context_error = f"{type(exc).__name__}: {exc}"
                else:
                    context_error = "index nesnesinde build_chunk_context() bulunamadi"

            part_label = f"part_{part_index}" if is_split else "full"
            chunk_id = f"{file_label}:{function_name}:{part_label}:{start}-{end}"
            chunk = {
                "id": chunk_id,
                "file": file_label,
                "function": function_name,
                "function_name": function_name,
                "part": part_label,
                "part_index": part_index,
                "part_count": part_count,
                "line_start": start,
                "line_end": end,
                "lang": _language_for(file_path, unit),
                "text": numbered_text,
                "raw_text": raw_text,
                "hints": hints,
                "priority": priority,
                "context": context,
            }
            if context_error:
                chunk["context_error"] = context_error
            results.append(chunk)

    return results


def _validate_chunk_config(cfg: dict[str, Any]) -> tuple[int, int]:
    """Validate chunk sizing even when the target directory contains no files."""
    max_lines = cfg.get("chunk_max_lines", DEFAULT_CHUNK_MAX_LINES)
    overlap = cfg.get("chunk_overlap_lines", DEFAULT_CHUNK_OVERLAP_LINES)
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1:
        raise ValueError("cfg['chunk_max_lines'] pozitif bir tam sayi olmalidir.")
    if isinstance(overlap, bool) or not isinstance(overlap, int) or overlap < 0:
        raise ValueError("cfg['chunk_overlap_lines'] negatif olmayan bir tam sayi olmalidir.")
    if overlap >= max_lines:
        raise ValueError("cfg['chunk_overlap_lines'], chunk_max_lines degerinden kucuk olmalidir.")
    return max_lines, overlap


def chunk_path(path: str, cfg: dict, index: object = None) -> list[dict]:
    """Bir kaynak dosyasini/klasorunu fonksiyon bazli, overlap'li chunk'lara ayir.

    Args:
        path: Kaynak dosyasi veya kaynak dosyalari iceren klasor.
        cfg: En az chunk_max_lines ve chunk_overlap_lines icerebilen config sozlugu.
        index: Opsiyonel CodeIndex. Verilirse build_chunk_context() cagrilarak context
               doldurulur. Verilmezse fonksiyon sinirlari icin yerel index.py varsa
               kullanilir; context bos kalir.

    Returns:
        priority (0 -> 1 -> 2), dosya ve satir numarasina gore siralanmis chunk listesi.
        Her chunk: id/file/function/part/line_start/line_end/lang/text/raw_text/hints/
        priority/context alanlarini icerir.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path bos olmayan bir dosya/klasor yolu olmalidir.")
    if not isinstance(cfg, dict):
        raise TypeError("cfg bir dict olmalidir.")
    _validate_chunk_config(cfg)

    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Kaynak yolu bulunamadi: {path}")
    if not target.is_file() and not target.is_dir():
        raise ValueError(f"path normal bir dosya veya klasor olmali: {path}")

    find_hints, calculate_priority = _load_hint_functions()

    # Context sadece cagrida acikca verilen index'ten uretilir. Fonksiyon bolgeleri
    # icin index verilmemisse, varsa mevcut index.py gecici olarak kullanilir.
    boundary_index = index
    if boundary_index is None:
        try:
            from index import build_index
            boundary_index = build_index(str(target))
        except (ImportError, ModuleNotFoundError):
            boundary_index = None
        except Exception as exc:
            # Statik indeks kurulamazsa temel parser'a dus; asil dosya okuma hatalari
            # _chunk_one_file icinde yine acikca raporlanir.
            print(f"[WARN] index.py ile fonksiyon sinirlari alinamadi: {exc}", file=sys.stderr)
            boundary_index = None

    files = _iter_source_files(target)
    all_chunks: list[dict[str, Any]] = []
    for file_path in files:
        all_chunks.extend(_chunk_one_file(file_path, target, cfg, index, boundary_index,
                                          find_hints, calculate_priority))

    all_chunks.sort(key=lambda item: (item["priority"], item["file"], item["line_start"],
                                      item["line_end"], item["function"]))
    return all_chunks


# ---------------------------------------------------------------------------
# Bagimsiz dogrulama
# ---------------------------------------------------------------------------
def _self_test() -> int:
    """python chunker.py komutuyla yorum/string/satir/overlap testlerini calistir."""
    import tempfile

    failures: list[str] = []
    total = 0

    def check(condition: bool, title: str) -> None:
        nonlocal total
        total += 1
        status = "PASS" if condition else "FAIL"
        print(f"[{status}] {title}")
        if not condition:
            failures.append(title)

    try:
        from index import build_index
    except Exception as exc:
        print(f"[ERROR] Self-test icin index.py yuklenemedi: {exc}")
        return 1

    with tempfile.TemporaryDirectory(prefix="chunker_b3_") as temp_dir:
        root = Path(temp_dir)
        test_file = root / "chunker_sample.c"
        body = [
            '#include <stdio.h>',
            'const char *url = "http://test.com/path/*not-a-comment*/"; // real line comment',
            '/* multi-line comment starts here',
            '   // this is still part of the block comment',
            '   comment ends here */',
            'int long_function(void) {',
            '    char buffer[32];',
            '    fgets(buffer, sizeof(buffer), stdin);',
            '    strcpy(buffer, "safe literal");',
        ]
        # Fonksiyon toplam 250 fiziksel satir olacak sekilde tamamlanir.
        while len(body) < 254:
            body.append(f"    buffer[0] = (char)({len(body)} % 128);")
        body.append("}")
        source = "\n".join(body) + "\n"
        test_file.write_text(source, encoding="utf-8")

        idx = build_index(str(root))
        cfg = {"chunk_max_lines": 110, "chunk_overlap_lines": 20}
        chunks = chunk_path(str(root), cfg, index=idx)
        long_chunks = [c for c in chunks if c["function"] == "long_function"]

        check(len(long_chunks) == 3, "250 satirlik fonksiyon uc parcaya bolundu")
        check([c["part"] for c in long_chunks] == ["part_1", "part_2", "part_3"],
              "parca adlari part_1 / part_2 / part_3")
        check([(c["line_start"], c["line_end"]) for c in long_chunks] == [(6, 115), (96, 205), (186, 255)],
              "110 satirlik parcalar ve 20 satir overlap dogru")

        all_numbered = "\n".join(c["text"] for c in long_chunks)
        all_file_numbered = "\n".join(c["text"] for c in chunks)
        check('"http://test.com/path/*not-a-comment*/"' in all_file_numbered,
              "URL ve string icindeki yorum benzeri karakterler korundu")
        check("this is still part of the block comment" not in all_numbered,
              "cok satirli yorum temizlendi")
        check("real line comment" not in all_file_numbered,
              "tek satir // yorumu temizlendi")
        check("strcpy" in all_numbered and "fgets" in all_numbered,
              "yorum temizligi gercek kodu korudu")
        check({hint.get("type") for hint in long_chunks[0]["hints"]} == {"source", "sink"}
              and long_chunks[0]["priority"] == 0,
              "source + sink birlikte bulundu ve priority 0 hesaplandi")
        cleaned_test_source = _blank_comments(source, "c")
        check(len(cleaned_test_source) == len(source)
              and cleaned_test_source.count("\n") == source.count("\n"),
              "yorum maskeleme karakter uzunlugunu ve satir sonlarini bire bir korudu")
        check(long_chunks[0]["text"].splitlines()[0].startswith("6: "),
              "ilk chunk gercek dosya satir numarasi 6 ile basladi")
        check(long_chunks[-1]["text"].splitlines()[-1].startswith("255: "),
              "son chunk gercek dosya satir numarasi 255 ile bitti")
        check(all(c["context"] for c in long_chunks),
              "index verildiginde context alanlari dolduruldu")
        chunks_without_context = chunk_path(str(root), cfg, index=None)
        check(len(chunks_without_context) == len(chunks)
              and all(c["context"] == "" for c in chunks_without_context),
              "index parametresi verilmezse context bos kaldi, chunking surdu")
        check(len({c["id"] for c in chunks}) == len(chunks),
              "uretilen chunk id degerleri benzersiz")
        check(all(c["priority"] in (0, 1, 2) and isinstance(c["hints"], list) for c in chunks),
              "her chunk icin hints ve priority hesaplandi")
        check(chunks == sorted(chunks, key=lambda c: (c["priority"], c["file"], c["line_start"],
                                                      c["line_end"], c["function"])),
              "sonuc priority 0 -> 1 -> 2 sirasinda siralandi")

        # String korumasi: Python yorumlarinda #, uc tirnakli metin icinde korunur.
        py_file = root / "string_case.py"
        py_source = (
            'url = "http://test.com/#fragment"\n'
            'text = """first line\n'
            '# not a comment inside string\n'
            '/* not a comment either */\n'
            'last line"""\n'
            'value = 1  # real comment\n'
            'def demo():\n'
            '    return url\n'
        )
        py_file.write_text(py_source, encoding="utf-8")
        py_clean = _blank_comments(py_source, "python")
        check('"http://test.com/#fragment"' in py_clean, "Python URL stringi korundu")
        check("# not a comment inside string" in py_clean and "/* not a comment either */" in py_clean,
              "Python uc tirnakli string icerigi korundu")
        check("real comment" not in py_clean and py_clean.count("\n") == py_source.count("\n"),
              "Python satir yorumu temizlendi, satir sayisi degismedi")

        # CRLF: yorum temizligi hem karakter uzunlugunu hem iki karakterli satir
        # sonlarini aynen korumali.
        crlf_source = 'int f(void) {\r\n    // hidden\r\n    strcpy(a, b);\r\n}\r\n'
        crlf_clean = _blank_comments(crlf_source, "c")
        check(len(crlf_clean) == len(crlf_source)
              and crlf_clean.count("\r\n") == crlf_source.count("\r\n"),
              "CRLF satir sonlari yorum temizliginde bire bir korundu")

        # Java text blocks are multiline string literals; comment markers inside
        # them must not be interpreted as source comments.
        java_source = ('String payload = """\n'
                       '// inside text block\n'
                       '/* also inside text block */\n'
                       '""";\n'
                       '// actual line comment\n')
        java_clean = _blank_comments(java_source, "java")
        check("// inside text block" in java_clean
              and "/* also inside text block */" in java_clean,
              "Java text block icindeki yorum benzeri karakterler korundu")
        check("actual line comment" not in java_clean
              and java_clean.count("\n") == java_source.count("\n"),
              "Java text block disindaki gercek yorum temizlendi")

        # Fallback parser: no CodeIndex records, but function line must not start
        # at a preceding include/global declaration.
        fallback_file = root / "fallback_case.c"
        fallback_file.write_text(
            '#include <stdio.h>\n\nint fallback_target(void) {\n'
            '    return 1;\n}\n', encoding="utf-8")
        empty_index = type("EmptyIndex", (), {"functions": {}})()
        fallback_chunks = chunk_path(str(fallback_file), cfg, index=empty_index)
        fallback_target = [c for c in fallback_chunks if c["function"] == "fallback_target"]
        check(bool(fallback_target) and fallback_target[0]["line_start"] == 3,
              "Index kaydi olmadiginda C fallback fonksiyon baslangic satirini dogru buldu")

        # Invalid chunk sizing must be rejected even for an empty directory.
        empty_dir = root / "empty_directory"
        empty_dir.mkdir()
        invalid_config_rejected = False
        try:
            chunk_path(str(empty_dir), {"chunk_max_lines": 0, "chunk_overlap_lines": 0})
        except ValueError:
            invalid_config_rejected = True
        check(invalid_config_rejected,
              "Gecersiz chunk ayarlari bos klasorde de reddedildi")

    print(f"\nSelf-test: {total - len(failures)}/{total} basarili.")
    if failures:
        print("Basarisiz testler:")
        for item in failures:
            print(" - " + item)
        return 1
    print("Tum chunker.py testleri basarili.")
    return 0


def main() -> int:
    os.system("")  # Windows'ta ANSI terminal desteğini etkinlestirir.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="String-korumali fonksiyon chunker (Faz B-3).")
    parser.add_argument("path", nargs="?", help="Kaynak dosyasi/klasoru; verilmezse self-test")
    parser.add_argument("--max-lines", type=int, default=DEFAULT_CHUNK_MAX_LINES)
    parser.add_argument("--overlap", type=int, default=DEFAULT_CHUNK_OVERLAP_LINES)
    args = parser.parse_args()

    if not args.path:
        return _self_test()

    try:
        from index import build_index
        static_index = build_index(args.path)
    except Exception as exc:
        print(f"[WARN] Statik index olusturulamadi; context bos kalacak: {exc}", file=sys.stderr)
        static_index = None

    cfg = {"chunk_max_lines": args.max_lines, "chunk_overlap_lines": args.overlap}
    try:
        chunks = chunk_path(args.path, cfg, index=static_index)
    except Exception as exc:
        print(f"[ERROR] Chunking basarisiz: {exc}", file=sys.stderr)
        return 1

    print(f"Dosya/parca sayisi: {len(chunks)}")
    for item in chunks:
        print(f"[{item['priority']}] {item['file']}:{item['line_start']}-{item['line_end']} "
              f"{item['function']} ({item['part']}) hints={len(item['hints'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
