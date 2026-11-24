#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
index.py -- Faz B-2 (2/3): Statik kod indeksi (Kisi B)

scan_chunk(chunk, vuln_group, index, cfg) icindeki `index` nesnesidir (RAG indeksi DEGIL).
Fonksiyonlari, #define makrolarini, struct/union/enum/class ve typedef tanimlarini ve
fonksiyon cagri grafigini (kim kimi, hangi satirda cagiriyor) cikarir.

Sadece stdlib (re, os, sys, time, argparse, pathlib, typing). Ag erisimi yok.
Ana hedef C/C++; Python `def` bloklari da indekslenir; .js/.java/.cs/.php gibi dosyalar
suslu-parantez (C-benzeri) ayristiriciyla en iyi caba (best-effort) ile islenir.

Dis arayuz:
    build_index(path: str) -> CodeIndex                       # dosya veya klasor
    idx.get_function(name, max_lines=None) -> str             # tam satir numarali govde (imza dahil)
    idx.find_callers(name, limit=None) -> list[str]           # "caller - dosya:satir"
    idx.get_definition(name, max_lines=40) -> str             # #define / struct / typedef metni
    idx.grep(pattern, max_results=20, ignore_case=False) -> list[str]   # "dosya:satir: metin"
    idx.build_chunk_context(func_name, chunk_raw_text, max_chars=3000, max_callers=10) -> str
    idx.stats() -> dict
    idx.macros_and_structs -> {"macros": {...}, "structs": {...}, "typedefs": {...}}
    idx.functions -> {anahtar: kayit}  kayit: name, file, line_start, line_end, signature,
                                       body_numbered (IMZA DAHIL, gercek dosya satir numaralari),
                                       calls, call_sites, lang

Bilinen sinirlar: cagri grafigi isim tabanlidir; acik namespace cagrilari tam adla eslestirilir,
ancak overload cozumu ve namespace icinden niteliksiz cagrilar kesinlestirilemez. Fonksiyon
isaretcileri/makro icindeki cagrilar izlenmez; #if/#else ile bolunmus govdeler ve C++ sablon
cagrilari (foo<int>(x)) ozel islenmez.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

# ============================================================================
# 0) SABITLER
# ============================================================================
C_FAMILY_EXTENSIONS = {
    ".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cxx", ".hxx", ".ipp", ".inl", ".tpp", ".m", ".mm",
}
SOURCE_EXTENSIONS = C_FAMILY_EXTENSIONS | {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".php"}
C_LIKE_EXTENSIONS = SOURCE_EXTENSIONS - {".py"}
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", "build", "dist",
}
MAX_FILE_BYTES = 5_000_000      # bundan buyuk (uretilmis/minified) dosyalar atlanir
MAX_GREP_LINE = 2000            # regex'e verilen satir ust siniri (ReDoS yavaslamasini sinirlar)
GREP_TIME_BUDGET_SEC = 5.0

CONTROL_WORDS = {
    "if", "else", "for", "while", "switch", "case", "do", "catch", "try", "return", "sizeof",
    "alignof", "decltype", "typeid", "static_assert", "requires", "new", "delete", "throw",
    "defined", "function", "elif", "with", "assert", "yield", "await", "lambda", "except",
    "not", "and", "or", "in", "is", "del", "raise", "typeof", "__typeof__", "_Static_assert",
}
# Fonksiyon ADI olamayacak, imzanin parcasi olan anahtar kelimeler
ATTRIBUTE_WORDS = {
    "__attribute__", "__attribute", "__declspec", "__asm__", "__asm", "asm", "alignas", "_Alignas",
    "noexcept", "__cdecl", "__stdcall", "__fastcall", "__extension__",
}
# Bir fonksiyonun kapanis parantezinden SONRA gelebilen kelimeler (const, override, ...)
SUFFIX_KEYWORDS = {
    "const", "volatile", "noexcept", "override", "final", "throw", "try", "requires", "mutable",
    "constexpr", "__attribute__", "__attribute", "__asm__", "asm", "__THROW",
}

IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*")
CALL_RE = re.compile(r"(?<![\w])([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*\(")
FUNCTION_CANDIDATE_RE = re.compile(
    r"(?<![\w])((?:[A-Za-z_]\w*::)*operator\s*(?:\(\)|[^\s\w(]+)|~?[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*)\s*\("
)
PY_FUNCTION_RE = re.compile(r"(?m)^(?P<indent>[ \t]*)(?:async[ \t]+)?def[ \t]+(?P<name>[A-Za-z_]\w*)[ \t]*\(")
DEFINE_RE = re.compile(
    r"(?m)^[ \t]*#[ \t]*define[ \t]+(?P<name>[A-Za-z_]\w*)"
    r"(?P<params>\([^\n)]*\))?[ \t]*(?P<value>[^\n]*)"
)
STRUCT_RE = re.compile(
    r"\b(?P<kind>struct|union|class|enum(?:[ \t]+(?:class|struct))?)\b\s*"
    r"(?:(?:__attribute__\s*\(\([^{};]*?\)\)|alignas\s*\([^)]*\)|__declspec\s*\([^)]*\))\s*)*"
    r"(?P<tag>[A-Za-z_]\w*)?\s*(?:final\s*)?(?::[^{};]+?)?\{"
)
TYPEDEF_SIMPLE_RE = re.compile(r"\btypedef\b(?:(?![{};]).)*;", re.DOTALL)
USING_RE = re.compile(r"\busing\s+(?P<name>[A-Za-z_]\w*)\s*=\s*[^;{}]+;")


# ============================================================================
# 1) YARDIMCILAR: satir indeksi, maskeleme, eslesen parantez, numaralandirma
# ============================================================================
class _Lines:
    """Offset -> 1-tabanli satir numarasi (ikili arama; her cagri O(log n))."""
    __slots__ = ("starts",)

    def __init__(self, text: str) -> None:
        starts = [0]
        pos = text.find("\n")
        while pos != -1:
            starts.append(pos + 1)
            pos = text.find("\n", pos + 1)
        self.starts = starts

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self.starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.starts[mid] <= offset:
                lo = mid + 1
            else:
                hi = mid
        return lo


def _is_digit_separator(text: str, i: int) -> bool:
    """C++14 `1'000'000` icindeki tirnak bir karakter literali baslatmaz."""
    j = i - 1
    while j >= 0 and (text[j].isalnum() or text[j] in "_'."):
        j -= 1
    token = text[j + 1:i]
    return bool(token) and token[0].isdigit() and i + 1 < len(text) and text[i + 1].isalnum()


def _mask_c(text: str, blank_strings: bool) -> str:
    """C/C++ yorumlarini bosluga cevirir (offset ve satir sonlari AYNEN korunur).
    blank_strings=True ise string/char icerikleri de bosaltilir.
    Kapanmamis tirnak satir sonunda sifirlanir (ornek `#warning isn't ...` kodu yutmasin)."""
    n = len(text)
    out = list(text)
    NORMAL, LINE, BLOCK, QUOTED, RAW = range(5)
    state = NORMAL
    quote = ""
    raw_end = ""
    i = 0

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = text[i]
        if state == NORMAL:
            two = text[i:i + 2]
            if two == "//":
                state = LINE
                blank(i, i + 2)
                i += 2
                continue
            if two == "/*":
                state = BLOCK
                blank(i, i + 2)
                i += 2
                continue
            if ch == '"':
                if i > 0 and text[i - 1] == "R" and (
                        i < 2 or not (text[i - 2].isalnum() or text[i - 2] == "_") or text[i - 2] in "LuU8"):
                    open_paren = text.find("(", i + 1, i + 20)
                    if open_paren != -1:
                        delim = text[i + 1:open_paren]
                        if not re.search(r"[\s\\()]", delim):
                            raw_end = ")" + delim + '"'
                            state = RAW
                            if blank_strings:
                                blank(i, open_paren + 1)
                            i = open_paren + 1
                            continue
                state, quote = QUOTED, '"'
                if blank_strings:
                    out[i] = " "
                i += 1
                continue
            if ch == "'":
                if _is_digit_separator(text, i):
                    i += 1
                    continue
                state, quote = QUOTED, "'"
                if blank_strings:
                    out[i] = " "
                i += 1
                continue
            i += 1
        elif state == LINE:
            if ch == "\n":
                state = NORMAL
            elif ch == "\\" and text[i + 1:i + 2] == "\n":  # ters bolu ile devam eden yorum
                out[i] = " "
                i += 2
                continue
            else:
                out[i] = " "
            i += 1
        elif state == BLOCK:
            if ch == "*" and text[i + 1:i + 2] == "/":
                blank(i, i + 2)
                state = NORMAL
                i += 2
                continue
            if ch != "\n":
                out[i] = " "
            i += 1
        elif state == QUOTED:
            if ch == "\\":
                if blank_strings:
                    blank(i, i + 2)
                i += 2
                continue
            if ch == quote:
                if blank_strings:
                    out[i] = " "
                state = NORMAL
            elif ch == "\n":
                state = NORMAL  # kapanmamis literal: hasari bu satirla sinirla
            elif blank_strings:
                out[i] = " "
            i += 1
        else:  # RAW
            if text.startswith(raw_end, i):
                if blank_strings:
                    blank(i, i + len(raw_end))
                i += len(raw_end)
                state = NORMAL
                continue
            if blank_strings and ch != "\n":
                out[i] = " "
            i += 1
    return "".join(out)


def _mask_python(source: str) -> str:
    """Python yorum ve string (uclu tirnak dahil) iceriklerini bosaltir; offset korunur."""
    n = len(source)
    out = list(source)
    state = "normal"
    quote = ""
    triple = False
    i = 0

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = source[i]
        if state == "normal":
            if ch == "#":
                state = "comment"
                out[i] = " "
                i += 1
            elif ch in ("'", '"'):
                quote = ch
                triple = source.startswith(quote * 3, i)
                width = 3 if triple else 1
                blank(i, i + width)
                i += width
                state = "string"
            else:
                i += 1
        elif state == "comment":
            if ch == "\n":
                state = "normal"
            else:
                out[i] = " "
            i += 1
        else:  # string
            terminator = quote * (3 if triple else 1)
            if ch == "\\":
                blank(i, i + 2)
                i += 2
            elif source.startswith(terminator, i):
                blank(i, i + len(terminator))
                i += len(terminator)
                state = "normal"
            elif ch == "\n" and not triple:
                state = "normal"  # kapanmamis tek tirnakli string
                i += 1
            else:
                if ch != "\n":
                    out[i] = " "
                i += 1
    return "".join(out)


def _mask_preprocessor(text: str) -> str:
    """`#...` satirlarini (ters bolu ile devam edenler dahil) bosaltir; fonksiyon/suslu parantez
    ayristirmasi icin kullanilir. NOT: splitlines() KULLANILMAZ (^L gibi karakterler satiri bolmesin)."""
    out = list(text)
    n = len(text)
    i = 0
    cont = False
    while i < n:
        j = text.find("\n", i)
        if j == -1:
            j = n
        line = text[i:j]
        if cont or line.lstrip().startswith("#"):
            for k in range(i, j):
                out[k] = " "
            cont = line.rstrip().endswith("\\")
        else:
            cont = False
        i = j + 1
    return "".join(out)


def _matching_delimiter(text: str, open_pos: int, opening: str, closing: str) -> int:
    depth = 0
    for pos in range(open_pos, len(text)):
        c = text[pos]
        if c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return pos
    return -1


def _brace_pairs(masked: str) -> dict[int, int]:
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for pos, char in enumerate(masked):
        if char == "{":
            stack.append(pos)
        elif char == "}" and stack:
            pairs[stack.pop()] = pos
    return pairs


def _number_text(text: str, first_line: int) -> str:
    """Metni gercek dosya satir numaralariyla 'N: kod' bicimine cevirir."""
    return "\n".join(f"{first_line + k}: {ln.rstrip(chr(13))}" for k, ln in enumerate(text.split("\n")))


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:max(0, limit - 3)].rstrip() + "..."


def _grep_pattern_safety_error(pattern: str) -> str | None:
    """Python re icin yaygin catastrophic-backtracking kaliplarini reddeder.

    stdlib re tek bir search() cagrisina timeout vermez. Bu nedenle uzunluk,
    backreference/lookaround, tekrarlanan kompleks gruplar ve asiri quantifier
    kullanimini sinirliyoruz. Bu bir tam ReDoS garantisi degil; guvenilmeyen
    regex'ler icin kesin izolasyon ancak ayri process/safe-regex motoruyla olur.
    """
    if len(pattern) > 200:
        return "pattern is longer than 200 characters"
    if re.search(r"\\[1-9]|\\g[<{]|\\k<|\(\?([=!]|<[=!]|P=)", pattern):
        return "backreferences and lookarounds are not allowed"

    groups: list[bool] = []  # grup icinde alternation/quantifier var mi?
    in_class = False
    escaped = False
    quantifier_count = 0
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            if i + 1 < len(pattern) and pattern[i + 1] == "?":
                if pattern.startswith("?:", i + 1):
                    groups.append(False)
                    i += 3  # (?: acilisini birlikte gec
                    continue
                return "lookarounds and special groups are not allowed"
            groups.append(False)
        elif ch == ")":
            if groups:
                complex_group = groups.pop()
                next_pos = i + 1
                if next_pos < len(pattern) and pattern[next_pos] in "*+?{":
                    if complex_group:
                        return "quantified groups containing alternation/quantifiers are not allowed"
                # Ic grubun karmaşıklığı dis gruba da aktarilmali:
                # ((a|aa))+$ gibi ic ice yazimlar aksi halde gozden kacabilir.
                if groups and complex_group:
                    groups[-1] = True
        elif ch == "|":
            if groups:
                groups[-1] = True
        elif ch in "*+?{":
            quantifier_count += 1
            if groups:
                groups[-1] = True
            if quantifier_count > 1:
                return "multiple repetition operators are not allowed (maximum 1)"
        i += 1
    return None


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _valid_function_suffix(suffix: str) -> bool:
    """`if (foo())` icindeki foo() gibi ic ice cagri ifadelerini reddeder."""
    depth = 0
    for char in suffix:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return False
    return True


def _pick_function_name(header: str) -> str:
    """Bir `{` oncesindeki basliktan (onceki ; { } ile sinirli) fonksiyon adini secer; yoksa ''.
    - __attribute__/__declspec/asm gibi imza parcalari ad OLAMAZ
    - `EXPORT(x) int foo(int a)` gibi onek makrolari atlanir (kapanis parantezinden sonra baska
      bir tanimlayici gelen ve ARKASINDA baska aday bulunan adaylar)"""
    cands: list[tuple[str, bool]] = []
    for m in FUNCTION_CANDIDATE_RE.finditer(header):
        name = m.group(1)
        base = name.split("::")[-1]
        if name in CONTROL_WORDS or base in CONTROL_WORDS or name in ATTRIBUTE_WORDS:
            continue
        p_open = m.end() - 1
        p_close = _matching_delimiter(header, p_open, "(", ")")
        if p_close == -1:
            continue
        suffix = header[p_close + 1:].strip()
        if not _valid_function_suffix(suffix):
            continue
        lead = IDENTIFIER_RE.match(suffix)
        prefix_like = bool(lead) and lead.group(0) not in SUFFIX_KEYWORDS
        cands.append((_one_line(name) if name.startswith("operator") or "operator" in name else name,
                      prefix_like))
    for pos, (name, prefix_like) in enumerate(cands):
        if prefix_like and pos < len(cands) - 1:
            continue
        return name
    return ""


# ============================================================================
# 2) FONKSIYON CIKARIMI
# ============================================================================
def _calls_in(masked_region: str, base_offset: int, lines: _Lines, skip: set[str]) -> dict[str, list[int]]:
    sites: dict[str, list[int]] = {}
    for m in CALL_RE.finditer(masked_region):
        called = m.group(1)
        if called in skip or called.split("::")[-1] in skip:
            continue
        sites.setdefault(called, []).append(lines.line_of(base_offset + m.start(1)))
    return sites


def _extract_c_like_functions(source: str, label: str, lines: _Lines) -> list[dict[str, Any]]:
    masked = _mask_preprocessor(_mask_c(source, blank_strings=True))
    pairs = _brace_pairs(masked)
    found: list[dict[str, Any]] = []
    covered_until = -1  # bir fonksiyonun govdesi icindeki ic bloklar/makro-donguler fonksiyon SAYILMAZ

    for open_brace in sorted(pairs):
        if open_brace < covered_until:
            continue
        close_brace = pairs[open_brace]
        boundary = max(masked.rfind(";", 0, open_brace), masked.rfind("{", 0, open_brace),
                       masked.rfind("}", 0, open_brace)) + 1
        header = masked[boundary:open_brace]

        # Class govdelerinde `public:`, `protected:` ve `private:` etiketleri
        # fonksiyon imzasinin parcasi degildir. Bunlari atlayip gercek imza
        # baslangicini bul; aksi halde `public: Box()` yanlis imza/satir olur.
        access_prefix = re.match(r"\s*(?:(?:public|protected|private)\s*:\s*)+", header)
        if access_prefix:
            boundary += access_prefix.end()
            header = masked[boundary:open_brace]

        name = _pick_function_name(header)
        if not name:
            continue
        leading = len(header) - len(header.lstrip())
        signature_start = boundary + leading
        raw_signature = source[signature_start:open_brace].strip()
        if not raw_signature:
            continue

        body_end = close_brace + 1
        call_sites = _calls_in(masked[open_brace:body_end], open_brace, lines, CONTROL_WORDS)
        found.append({
            "name": name,
            "file": label,
            "line_start": lines.line_of(signature_start),
            "line_end": lines.line_of(close_brace),
            "signature": _one_line(raw_signature),
            "body_numbered": _number_text(source[signature_start:body_end], lines.line_of(signature_start)),
            "calls": sorted(call_sites),
            "call_sites": call_sites,
            "lang": "c-like",
        })
        covered_until = close_brace
    return found


def _extract_python_functions(source: str, label: str, lines: _Lines) -> list[dict[str, Any]]:
    """def / async def bloklari. Girinti, YORUM/STRING'LERDEN ARINDIRILMIS metinle olculur;
    cok satirli parametre listesi (`):` girintisiz satirda) ve docstring'ler blogu bozmaz."""
    masked = _mask_python(source)
    src_lines = source.split("\n")
    masked_lines = masked.split("\n")
    found: list[dict[str, Any]] = []

    for m in PY_FUNCTION_RE.finditer(masked):
        name = m.group("name")
        def_line = lines.line_of(m.start())            # 1-tabanli
        indent = len(m.group("indent").expandtabs(8))
        p_open = m.end() - 1
        p_close = _matching_delimiter(masked, p_open, "(", ")")

        # Baslik iki noktasi: parametre listesinden sonraki, koseli/suslu parantez disindaki ilk ':'
        colon_pos = -1
        if p_close != -1:
            nest: list[str] = []
            for pos in range(p_close + 1, len(masked)):
                c = masked[pos]
                if c in "[{(":
                    nest.append({"[": "]", "{": "}", "(": ")"}[c])
                elif c in "]})" and nest and c == nest[-1]:
                    nest.pop()
                elif c == ":" and not nest:
                    colon_pos = pos
                    break
                elif c == "\n" and not nest:
                    break  # ':' yok (bozuk tanim)
        header_end_line = lines.line_of(colon_pos) if colon_pos != -1 else def_line

        end_line = len(masked_lines)
        for idx in range(header_end_line, len(masked_lines)):   # header_end_line = sonraki satirin 0-tabanli indeksi
            cand = masked_lines[idx]
            if not cand.strip():
                continue
            cand_indent = len(cand[:len(cand) - len(cand.lstrip(" \t"))].expandtabs(8))
            if cand_indent <= indent:
                end_line = idx  # idx (0-tabanli) = bu satirin numarasi - 1 -> blok bir onceki satirda biter
                break
        while end_line > header_end_line and not masked_lines[end_line - 1].strip():
            end_line -= 1
        end_line = max(end_line, header_end_line)

        start_off = lines.starts[def_line - 1]
        end_off = lines.starts[end_line - 1] + len(src_lines[end_line - 1])
        body_from = colon_pos + 1 if colon_pos != -1 else m.end()
        call_sites = _calls_in(masked[body_from:end_off], body_from, lines, CONTROL_WORDS)
        signature = _one_line(source[start_off:colon_pos + 1]) if colon_pos != -1 else _one_line(source[start_off:m.end()])
        found.append({
            "name": name,
            "file": label,
            "line_start": def_line,
            "line_end": end_line,
            "signature": signature,
            "body_numbered": _number_text(source[start_off:end_off], def_line),
            "calls": sorted(call_sites),
            "call_sites": call_sites,
            "lang": "python",
        })
    return found


# ============================================================================
# 3) CodeIndex
# ============================================================================
def _append_named(mapping: dict[str, list[dict[str, Any]]], name: str, record: dict[str, Any]) -> None:
    if name:
        mapping.setdefault(name, []).append(record)


def _normalize_name(name: Any) -> str:
    """`foo`, ` foo `, `foo()`, `foo(int a)` -> `foo`."""
    if not isinstance(name, str):
        return ""
    name = name.strip()
    m = re.match(r"((?:[A-Za-z_]\w*::)*operator\s*(?:\(\)|[^\s\w(]+)|~?[A-Za-z_][\w:~]*)", name)
    return _one_line(m.group(1)) if m else name


class CodeIndex:
    """Bellek ici indeks: fonksiyonlar, makrolar, struct/union/enum/class, typedef, cagri grafigi."""

    def __init__(self, root: str | Path = ".") -> None:
        self.root = Path(root).expanduser().resolve()
        self.functions: dict[str, dict[str, Any]] = {}
        self.macros_and_structs: dict[str, dict[str, list[dict[str, Any]]]] = {
            "macros": {}, "structs": {}, "typedefs": {},
        }
        self.files: list[str] = []
        self.skipped: list[str] = []          # okunamayan / cok buyuk dosyalar
        self._sources: dict[str, str] = {}    # etiket -> kaynak (grep diskten tekrar okumaz)
        self._by_name: dict[str, list[dict[str, Any]]] = {}
        self._caller_map: dict[str, list[tuple[dict[str, Any], int]]] | None = None

    # ---------------------------------------------------------------- ekleme
    def add_source(self, file_label: str, source: str) -> None:
        """Bellekteki bir kaynak metni indeksler (build_index ve self-test bunu kullanir)."""
        source = source.replace("\r\n", "\n").replace("\r", "\n")
        ext = Path(file_label).suffix.lower()
        self.files.append(file_label)
        self._sources[file_label] = source
        lines = _Lines(source)
        if ext in C_FAMILY_EXTENSIONS:
            self._add_file_definitions(source, file_label, lines)
        if ext == ".py":
            records = _extract_python_functions(source, file_label, lines)
        elif ext in C_LIKE_EXTENSIONS:
            records = _extract_c_like_functions(source, file_label, lines)
        else:
            records = []
        for record in records:
            self._add_function(record)

    def _add_function(self, record: dict[str, Any]) -> None:
        base_name = record["name"]
        key = base_name
        if key in self.functions:
            key = f"{base_name}@{record['file']}:{record['line_start']}"
            suffix = 2
            while key in self.functions:
                key = f"{base_name}@{record['file']}:{record['line_start']}#{suffix}"
                suffix += 1
        self.functions[key] = record
        self._by_name.setdefault(base_name, []).append(record)
        self._caller_map = None

    def _add_file_definitions(self, source: str, file_label: str, lines: _Lines) -> None:
        # ---- #define (yorumlar maskeli metinden; deger icindeki // yorumu degere karismaz)
        cm = _mask_c(source, blank_strings=False)
        for match in DEFINE_RE.finditer(cm):
            start, end = match.start(), match.end()
            while end < len(cm) and cm[start:end].rstrip().endswith("\\"):   # ters bolu devami
                nl = cm.find("\n", end + 1)
                end = len(cm) if nl == -1 else nl
            value = cm[match.start("value"):end].replace("\\\n", " ")
            value = _one_line(value)
            _append_named(self.macros_and_structs["macros"], match.group("name"), {
                "file": file_label,
                "line_start": lines.line_of(start),
                "line_end": lines.line_of(max(start, end - 1)),
                "value": value,
                "definition": source[start:end].strip(),
                "params": (match.group("params") or "").strip(),
            })

        # ---- struct / union / class / enum
        code = _mask_preprocessor(_mask_c(source, blank_strings=True))
        pairs = _brace_pairs(code)
        for match in STRUCT_RE.finditer(code):
            open_brace = match.end() - 1
            close_brace = pairs.get(open_brace)
            if close_brace is None:
                continue
            stmt_start = max(code.rfind(";", 0, match.start()), code.rfind("{", 0, match.start()),
                             code.rfind("}", 0, match.start())) + 1
            typedef_kw = re.search(r"\btypedef\b", code[stmt_start:match.start()])
            is_typedef = typedef_kw is not None
            def_start = stmt_start + typedef_kw.start() if typedef_kw else match.start()
            semicolon = code.find(";", close_brace + 1)
            declaration_end = close_brace + 1
            aliases: list[str] = []
            if semicolon != -1:
                tail = code[close_brace + 1:semicolon]
                if not re.search(r"[{(=]", tail):
                    declaration_end = semicolon + 1
                    if is_typedef:
                        for part in tail.split(","):
                            ids = IDENTIFIER_RE.findall(re.sub(r"\[[^\]]*\]", " ", part))
                            if ids:
                                aliases.append(ids[-1])
            tag = match.group("tag") or ""
            kind = _one_line(match.group("kind"))
            first_line = lines.line_of(def_start)
            public_name = (aliases[0] if aliases else tag) or f"<anonymous_{kind.split()[0]}_line_{first_line}>"
            record = {
                "file": file_label,
                "line_start": first_line,
                "line_end": lines.line_of(declaration_end - 1),
                "kind": kind,
                "tag": tag,
                "alias": aliases[0] if aliases else "",
                "definition": source[def_start:declaration_end].strip(),
            }
            _append_named(self.macros_and_structs["structs"], public_name, record)
            if tag and tag != public_name:
                _append_named(self.macros_and_structs["structs"], tag, record)
            for alias in aliases:
                if alias != public_name:
                    _append_named(self.macros_and_structs["structs"], alias, record)
                _append_named(self.macros_and_structs["typedefs"], alias, record)

        # ---- basit typedef (typedef unsigned int u32; typedef void (*handler_t)(int);)
        for match in TYPEDEF_SIMPLE_RE.finditer(code):
            text = match.group(0)
            fp = re.search(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)", text)
            if fp:
                alias = fp.group(1)
            else:
                ids = IDENTIFIER_RE.findall(re.sub(r"\[[^\]]*\]", " ", text))
                if len(ids) < 2:
                    continue
                alias = ids[-1]
            _append_named(self.macros_and_structs["typedefs"], alias, {
                "file": file_label,
                "line_start": lines.line_of(match.start()),
                "line_end": lines.line_of(match.end() - 1),
                "kind": "typedef",
                "definition": source[match.start():match.end()].strip(),
            })
        # ---- C++ using Alias = ...;
        for match in USING_RE.finditer(code):
            _append_named(self.macros_and_structs["typedefs"], match.group("name"), {
                "file": file_label,
                "line_start": lines.line_of(match.start()),
                "line_end": lines.line_of(match.end() - 1),
                "kind": "using",
                "definition": source[match.start():match.end()].strip(),
            })

    # ---------------------------------------------------------------- arama
    def _function_records(self, name: str | None = None) -> list[dict[str, Any]]:
        if name is None:
            return list(self.functions.values())
        raw = name.strip() if isinstance(name, str) else ""
        keyed = self.functions.get(raw)
        if keyed is not None and keyed["name"] != raw:
            return [keyed]                              # `foo@dosya:satir` gibi ayirt edici anahtar
        norm = _normalize_name(name)
        if not norm:
            return []
        if norm in self._by_name:
            return list(self._by_name[norm])            # ayni isimli tum tanimlar
        base = norm.split("::")[-1]
        return [r for r in self.functions.values() if r["name"].split("::")[-1] == base]

    def get_function(self, name: str, max_lines: int | None = None) -> str:
        """Fonksiyonun tam, satir numarali metnini (imza dahil) dondurur.

        max_lines yalnizca cagiran taraf acikca sinir isterse kullanilir.
        Varsayilan olarak hicbir satir kesilmez; guvenlik analizinde kodu
        sessizce kirpmamak onemlidir.
        """
        matches = self._function_records(name)
        if not matches:
            # Teknik sozlesmedeki donus degeri birebir korunur.
            return "Function not found"
        sections = []
        for record in matches:
            body = record["body_numbered"].split("\n")
            if isinstance(max_lines, int) and max_lines > 0 and len(body) > max_lines:
                omitted = len(body) - max_lines
                body = body[:max_lines] + [f"... ({omitted} more lines truncated)"]
            sections.append(f"# {record['name']} - {record['file']}:{record['line_start']}-"
                            f"{record['line_end']}\n" + "\n".join(body))
        return "\n\n".join(sections)

    def _callers(self) -> dict[str, list[tuple[dict[str, Any], int]]]:
        if self._caller_map is None:
            cmap: dict[str, list[tuple[dict[str, Any], int]]] = {}
            for record in self.functions.values():
                for called, call_lines in record.get("call_sites", {}).items():
                    # Tam nitelikli cagrilari (namespace::func) koru. Ayrica
                    # niteliksiz sorgular icin temel isim alias'i olustur.
                    keys = {called, called.split("::")[-1]}
                    for key in keys:
                        for ln in call_lines:
                            cmap.setdefault(key, []).append((record, ln))
            self._caller_map = cmap
        return self._caller_map

    def find_callers(self, name: str, limit: int | None = None) -> list[str]:
        """Her cagiranin adi, dosyasi ve cagri satiri ('caller - dosya:satir'). Isim tabanlidir."""
        norm = _normalize_name(name)
        if not norm:
            return []
        # Nitelikli ad verildiyse yalniz tam eslesmeyi kullan; yalniz temel
        # ad verildiyse ayni isimli tum cagri noktalarini getir.
        lookup_name = norm if "::" in norm else norm.split("::")[-1]
        rows = sorted({f"{rec['name']} - {rec['file']}:{ln}"
                       for rec, ln in self._callers().get(lookup_name, [])})
        return rows[:limit] if isinstance(limit, int) and limit >= 0 else rows

    def get_definition(self, name: str, max_lines: int = 40) -> str:
        """#define makrosu, struct/union/enum/class veya typedef tanim metni (satir numarali)."""
        norm = _normalize_name(name) or str(name).strip()
        parts: list[str] = []
        seen: set[tuple] = set()
        for category, label in (("macros", "macro"), ("structs", "struct"), ("typedefs", "typedef")):
            for item in self.macros_and_structs[category].get(norm, []):
                key = (item["file"], item["line_start"], item["definition"])
                if key in seen:
                    continue
                seen.add(key)
                kind = item.get("kind") or label
                body = _number_text(item["definition"], item["line_start"]).split("\n")
                if max_lines and len(body) > max_lines:
                    body = body[:max_lines] + [f"... ({len(body) - max_lines} more lines truncated)"]
                parts.append(f"# {kind} {norm} - {item['file']}:{item['line_start']}-{item['line_end']}\n"
                             + "\n".join(body))
        return "\n\n".join(parts) if parts else f"Definition not found: {norm}"

    def grep(self, pattern: str, max_results: int = 20, ignore_case: bool = False) -> list[str]:
        """Indekslenen tum kaynaklarda regex arama; 'dosya:satir: metin' dondurur."""
        if not isinstance(pattern, str) or not pattern:
            return ["Invalid regex pattern: pattern must be a non-empty string"]
        safety_error = _grep_pattern_safety_error(pattern)
        if safety_error:
            return [f"Invalid regex pattern: {safety_error}"]
        try:
            compiled = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
        except re.error as exc:
            return [f"Invalid regex pattern: {exc}"]
        try:
            limit = max(0, min(int(max_results), 500))
        except (TypeError, ValueError):
            return ["Invalid max_results: expected an integer"]
        if limit == 0:
            return []

        results: list[str] = []
        deadline = time.monotonic() + GREP_TIME_BUDGET_SEC
        for label in sorted(self._sources):
            for number, line in enumerate(self._sources[label].split("\n"), 1):
                if compiled.search(line[:MAX_GREP_LINE]):
                    results.append(f"{label}:{number}: {_clip(line.strip(), 200)}")
                    if len(results) >= limit:
                        return results
                # Her satirdan sonra kontrol et. Tek bir re.search cagrisini
                # kesemez; bu nedenle regex desenleri de yukarida kisitlanir.
                if time.monotonic() > deadline:
                    results.append("[grep stopped: time limit reached]")
                    return results
        return results

    # ---------------------------------------------------------------- baglam
    def build_chunk_context(self, func_name: str | None, chunk_raw_text: str,
                            max_chars: int = 3000, max_callers: int = 10) -> str:
        """LLM istemine eklenecek KISA baglam: chunk'ta gecen makro/struct/typedef'ler, cagrilan
        indeksli fonksiyonlarin imzalari ve bu fonksiyonu cagiranlar. max_chars'i asmaz."""
        func_name = _normalize_name(func_name) if func_name else ""
        records = self._function_records(func_name) if func_name else []
        text = chunk_raw_text if isinstance(chunk_raw_text, str) else ""
        for record in records:
            text += "\n" + record["signature"] + "\n" + record["body_numbered"]
        identifiers = set(IDENTIFIER_RE.findall(text))

        sections: list[list[str]] = []
        head = [f"Function context: {func_name or '(unknown function)'}"]
        if func_name and not records:
            head.append("Function definition: not found in static index")
        sections.append(head)

        macro_lines = []
        for name in sorted(n for n in self.macros_and_structs["macros"] if n in identifiers):
            for item in self.macros_and_structs["macros"][name]:
                params = item.get("params", "")
                macro_lines.append(f"- {name}{params} = {_clip(item['value'], 160)} "
                                   f"({item['file']}:{item['line_start']})")
        if macro_lines:
            sections.append(["Relevant #define macros:"] + macro_lines[:15])

        type_lines, seen = [], set()
        for category in ("structs", "typedefs"):
            for name in sorted(n for n in self.macros_and_structs[category] if n in identifiers):
                for item in self.macros_and_structs[category][name]:
                    key = (name, item["file"], item["line_start"])
                    if key in seen:
                        continue
                    seen.add(key)
                    type_lines.append(f"- {item.get('kind') or category[:-1]} {name} "
                                      f"({item['file']}:{item['line_start']}): "
                                      f"{_clip(_one_line(item['definition']), 500)}")
        if type_lines:
            sections.append(["Relevant struct/typedef definitions:"] + type_lines[:8])

        called: set[str] = set()
        for record in records:
            called.update(record["calls"])
        sig_lines = []
        for cname in sorted(called):
            if cname.split("::")[-1] == func_name.split("::")[-1]:
                continue
            for target in self._function_records(cname):
                sig_lines.append(f"- {_clip(target['signature'], 200)} [{target['file']}:{target['line_start']}]")
        if sig_lines:
            sections.append(["Signatures of called indexed functions:"] + sig_lines[:15])

        callers = self.find_callers(func_name) if func_name else []
        if callers:
            shown = [f"- {c}" for c in callers[:max_callers]]
            if len(callers) > max_callers:
                shown.append(f"- (+{len(callers) - max_callers} more callers)")
            sections.append(["Functions that call this function:"] + shown)

        if len(sections) == 1 and not (func_name and not records):
            sections[0].append("No related macros, types, calls or callers were found.")

        if not isinstance(max_chars, int) or max_chars <= 0:
            return ""
        out: list[str] = []
        used = 0
        marker = "... (context truncated)"
        for section in sections:                        # sira = oncelik; butce dolunca alttakiler kesilir
            for line in section:
                needed = len(line) + (1 if out else 0)
                if used + needed > max_chars:
                    remaining = max_chars - used - (1 if out else 0)
                    if remaining > 0:
                        out.append(marker[:remaining])
                    return "\n".join(out)
                out.append(line)
                used += needed
        return "\n".join(out)

    def stats(self) -> dict[str, int]:
        return {
            "files": len(self.files),
            "functions": len(self.functions),
            "macros": len(self.macros_and_structs["macros"]),
            "structs": len(self.macros_and_structs["structs"]),
            "typedefs": len(self.macros_and_structs["typedefs"]),
            "skipped": len(self.skipped),
        }


# ============================================================================
# 4) build_index
# ============================================================================
def build_index(path: str) -> CodeIndex:
    """Bir kaynak dosyayi veya klasoru tarar ve bellek ici CodeIndex dondurur."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {path}")
    if not root.is_file() and not root.is_dir():
        raise ValueError(f"Path is not a regular file or directory: {path}")

    index = CodeIndex(root)
    entries: list[tuple[str, Path]] = []
    if root.is_file():
        if root.suffix.lower() in SOURCE_EXTENSIONS:
            entries.append((root.name, root))
    else:
        for dirpath, dirnames, filenames in os.walk(root):   # os.walk: SKIP_DIRS agaclari hic gezilmez
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
            for fname in sorted(filenames):
                if Path(fname).suffix.lower() in SOURCE_EXTENSIONS:
                    full = Path(dirpath) / fname
                    entries.append((full.relative_to(root).as_posix(), full))
    entries.sort(key=lambda item: item[0])

    for label, file_path in entries:
        try:
            if file_path.stat().st_size > MAX_FILE_BYTES:
                index.skipped.append(f"{label} (too large)")
                continue
            source = file_path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            index.skipped.append(f"{label} ({exc})")
            continue
        index.add_source(label, source)
    return index


# ============================================================================
# 5) CLI + KENDI KENDINI TEST (Kural 5, Kural 7)
# ============================================================================
_USE_COLOR = False


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


_SELF_TEST_SOURCES = {
    "demo.c": r'''#include <stdio.h>
#warning this isn't finished yet
#define BUF_SIZE 64
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define WITH_COMMENT 5 // five
typedef unsigned int u32;
typedef void (*handler_t)(int);
typedef struct node { int val; struct node *next; } node_t;
struct __attribute__((packed)) hdr { char magic[4]; u32 len; };
enum color { RED, GREEN };

static int __attribute__((unused)) helper(int a) {
    return a + 1;
}

int copy_input(char *input) {
    char buf[BUF_SIZE];
    strcpy(buf, input);
    list_for_each_entry(pos, head, member) {
        process(pos);
    }
    if (check(input)) {
        helper(2);
    }
    return 0;
}

int main(int argc, char **argv) {
    copy_input(argv[1]);
    return helper(0);
}
''',
    "tool.py": '''import os

def short(a):
    return a

def long_args(
    a,
    b,
):
    """doc
text at column zero
    """
    return short(a) + b

def recurse(n):
    if n:
        return recurse(n - 1)
    return 0
''',
    "demo.cpp": '''namespace demo {
class Box {
public:
    Box() {}
    int size() const { return 1; }
};
void ping() {}
void call_ping() { demo::ping(); }
}
namespace other {
void ping() {}
void call_ping() { other::ping(); }
}
int same(int value) { return value; }
int same(double value) { return static_cast<int>(value); }
''',
}


def _self_test() -> int:
    fails: list[str] = []

    def check(cond: bool, msg: str) -> None:
        print(("  " + _c("PASS", "32") if cond else "  " + _c("FAIL", "31")) + f"  {msg}")
        if not cond:
            fails.append(msg)

    idx = CodeIndex(".")
    for label, text in _SELF_TEST_SOURCES.items():
        idx.add_source(label, text)
    names = {r["name"]: r for r in idx.functions.values()}
    mac, st, td = (idx.macros_and_structs[k] for k in ("macros", "structs", "typedefs"))

    check(idx.stats()["files"] == 3, "3 dosya indekslendi")
    check({"helper", "copy_input", "main", "short", "long_args", "recurse"} <= set(names),
          "fonksiyonlar bulundu (apostroflu #warning ve __attribute__ sonrasi dahil)")
    check("__attribute__" not in names and "list_for_each_entry" not in names,
          "__attribute__ ve makro-dongu (list_for_each_entry) fonksiyon sayilmadi")
    check(names["copy_input"]["line_start"] == 16 and names["copy_input"]["line_end"] == 26,
          "copy_input satir araligi 16-26")
    check(names["copy_input"]["body_numbered"].startswith("16: int copy_input"),
          "body_numbered imzayla basliyor, gercek satir numaralari")
    check(names["long_args"]["line_end"] == 13 and names["long_args"]["signature"].endswith("):"),
          "Python cok satirli def + docstring: dogru bitis (13) ve imza")
    check("recurse" in names["recurse"]["calls"], "ozyinelemeli cagri calls icinde")
    check(mac["BUF_SIZE"][0]["value"] == "64" and mac["WITH_COMMENT"][0]["value"] == "5",
          "#define degeri (satir sonu yorumu hariç)")
    check(mac["MAX"][0]["params"] == "(a, b)", "fonksiyon benzeri makro parametreleri")
    check({"node", "node_t", "hdr", "color"} <= set(st), "struct/enum (attribute'lu dahil) bulundu")
    check({"u32", "handler_t", "node_t"} <= set(td) and "int" not in td, "typedef takma adlari dogru")
    check(sorted(idx.find_callers("helper")) == ["copy_input - demo.c:23", "main - demo.c:30"],
          "find_callers dogru satirlari verdi")
    check(idx.grep(r"strcpy")[0].startswith("demo.c:18:"), "grep satir numarasi dogru")
    check(bool(idx.grep(r"strcpy|sprintf")), "grep basit regex alternation destekliyor")
    check("Invalid regex pattern" in idx.grep(r"(a|aa)+$")[0],
          "grep catastrophic backtracking icin tekrarlanan alternation grubunu reddediyor")
    check("Invalid regex pattern" in idx.grep(r"(a+)+$")[0],
          "grep ic ice quantifier kalibini reddediyor")
    check("Invalid regex pattern" in idx.grep(r"((a|aa))+$")[0],
          "grep ic ice gruplarda catastrophic alternation kalibini reddediyor")
    check("Invalid regex pattern" in idx.grep(r"a*a*b")[0],
          "grep birden fazla tekrar operatoru iceren belirsiz deseni reddediyor")
    check("Invalid regex pattern" in idx.grep(r"(a+)(a+)(a+)b")[0],
          "grep coklu tekrar operatorleriyle backtracking riskini reddediyor")
    check(idx.get_function("nope") == "Function not found", "olmayan fonksiyon mesaji sozlesmeyle birebir")
    check(len(idx._function_records("same")) == 2 and idx.get_function("same").count("# same -") == 2,
          "ayni isimli C++ overload tanimlari kaybolmuyor")
    check("Box()" in idx.get_function("Box") and "public:" not in idx.get_function("Box"),
          "C++ class erisim etiketi fonksiyon imzasina karismiyor")
    check(idx.find_callers("demo::ping") == ["call_ping - demo.cpp:8"]
          and idx.find_callers("other::ping") == ["call_ping - demo.cpp:12"],
          "nitelikli namespace cagrilari birbirinden ayriliyor")
    check(idx.find_callers("ping") == ["call_ping - demo.cpp:12", "call_ping - demo.cpp:8"],
          "niteliksiz fonksiyon sorgusu tum ayni isimli cagrilari getiriyor")
    check("hdr" in idx.get_definition("hdr") and "BUF_SIZE" in idx.get_definition("BUF_SIZE"),
          "get_definition struct ve makro")
    ctx = idx.build_chunk_context("copy_input", "strcpy(buf, input);", max_chars=600)
    check("BUF_SIZE" in ctx and "helper" in ctx and "main" in ctx and len(ctx) <= 600,
          "build_chunk_context: makro + imza + cagiran, butceye uygun")
    tiny_ctx = idx.build_chunk_context("copy_input", "strcpy(buf, input);", max_chars=10)
    budgets_ok = all(
        len(idx.build_chunk_context("copy_input", "strcpy(buf, input);", max_chars=n)) <= n
        for n in range(1, 151)
    )
    check(len(tiny_ctx) <= 10 and budgets_ok,
          "build_chunk_context max_chars sinirini farkli butcelerde asmaz")
    print()
    return len(fails)


def _print_functions(idx: CodeIndex, limit: int) -> None:
    print(_c("\nFonksiyonlar:", "36;1"))
    for record in list(idx.functions.values())[:max(0, limit)]:
        calls = ", ".join(record["calls"][:8]) + (" ..." if len(record["calls"]) > 8 else "")
        print(f"  {_c(record['name'], '33')}  {record['file']}:{record['line_start']}-{record['line_end']}"
              f"  calls: {calls or '-'}")
    if len(idx.functions) > limit:
        print(f"  ... {len(idx.functions) - limit} fonksiyon daha (--show N ile arttir)")


def main() -> int:
    global _USE_COLOR
    os.system("")  # Windows'ta ANSI renkleri etkinlestirir (Kural 7)
    _USE_COLOR = sys.stdout.isatty()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(description="Statik kod indeksi (index.py). Yol verilmezse self-test calisir.")
    ap.add_argument("path", nargs="?", help="Indekslenecek dosya veya klasor")
    ap.add_argument("--show", type=int, default=20, help="Listelenecek en fazla fonksiyon")
    ap.add_argument("--func", help="Fonksiyonun satir numarali metnini yazdir")
    ap.add_argument("--callers", help="Fonksiyonu cagirenleri listele")
    ap.add_argument("--define", help="#define / struct / typedef tanimini yazdir")
    ap.add_argument("--grep", help="Regex ile ara")
    ap.add_argument("--context", help="Fonksiyon icin build_chunk_context ciktisini yazdir")
    ap.add_argument("--max-chars", type=int, default=3000, help="--context icin karakter butcesi")
    args = ap.parse_args()

    if not args.path:
        print(_c("\n== index.py self-test ==", "36;1"))
        failed = _self_test()
        if failed:
            print(_c(f"{failed} test BASARISIZ", "31;1"))
            return 1
        print(_c("Tum testler basarili.", "32;1"))
        return 0

    try:
        idx = build_index(args.path)
    except (OSError, ValueError) as exc:
        print(_c(f"[ERROR] {exc}", "31"))
        return 1

    st = idx.stats()
    print(_c("\n== Indeks ozeti ==", "36;1"))
    print(f"  Dosya        : {st['files']}" + (f"  (atlanan: {st['skipped']})" if st["skipped"] else ""))
    print(f"  Fonksiyon    : {st['functions']}")
    print(f"  #define       : {st['macros']}")
    print(f"  struct/enum  : {st['structs']}")
    print(f"  typedef      : {st['typedefs']}")
    for item in idx.skipped[:5]:
        print(_c(f"  [atlandi] {item}", "33"))

    if args.func:
        print("\n" + idx.get_function(args.func))
    elif args.callers:
        rows = idx.find_callers(args.callers)
        print("\n" + ("\n".join(f"- {r}" for r in rows) if rows else "Cagiran bulunamadi"))
    elif args.define:
        print("\n" + idx.get_definition(args.define))
    elif args.grep:
        print("\n" + "\n".join(idx.grep(args.grep, 50)))
    elif args.context:
        print("\n" + idx.build_chunk_context(args.context, "", max_chars=args.max_chars))
    else:
        _print_functions(idx, args.show)
        for title, key in (("#define makrolari", "macros"), ("struct/enum/class", "structs"),
                           ("typedef", "typedefs")):
            entries = idx.macros_and_structs[key]
            print(_c(f"\n{title}:", "36;1"))
            for name, items in sorted(entries.items())[:30]:
                value = f" = {_clip(items[0]['value'], 60)}" if key == "macros" else ""
                print(f"  {name}{value}  ({items[0]['file']}:{items[0]['line_start']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
