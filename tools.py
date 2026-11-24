#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools.py -- Faz B-2: Agentic kod indeks araclari (Kisi B).

Saldirgan ve Yargic ajanlarin CodeIndex uzerinde yalnizca izinli araclari
kullanmasini saglar. Ajanin girdisi dogrulanir, ilgili CodeIndex metodu
cagrilir ve sonuc her zaman string olarak dondurulur.

Araclar:
    get_function(name, max_lines=250)
    find_callers(name, limit=20)
    grep(pattern, max_results=20, ignore_case=False)
    get_definition(name, max_lines=40)  # index.py'deki ek ve faydali arac

Yalnizca Python standart kutuphanesi kullanilir. Ajan girdisi kod olarak
calistirilmaz; dosya yolu veya shell komutu kabul edilmez.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, NamedTuple

from index import CodeIndex, build_index


# ============================================================================
# 0) SINIRLAR
# ============================================================================
MAX_NAME_LENGTH = 256
MAX_PATTERN_LENGTH = 200
MAX_FUNCTION_LINES = 5000
DEFAULT_FUNCTION_LINES = 250
MAX_CALLER_RESULTS = 100
DEFAULT_CALLER_RESULTS = 20
MAX_GREP_RESULTS = 100
DEFAULT_GREP_RESULTS = 20
MAX_DEFINITION_LINES = 500
DEFAULT_DEFINITION_LINES = 40
MAX_OUTPUT_CHARS = 8000

NOT_FOUND_FUNCTION = "Function not found"
NOT_FOUND_DEFINITION = "Definition not found"


# ============================================================================
# 1) ARAC TANIMI VE ORTAK GIRDİ DOGRULAMA
# ============================================================================
class Param(NamedTuple):
    name: str
    kind: str                  # "str" | "int" | "bool"
    required: bool = False
    default: Any = None
    maximum: int = 0
    strip: bool = False
    no_control: bool = False
    doc: str = ""


class Tool(NamedTuple):
    name: str
    doc: str
    params: tuple[Param, ...]
    handler: Callable[..., str]


def _is_true_int(value: Any) -> bool:
    # bool, Python'da int'in alt sinifi oldugu icin ayrica reddedilir.
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce(param: Param, value: Any) -> tuple[Any, str | None]:
    """Tek parametreyi tanimina gore dogrular; uygun basit metin degerlerini donusturur."""
    field = param.name

    if param.kind == "str":
        if not isinstance(value, str):
            return None, f"'{field}' must be a string"
        text = value.strip() if param.strip else value
        if not text.strip():
            return None, f"'{field}' must not be empty"
        if param.maximum and len(text) > param.maximum:
            return None, f"'{field}' must be at most {param.maximum} characters"
        if param.no_control and any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            return None, f"'{field}' must not contain control characters"
        return text, None

    if param.kind == "int":
        # Bazi LLM/CLI cagrilarinda sayi "20" seklinde gelebilir.
        if isinstance(value, str) and value.strip().isdigit():
            value = int(value.strip())
        if not _is_true_int(value):
            return None, f"'{field}' must be an integer"
        if value < 1 or value > param.maximum:
            return None, f"'{field}' must be between 1 and {param.maximum}"
        return value, None

    if param.kind == "bool":
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            value = value.strip().lower() == "true"
        if not isinstance(value, bool):
            return None, f"'{field}' must be a boolean"
        return value, None

    return None, f"'{field}' has an unsupported type"


def _validate(tool: Tool, args: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Argumanlari allowlist'e gore dogrular ve opsiyonel varsayilanlari doldurur."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return None, "Tool arguments must be a dictionary"

    allowed = {param.name for param in tool.params}
    unknown = [str(key) for key in args if key not in allowed]
    if unknown:
        allowed_text = ", ".join(param.name for param in tool.params)
        return None, f"Unknown argument(s): {', '.join(sorted(unknown))}. Allowed: {allowed_text}"

    clean: dict[str, Any] = {}
    for param in tool.params:
        if param.name not in args or args[param.name] is None:
            if param.required:
                return None, f"'{param.name}' is required"
            clean[param.name] = param.default
            continue
        value, error = _coerce(param, args[param.name])
        if error:
            return None, error
        clean[param.name] = value
    return clean, None


# ============================================================================
# 2) ARAC ISLEYICILERI (CodeIndex metodlarini guvenli bicimde sarar)
# ============================================================================
def _do_get_function(index: CodeIndex, name: str, max_lines: int) -> str:
    result = index.get_function(name, max_lines=max_lines)
    if result.startswith(NOT_FOUND_FUNCTION):
        return NOT_FOUND_FUNCTION
    return result


def _do_find_callers(index: CodeIndex, name: str, limit: int) -> str:
    # limit+1 kaydi isteyerek gercekten kesilme olup olmadigini anlayabiliriz.
    rows = index.find_callers(name, limit=limit + 1)
    if not rows:
        return "No callers found"
    if len(rows) > limit:
        shown = rows[:limit]
        shown.append(f"... ({len(rows) - limit} or more caller(s) not shown; increase 'limit')")
        return "\n".join(shown)
    return "\n".join(rows)


def _do_grep(index: CodeIndex, pattern: str, max_results: int, ignore_case: bool) -> str:
    # Bir fazla sonuc isteyerek tam limit kadar eslesme ile kesilmeyi ayiririz.
    rows = index.grep(pattern, max_results=max_results + 1, ignore_case=ignore_case)
    if len(rows) == 1 and rows[0].startswith("Invalid regex pattern:"):
        return rows[0]
    if not rows:
        return "No matches found"

    # index.grep zaman butcesini doldurursa bunu ozel bir satirla bildirir.
    # Bu sinyalin normal bir eslesme gibi kesilmesini engelle.
    time_notice = [row for row in rows if row.startswith("[grep stopped:")]
    matches = [row for row in rows if not row.startswith("[grep stopped:")]
    if len(matches) > max_results:
        shown = matches[:max_results]
        shown.append(f"... (results limited to {max_results}; refine the pattern or raise 'max_results')")
        return "\n".join(shown)
    return "\n".join(matches + time_notice)


def _do_get_definition(index: CodeIndex, name: str, max_lines: int) -> str:
    result = index.get_definition(name, max_lines=max_lines)
    if result.startswith(NOT_FOUND_DEFINITION):
        return NOT_FOUND_DEFINITION
    return result


# ============================================================================
# 3) ALLOWLIST: Ajanlar yalnizca bu tablodaki araclari cagirabilir
# ============================================================================
TOOLS: dict[str, Tool] = {
    tool.name: tool
    for tool in (
        Tool(
            "get_function",
            "Return a line-numbered function source including its signature. "
            "Same-named definitions may be returned together. Default is 250 lines; "
            "increase max_lines (up to 5000) when the result says it was truncated.",
            (
                Param("name", "str", required=True, maximum=MAX_NAME_LENGTH,
                      strip=True, no_control=True, doc="function name"),
                Param("max_lines", "int", default=DEFAULT_FUNCTION_LINES,
                      maximum=MAX_FUNCTION_LINES, doc="maximum source lines"),
            ),
            _do_get_function,
        ),
        Tool(
            "find_callers",
            "List functions that call the given function, including file and call line. "
            "The default limit is 20; increase it when the result reports omitted callers.",
            (
                Param("name", "str", required=True, maximum=MAX_NAME_LENGTH,
                      strip=True, no_control=True, doc="function name"),
                Param("limit", "int", default=DEFAULT_CALLER_RESULTS,
                      maximum=MAX_CALLER_RESULTS, doc="maximum caller records"),
            ),
            _do_find_callers,
        ),
        Tool(
            "grep",
            "Regex search over all indexed source files; returns file:line: source text. "
            "Regex safety checks are also applied by index.py.",
            (
                Param("pattern", "str", required=True, maximum=MAX_PATTERN_LENGTH,
                      no_control=True, doc="regular expression"),
                Param("max_results", "int", default=DEFAULT_GREP_RESULTS,
                      maximum=MAX_GREP_RESULTS, doc="maximum matching lines"),
                Param("ignore_case", "bool", default=False,
                      doc="whether matching ignores letter case"),
            ),
            _do_grep,
        ),
        # Roadmap'teki zorunlu uc araca ek olarak index.py'nin mevcut
        # get_definition() metodunu ajanlar icin erisilebilir yapiyoruz.
        Tool(
            "get_definition",
            "Return a #define, struct, union, enum, class or typedef definition.",
            (
                Param("name", "str", required=True, maximum=MAX_NAME_LENGTH,
                      strip=True, no_control=True, doc="macro or type name"),
                Param("max_lines", "int", default=DEFAULT_DEFINITION_LINES,
                      maximum=MAX_DEFINITION_LINES, doc="maximum definition lines"),
            ),
            _do_get_definition,
        ),
    )
}
TOOL_NAMES = tuple(TOOLS)


def describe_tools() -> str:
    """LLM isteminde kullanilabilecek arac adlarini ve parametrelerini aciklar."""
    lines = ["Available tools:"]
    for tool in TOOLS.values():
        descriptions: list[str] = []
        for param in tool.params:
            type_name = {"str": "string", "int": "integer", "bool": "boolean"}[param.kind]
            if param.required:
                part = f"{param.name}: {type_name} (required)"
            else:
                part = f"{param.name}: {type_name} (optional, default={param.default})"
            if param.maximum:
                if param.kind == "str":
                    part += f", max_length={param.maximum}"
                else:
                    part += f", max={param.maximum}"
            descriptions.append(part)
        lines.append(f"- {tool.name}({'; '.join(descriptions)}): {tool.doc}")
    return "\n".join(lines)


def _cap(text: str) -> str:
    """Arac ciktilarini kesin olarak MAX_OUTPUT_CHARS altinda tutar."""
    if len(text) <= MAX_OUTPUT_CHARS:
        return text

    # Bildirim icin yer ayir; kesmeyi mumkunse satir sonunda yap.
    reserve = 180
    cut_limit = MAX_OUTPUT_CHARS - reserve
    cut = text[:cut_limit]
    newline = cut.rfind("\n")
    if newline >= cut_limit // 2:
        cut = cut[:newline]
    cut = cut.rstrip()
    omitted = len(text) - len(cut)
    marker = f"\n... [output truncated; {omitted} characters omitted]"

    # Marker dahil toplam uzunluk kesin olarak sinir icinde kalmali.
    if len(cut) + len(marker) > MAX_OUTPUT_CHARS:
        cut = cut[:MAX_OUTPUT_CHARS - len(marker)].rstrip()
        omitted = len(text) - len(cut)
        marker = f"\n... [output truncated; {omitted} characters omitted]"
    return cut + marker


# ============================================================================
# 4) run_tool: ajanlar icin tek giris noktasi
# ============================================================================
def run_tool(name: str, args: dict, index: CodeIndex) -> str:
    """Izinli bir araci calistirir; hata dahil her durumda string dondurur.

    Ornek:
        run_tool("get_function", {"name": "login"}, index)
        run_tool("find_callers", {"name": "login", "limit": 5}, index)
        run_tool("grep", {"pattern": r"strcpy\\s*\\(", "ignore_case": True}, index)
        run_tool("get_definition", {"name": "BUF_SIZE"}, index)
    """
    if not isinstance(name, str) or not name.strip():
        return "Tool error: tool name must be a non-empty string"
    if not isinstance(index, CodeIndex):
        return "Tool error: index must be a CodeIndex instance"

    tool_name = name.strip()
    tool = TOOLS.get(tool_name)
    if tool is None:
        available = ", ".join(TOOL_NAMES)
        return f"Unknown tool: {tool_name[:60]}. Available tools: {available}"

    try:
        kwargs, error = _validate(tool, args)
        if error:
            return f"Tool error: {error}"
        result = tool.handler(index, **kwargs)
        return _cap(result if isinstance(result, str) else str(result))
    except Exception as exc:
        # Ayrintili exception metni kaynak/ortam bilgisi sizdirmasin.
        return f"Tool error: {tool.name} failed ({type(exc).__name__})"


# ============================================================================
# 5) BAGIMSIZ TESTLER
# ============================================================================
_USE_COLOR = False


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


_DEMO_C = """#define BUF_SIZE 32
typedef struct req { char name[BUF_SIZE]; int len; } req_t;
void helper(void) {
    return;
}
void process(void) {
    char buffer[BUF_SIZE];
    strcpy(buffer, input);
    helper();
}
int main(void) {
    process();
    return 0;
}
"""


def _self_test() -> int:
    failures: list[str] = []
    total_tests = 0

    def check(condition: bool, description: str) -> None:
        nonlocal total_tests
        total_tests += 1
        print("  " + (_c("PASS", "32") if condition else _c("FAIL", "31")) + f"  {description}")
        if not condition:
            failures.append(description)

    index = CodeIndex(".")
    index.add_source("demo.c", _DEMO_C)

    # Limit/overflow kontrolleri icin buyuk ama diske yazilmayan test indeksi.
    big = CodeIndex(".")
    big.add_source(
        "big.c",
        "int big(void) {\n" + "  x();\n" * 600 + "}\n"
        + "".join(f"void c{i}(void) {{ target(); }}\n" for i in range(60))
        + "void target(void) {}\n",
    )

    check({"helper", "process", "main"} <= {r["name"] for r in index.functions.values()},
          "CodeIndex fonksiyonlari dogru indeksledi")
    check(index.macros_and_structs["macros"].get("BUF_SIZE", [{}])[0].get("value") == "32",
          "CodeIndex makro tanimini dogru indeksledi")

    function_text = run_tool("get_function", {"name": "process"}, index)
    check("strcpy(buffer, input)" in function_text, "get_function fonksiyon govdesini donduruyor")
    check(function_text.startswith("# process") and "6: void process(void) {" in function_text,
          "get_function baslik, imza ve gercek satir numarasi donduruyor")
    check(run_tool("get_function", {"name": "missing_function"}, index) == NOT_FOUND_FUNCTION,
          "olmayan fonksiyon sozlesmedeki sabit mesaji donduruyor")
    check("truncated" in run_tool("get_function", {"name": "process", "max_lines": 1}, index),
          "get_function max_lines sinirini uyguluyor")
    default_function = run_tool("get_function", {"name": "big"}, big)
    check("more lines truncated" in default_function,
          "get_function varsayilan 250 satir sinirini acikca bildiriyor")

    check("main - demo.c:12" in run_tool("find_callers", {"name": "process"}, index),
          "find_callers cagiran fonksiyon ve satiri buluyor")
    check("process - demo.c:9" in run_tool("find_callers", {"name": "helper"}, index),
          "find_callers helper cagrani dogru buluyor")
    check(run_tool("find_callers", {"name": "nobody"}, index) == "No callers found",
          "cagirani olmayan fonksiyon icin acik sonuc donuyor")
    many_callers = run_tool("find_callers", {"name": "target"}, big)
    check(many_callers.count("\n") + 1 == DEFAULT_CALLER_RESULTS + 1 and "more caller(s)" in many_callers,
          "find_callers varsayilan limit ve kesilme bilgisini veriyor")
    exact_callers = run_tool("find_callers", {"name": "target", "limit": 60}, big)
    check("more caller(s)" not in exact_callers,
          "find_callers tam limitte gereksiz kesilme mesaji vermiyor")

    grep_result = run_tool("grep", {"pattern": r"strcpy\s*\("}, index)
    check("demo.c:8:" in grep_result and "strcpy" in grep_result, "grep regex aramasini yapiyor")
    check(run_tool("grep", {"pattern": "not_present"}, index) == "No matches found",
          "grep eslesme yok sonucunu donduruyor")
    check("BUF_SIZE" in run_tool("grep", {"pattern": "buf_size", "ignore_case": True}, index),
          "grep ignore_case calisiyor")
    check("results limited to 5" in run_tool("grep", {"pattern": "x", "max_results": 5}, big),
          "grep sonuc siniri asildiginda uyari veriyor")
    exact_grep = run_tool("grep", {"pattern": r"^#define BUF_SIZE", "max_results": 1}, index)
    check("results limited" not in exact_grep,
          "grep tam limitte gereksiz kesilme mesaji vermiyor")
    check(run_tool("grep", {"pattern": "["}, index).startswith("Invalid regex pattern:"),
          "gecersiz regex kontrollu reddediliyor")

    check("char name[BUF_SIZE]" in run_tool("get_definition", {"name": "req_t"}, index),
          "get_definition struct/typedef tanimini getiriyor")
    check("# macro BUF_SIZE" in run_tool("get_definition", {"name": "BUF_SIZE"}, index),
          "get_definition makro tanimini getiriyor")
    check(run_tool("get_definition", {"name": "zzz"}, index) == NOT_FOUND_DEFINITION,
          "olmayan tanim sabit mesaj donduruyor")

    unknown = run_tool("unknown", {}, index)
    check(unknown.startswith("Unknown tool:") and "get_function" in unknown,
          "allowlist disi arac reddediliyor")
    check(run_tool("get_function", {"name": "process", "extra": 1}, index).startswith("Tool error:"),
          "beklenmeyen arguman reddediliyor")
    check(run_tool("get_function", {}, index) == "Tool error: 'name' is required",
          "eksik zorunlu arguman reddediliyor")
    check(run_tool("get_function", {"name": " "}, index).startswith("Tool error:"),
          "bos fonksiyon adi reddediliyor")
    check(run_tool("get_function", {"name": "a\x00b"}, index).startswith("Tool error:"),
          "kontrol karakteri reddediliyor")
    check(run_tool("grep", {"pattern": "x", "max_results": 101}, index).startswith("Tool error:"),
          "grep sonuc limiti sinirlandiriliyor")
    check(run_tool("grep", {"pattern": "x", "max_results": True}, index).startswith("Tool error:"),
          "bool degeri integer olarak kabul edilmiyor")
    check(run_tool("grep", {"pattern": "x", "ignore_case": "yes"}, index).startswith("Tool error:"),
          "ignore_case tipi dogrulaniyor")
    check(run_tool("grep", {"pattern": "strcpy", "max_results": "3"}, index).startswith("demo.c:8:"),
          "sayisal string deger kontrollu donusturuluyor")
    check(run_tool("get_function", "process", index).startswith("Tool error:"),
          "args sozluk degilse reddediliyor")
    check(run_tool("get_function", {"name": "process"}, object()).startswith("Tool error:"),
          "index tipi dogrulaniyor")
    check("get_function(" in describe_tools() and "get_definition(" in describe_tools(),
          "describe_tools izinli araclari ve parametrelerini listeliyor")
    check(len(_cap("x" * (MAX_OUTPUT_CHARS + 1000))) <= MAX_OUTPUT_CHARS,
          "cikti siniri bildirim dahil kesin olarak uygulanıyor")

    print()
    if failures:
        print(_c(f"{len(failures)} test basarisiz.", "31;1"))
        return 1
    print(_c(f"Tum tools.py testleri basarili ({total_tests}/{total_tests}).", "32;1"))
    return 0


# ============================================================================
# 6) CLI: araclari terminalden elle deneme
# ============================================================================
def _parse_value(text: str) -> Any:
    # Degeri string olarak koru; _coerce alanin semasina gore int/bool donusturur.
    # Boylece --arg pattern=123 ifadesi yanlislikla integer'a cevrilmez.
    return text


def main() -> int:
    global _USE_COLOR
    os.system("")
    _USE_COLOR = sys.stdout.isatty()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

    parser = argparse.ArgumentParser(
        description="Agentic arac katmani. Arguman verilmezse self-test calisir."
    )
    parser.add_argument("--path", help="Indekslenecek dosya veya klasor")
    parser.add_argument("--tool", help="Calistirilacak arac: " + ", ".join(TOOL_NAMES))
    parser.add_argument("--arg", action="append", default=[], metavar="ANAHTAR=DEGER",
                        help="Arac argumani; tekrarlanabilir")
    parser.add_argument("--json", dest="json_args", help="Arac argumanlarini JSON nesnesi olarak ver")
    parser.add_argument("--list", action="store_true", help="Arac aciklamalarini listele")
    args = parser.parse_args()

    if args.list:
        print(describe_tools())
        return 0

    if not args.path and not args.tool:
        print(_c("\n== tools.py self-test ==", "36;1"))
        return _self_test()

    if not (args.path and args.tool):
        print(_c("[ERROR] --path ve --tool birlikte verilmeli", "31"))
        return 1

    tool_args: dict[str, Any] = {}
    if args.json_args is not None:
        try:
            parsed = json.loads(args.json_args)
        except (TypeError, ValueError) as exc:
            print(_c(f"[ERROR] --json gecersiz: {exc}", "31"))
            return 1
        if not isinstance(parsed, dict):
            print(_c("[ERROR] --json bir nesne (sozluk) olmali", "31"))
            return 1
        tool_args.update(parsed)

    for item in args.arg:
        key, separator, value = item.partition("=")
        if not separator or not key.strip():
            print(_c(f"[ERROR] --arg ANAHTAR=DEGER biciminde olmali: {item!r}", "31"))
            return 1
        tool_args[key.strip()] = _parse_value(value)

    try:
        index = build_index(args.path)
    except (OSError, ValueError) as exc:
        print(_c(f"[ERROR] {exc}", "31"))
        return 1

    result = run_tool(args.tool, tool_args, index)
    print(result)
    if result.startswith(("Tool error:", "Unknown tool:", "Invalid regex pattern:")):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
