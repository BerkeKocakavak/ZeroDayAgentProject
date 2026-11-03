import argparse
import csv
import hashlib
import json
import os
import random
import re
import sqlite3
from pathlib import Path


VALID_CLASSES = {
    "memory", "integer", "injection", "path_file",
    "auth_logic", "crypto_secret", "race",
}
VALID_CWES = {
    "memory": {"CWE-119", "CWE-120", "CWE-125", "CWE-787", "CWE-416", "CWE-415", "CWE-476", "CWE-134", "CWE-789"},
    "integer": {"CWE-190", "CWE-191", "CWE-681"},
    "injection": {"CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-79", "CWE-502"},
    "path_file": {"CWE-22", "CWE-59", "CWE-434", "CWE-732"},
    "auth_logic": {"CWE-287", "CWE-862", "CWE-863", "CWE-306", "CWE-639", "CWE-840"},
    "crypto_secret": {"CWE-798", "CWE-327", "CWE-328", "CWE-330", "CWE-295"},
    "race": {"CWE-362", "CWE-367"},
}
VALID_LANGS = {"c", "cpp", "python", "java", "php", "js", "unknown"}
LANG_ALIASES = {"c++": "cpp", "cc": "cpp", "cxx": "cpp", "py": "python", "javascript": "js"}
VALID_FIELDS = {
    "id", "lang", "cwe", "vuln_class",
    "vulnerable_code", "secure_code", "rule_summary",
}
CWE_NAMES = {
    "CWE-119": "Improper buffer restriction", "CWE-120": "Buffer copy without input-size checking",
    "CWE-125": "Out-of-bounds read", "CWE-787": "Out-of-bounds write",
    "CWE-416": "Use after free", "CWE-415": "Double free",
    "CWE-476": "Null pointer dereference", "CWE-134": "Uncontrolled format string",
    "CWE-789": "Excessive memory allocation size", "CWE-190": "Integer overflow or wraparound",
    "CWE-191": "Integer underflow", "CWE-681": "Incorrect numeric conversion",
    "CWE-89": "SQL injection", "CWE-78": "OS command injection", "CWE-77": "Command injection",
    "CWE-94": "Code injection", "CWE-79": "Cross-site scripting", "CWE-502": "Unsafe deserialization",
    "CWE-22": "Path traversal", "CWE-59": "Improper link resolution",
    "CWE-434": "Unrestricted file upload", "CWE-732": "Incorrect permission assignment",
    "CWE-287": "Improper authentication", "CWE-862": "Missing authorization",
    "CWE-863": "Incorrect authorization", "CWE-306": "Missing authentication for a critical function",
    "CWE-639": "Authorization bypass through a user-controlled key", "CWE-840": "Business logic errors",
    "CWE-798": "Hard-coded credentials", "CWE-327": "Use of a broken or risky cryptographic algorithm",
    "CWE-328": "Use of a weak hash", "CWE-330": "Insufficiently random values",
    "CWE-295": "Improper certificate validation", "CWE-362": "Race condition",
    "CWE-367": "Time-of-check time-of-use race condition",
}
JULIET_FUNCTION_RE = re.compile(
    r"(?m)^[ \t]*(?:[\w:*&<>]+\s+)*?(?P<name>[A-Za-z_]\w*_(?:bad|good[A-Za-z0-9_]*))"
    r"\s*\([^;{}]*\)\s*\{"
)
JULIET_HELPER_RE = re.compile(
    r"(?m)^[ \t]*(?:static\s+)?(?:[\w:*&<>]+\s+)+"
    r"(?P<name>(?:good|bad)[A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{"
)
CWE_FILENAME_RE = re.compile(r"CWE[-_]?([0-9]{1,4})", re.IGNORECASE)


def _load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _valid_record(record):
    if not isinstance(record, dict):
        return False
    if not VALID_FIELDS.issubset(record):
        return False
    if not isinstance(record["vuln_class"], str) or record["vuln_class"] not in VALID_CLASSES:
        return False
    if not isinstance(record["id"], str) or not record["id"].strip():
        return False
    if not all(isinstance(record[key], str) and record[key].strip()
               for key in VALID_FIELDS):
        return False
    cwe = record["cwe"].upper()
    lang = LANG_ALIASES.get(record["lang"].lower(), record["lang"].lower())
    return cwe in VALID_CWES[record["vuln_class"]] and lang in VALID_LANGS


def _raw_csv_rows(path):
    csv.field_size_limit(2**31 - 1)
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            yield row


def _csv_columns(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        return {name.strip().lower() for name in next(csv.reader(handle), [])}


def _raw_sqlite_rows(path):
    connection = sqlite3.connect(path)
    try:
        tables = [
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
            if not row[0].startswith("sqlite_")
        ]
        for table in tables:
            safe_table = '"' + table.replace('"', '""') + '"'
            connection.row_factory = sqlite3.Row
            for row in connection.execute(f"SELECT * FROM {safe_table}"):
                yield dict(row)
    finally:
        connection.close()


def _normalize_raw_row(row, source_name, index):
    lowered = {str(key).lower(): value for key, value in row.items()}
    vuln_class = lowered.get("vuln_class") or lowered.get("vulnerability_class")
    vulnerable = (lowered.get("vulnerable_code") or lowered.get("vulnerable")
                  or lowered.get("buggy_code") or lowered.get("code"))
    secure = (lowered.get("secure_code") or lowered.get("fixed_code")
              or lowered.get("fixed"))
    cwe = lowered.get("cwe") or lowered.get("cwe_id")
    rule_summary = lowered.get("rule_summary") or lowered.get("description")
    cwe_id = str(cwe).strip() if cwe is not None else ""
    if cwe_id and not cwe_id.upper().startswith("CWE-"):
        cwe_id = "CWE-" + cwe_id
    return {
        "id": lowered.get("id") or f"{source_name}-{index}",
        "lang": LANG_ALIASES.get(str(lowered.get("lang") or "c").lower(),
                     str(lowered.get("lang") or "c").lower()),
        "cwe": cwe_id,
        "vuln_class": vuln_class,
        "vulnerable_code": vulnerable,
        "secure_code": secure,
        "rule_summary": rule_summary,
    }


def _matching_brace(source, opening):
    depth = 0
    state = "code"
    index = opening
    while index < len(source):
        char = source[index]
        next_char = source[index + 1] if index + 1 < len(source) else ""
        if state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                state = "code"
                index += 1
        elif state in {"string", "char"}:
            if char == "\\":
                index += 1
            elif (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
        elif char == "/" and next_char == "/":
            state = "line_comment"
            index += 1
        elif char == "/" and next_char == "*":
            state = "block_comment"
            index += 1
        elif char == '"':
            state = "string"
        elif char == "'":
            state = "char"
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return None


def _juliet_records(path, raw_root):
    match = CWE_FILENAME_RE.search(path.name)
    if not match:
        return []
    cwe = f"CWE-{int(match.group(1))}"
    vuln_class = next((name for name, cwes in VALID_CWES.items() if cwe in cwes), None)
    if vuln_class is None:
        return []

    source = path.read_text(encoding="utf-8", errors="replace")
    functions = {}
    for function_match in JULIET_FUNCTION_RE.finditer(source):
        function_name = function_match.group("name")
        end = _matching_brace(source, function_match.end() - 1)
        if end is not None:
            functions[function_name] = source[function_match.start():end].strip()
    for function_match in JULIET_HELPER_RE.finditer(source):
        function_name = function_match.group("name")
        end = _matching_brace(source, function_match.end() - 1)
        if end is not None:
            functions[function_name] = source[function_match.start():end].strip()

    relative_name = path.relative_to(raw_root).as_posix()
    records = []
    for bad_name, vulnerable_code in functions.items():
        if not bad_name.endswith("_bad"):
            continue
        base_name = bad_name[:-4]
        good_names = sorted(name for name in functions if name.startswith(base_name + "_good"))
        if not good_names:
            continue
        wrapper = functions[good_names[0]]
        safe_helpers = [
            name for name in re.findall(r"\b(goodB2G[A-Za-z0-9_]*)\s*\(", wrapper)
            if name in functions
        ]
        if not safe_helpers:
            continue
        identity = hashlib.sha1(f"{relative_name}:{bad_name}".encode("utf-8")).hexdigest()[:12]
        records.append({
            "id": f"JULIET-{cwe}-{identity}",
            "lang": "cpp" if path.suffix.lower() in {".cpp", ".cc", ".cxx"} else "c",
            "cwe": cwe,
            "vuln_class": vuln_class,
            "vulnerable_code": vulnerable_code,
            "secure_code": functions[safe_helpers[0]],
            "rule_summary": (
                f"{CWE_NAMES[cwe]}; compare the Juliet _bad function with its paired _good implementation."
            ),
        })
    return records


def convert_raw_to_corpus(raw_dir: str, output_path: str) -> None:
    raw_path = Path(raw_dir)
    rows = []
    if raw_path.is_dir():
        files = sorted(raw_path.rglob("*"), key=lambda path: path.as_posix().lower())
        for path in files:
            if not path.is_file():
                continue
            if path.suffix.lower() == ".csv":
                columns = _csv_columns(path)
                if {"code", "language", "safety"}.issubset(columns) and not columns.intersection({"cwe", "cwe_id", "cweid"}):
                    print(
                        f"CVEFixes CSV corpus'a eklenmedi ({path.name}): "
                        "CWE ve vulnerable/fixed eşleşmesi içermiyor."
                    )
                    continue
                raw_rows = _raw_csv_rows(path)
            elif path.suffix.lower() in {".sqlite", ".db"}:
                raw_rows = _raw_sqlite_rows(path)
            elif path.suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}:
                rows.extend(_juliet_records(path, raw_path))
                continue
            else:
                continue
            source_name = path.relative_to(raw_path).as_posix().replace("/", "_")
            for index, row in enumerate(raw_rows, start=1):
                rows.append(_normalize_raw_row(row, source_name, index))
        if not rows:
            print("Ham veri yok, sadece seed kullanılacak.")
    else:
        print("Ham veri yok, sadece seed kullanılacak.")

    project_root = Path(__file__).resolve().parent
    with open(project_root / "config.json", "r", encoding="utf-8") as handle:
        cfg = json.load(handle)
    seed_path = Path(cfg.get("seed_corpus_path", "data/seed_rag_corpus.json"))
    if not seed_path.is_absolute():
        seed_path = project_root / seed_path
    if not seed_path.exists():
        raise FileNotFoundError(f"Seed corpus bulunamadı: {seed_path}")
    seed_rows = _load_json(seed_path)

    records = {}
    invalid_count = 0
    for row in rows:
        if _valid_record(row):
            records[row["id"]] = row
        else:
            invalid_count += 1
    for row in seed_rows:
        if _valid_record(row):
            records[row["id"]] = row
        else:
            invalid_count += 1

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8") as handle:
        for record in sorted(records.values(), key=lambda item: item["id"]):
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    split = {"seed": 42, "train": [], "eval": []}
    grouped = {v: [] for v in VALID_CLASSES}
    for record in records.values():
        grouped[record["vuln_class"]].append(record["id"])

    rng = random.Random(42)
    for vuln_class in sorted(grouped):
        ids = sorted(grouped[vuln_class])
        rng.shuffle(ids)
        eval_count = 0
        if len(ids) >= 5:
            eval_count = max(1, round(len(ids) * 0.2))
            if eval_count >= len(ids):
                eval_count = len(ids) - 1
        split["eval"].extend(ids[:eval_count])
        split["train"].extend(ids[eval_count:])

    split["train"].sort()
    split["eval"].sort()
    split_path = Path(cfg.get("rag_split_path", "data/rag_split.json"))
    if not split_path.is_absolute():
        split_path = project_root / split_path
    split_path.parent.mkdir(parents=True, exist_ok=True)
    with open(split_path, "w", encoding="utf-8") as handle:
        json.dump(split, handle, ensure_ascii=False, indent=2)

    print(f"Toplam satır: {len(records)}")
    print("Sınıf dağılımı: " + ", ".join(
        f"{name}={sum(1 for r in records.values() if r['vuln_class'] == name)}"
        for name in sorted(VALID_CLASSES)
    ))
    print(f"Geçersiz satır atlandı: {invalid_count}")
    print(f"Train/Eval: {len(split['train'])}/{len(split['eval'])}")


def main():
    project_root = Path(__file__).resolve().parent
    with open(project_root / "config.json", "r", encoding="utf-8") as handle:
        cfg = json.load(handle)
    parser = argparse.ArgumentParser(description="ZeroDayAgent RAG veri hazırlayıcı")
    parser.add_argument("--raw-dir", default=cfg.get("raw_data_dir", "data/raw"))
    parser.add_argument("--output", default=cfg.get("rag_corpus_path", "data/rag_corpus.jsonl"))
    args = parser.parse_args()
    os.system("")
    convert_raw_to_corpus(args.raw_dir, args.output)


if __name__ == "__main__":
    main()
