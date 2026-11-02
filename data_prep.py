import argparse
import csv
import json
import os
import random
import sqlite3
import sys
from collections import Counter
from pathlib import Path


VALID_CLASSES = {
    "memory", "integer", "injection", "path_file",
    "auth_logic", "crypto_secret", "race",
}
VALID_FIELDS = {
    "id", "lang", "cwe", "vuln_class",
    "vulnerable_code", "secure_code", "rule_summary",
}


def _load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _valid_record(record):
    if not isinstance(record, dict):
        return False
    required = VALID_FIELDS
    if not required.issubset(record):
        return False
    if record["vuln_class"] not in VALID_CLASSES:
        return False
    if not isinstance(record["id"], str) or not record["id"].strip():
        return False
    if not all(isinstance(record[key], str) and record[key].strip()
               for key in ("id", "cwe", "vuln_class", "vulnerable_code",
                           "secure_code", "rule_summary")):
        return False
    return record["cwe"].upper().startswith("CWE-")


def _raw_csv_rows(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            yield row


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
            columns = [
                row[1] for row in connection.execute(
                    f"PRAGMA table_info({safe_table})"
                )
            ]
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
        "lang": str(lowered.get("lang") or "c").lower(),
        "cwe": cwe_id,
        "vuln_class": vuln_class,
        "vulnerable_code": vulnerable,
        "secure_code": secure,
        "rule_summary": rule_summary,
    }


def convert_raw_to_corpus(raw_dir: str, output_path: str) -> None:
    raw_path = Path(raw_dir)
    rows = []
    if raw_path.is_dir():
        files = sorted(raw_path.glob("*"), key=lambda path: path.name.lower())
        for path in files:
            if path.suffix.lower() == ".csv":
                raw_rows = _raw_csv_rows(path)
            elif path.suffix.lower() in {".sqlite", ".db"}:
                raw_rows = _raw_sqlite_rows(path)
            else:
                continue
            for index, row in enumerate(raw_rows, start=1):
                rows.append(_normalize_raw_row(row, path.stem, index))
        if not rows:
            print("Ham veri yok, sadece seed kullanılacak.")
    else:
        print("Ham veri yok, sadece seed kullanılacak.")

    project_root = Path(__file__).resolve().parent
    with open(project_root / "config.json", "r", encoding="utf-8") as handle:
        cfg = json.load(handle)
    seed_path = project_root / cfg.get("seed_corpus_path", "data/seed_rag_corpus.json")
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
    project_root.joinpath("data").mkdir(parents=True, exist_ok=True)
    with open(project_root / "data/rag_split.json", "w", encoding="utf-8") as handle:
        json.dump(split, handle, ensure_ascii=False, indent=2)

    print(f"Toplam satır: {len(records)}")
    print("Sınıf dağılımı: " + ", ".join(
        f"{name}={sum(1 for r in records.values() if r['vuln_class'] == name)}"
        for name in sorted(VALID_CLASSES)
    ))
    print(f"Geçersiz satır atlandı: {invalid_count}")
    print(f"Train/Eval: {len(split['train'])}/{len(split['eval'])}")


def main():
    parser = argparse.ArgumentParser(description="ZeroDayAgent RAG veri hazırlayıcı")
    parser.add_argument("--raw-dir", default="data/raw")
    parser.add_argument("--output", default="data/rag_corpus.jsonl")
    args = parser.parse_args()
    os.system("")
    convert_raw_to_corpus(args.raw_dir, args.output)


if __name__ == "__main__":
    main()
