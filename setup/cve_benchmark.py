import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import data_prep
import rag_engine


def main():
    with open(PROJECT_ROOT / "config.json", "r", encoding="utf-8") as handle:
        config = json.load(handle)

    corpus_path = PROJECT_ROOT / config.get("rag_corpus_path", "data/rag_corpus.jsonl")
    index_path = PROJECT_ROOT / config.get("rag_index_path", "data/rag_index.json")
    raw_dir = PROJECT_ROOT / config.get("raw_data_dir", "data/raw")

    data_prep.convert_raw_to_corpus(str(raw_dir), str(corpus_path))
    rag_engine.build_rag_index(str(corpus_path), str(index_path))

    with open(index_path, "r", encoding="utf-8") as handle:
        index = json.load(handle)
    print(
        f"Offline Juliet RAG benchmark: {index['meta']['doc_count']} train documents; "
        f"embeddings={index['meta']['has_embeddings']} (network disabled; "
        "CVEFixes CSV excluded because it has no CVE/CWE pairing)."
    )

    for query in ("strcpy buffer overflow", "integer overflow allocation", "path traversal"):
        print(f"\nQuery: {query}")
        for rank, result in enumerate(rag_engine.retrieve_similar(query, 3), start=1):
            print(
                f"{rank}. {result['id']} | {result['cwe']} | {result['vuln_class']} "
                f"| score={result['score']:.4f} | {result['rule_summary']}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())