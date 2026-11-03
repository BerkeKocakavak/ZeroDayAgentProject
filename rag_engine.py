import argparse
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from llm import get_embedding


PROJECT_ROOT = Path(__file__).resolve().parent
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+")
FIELD_WEIGHTS = {
    "vulnerable_code": 1.0,
    "rule_summary": 1.5,
    "cwe": 1.25,
    "vuln_class": 1.1,
}
_INDEX_CACHE = None


def _load_config():
    try:
        with open(PROJECT_ROOT / "config.json", "r", encoding="utf-8") as handle:
            config = json.load(handle)
        return config if isinstance(config, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _project_path(value):
    path = Path(value)
    return path if path.is_absolute() else PROJECT_ROOT / path


def _tokenize(text):
    tokens = []
    for token in TOKEN_RE.findall(str(text).lower()):
        tokens.append(token)
        parts = re.split(r"[_\W]+", token)
        tokens.extend(part for part in parts if part and part != token)
    return tokens


def _corpus_rows(corpus_path):
    rows = []
    with open(corpus_path, "r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            required = ("id", "lang", "cwe", "vuln_class", "vulnerable_code", "secure_code", "rule_summary")
            if all(isinstance(row.get(key), str) for key in required):
                rows.append({key: row[key] for key in required})
    return rows


def _weighted_term_frequencies(row):
    frequencies = Counter()
    for field, weight in FIELD_WEIGHTS.items():
        for token in _tokenize(row.get(field, "")):
            frequencies[token] += weight
    return frequencies


def _embedding_model_available(config):
    model = config.get("embed_model")
    base_url = str(config.get("ollama_url", "http://127.0.0.1:11434")).rstrip("/")
    if not model:
        return False
    request = urllib.request.Request(base_url + "/api/tags")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
        models = payload.get("models", [])
        return any(
            isinstance(item, dict)
            and (
                item.get("name") == model
                or (":" not in model and str(item.get("name", "")).startswith(model + ":"))
            )
            for item in models
        )
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            json.JSONDecodeError, OSError, TypeError):
        return False


def _build_index(corpus_path, index_path, include_eval=False):
    config = _load_config()
    rows = _corpus_rows(corpus_path)
    split_path = _project_path(config.get("rag_split_path", "data/rag_split.json"))
    split = None
    if split_path.exists():
        try:
            with open(split_path, "r", encoding="utf-8") as handle:
                split = json.load(handle)
        except (OSError, json.JSONDecodeError):
            split = None

    indexed_split = "all"
    if split is None:
        print("Train/eval ayrımı yok veya okunamadı; tüm corpus indekslenecek.")
    elif include_eval:
        indexed_split = "all"
        print("--all etkin: train ve eval örnekleri indekslenecek.")
    else:
        train_ids = set(split.get("train", [])) if isinstance(split, dict) else set()
        rows = [row for row in rows if row["id"] in train_ids]
        indexed_split = "train"

    documents = []
    idf_counts = Counter()
    embedding_model = config.get("embed_model", "")
    embeddings_disabled = os.environ.get("RAG_DISABLE_EMBEDDINGS") == "1"
    can_embed = not embeddings_disabled and _embedding_model_available(config)
    embedding_count = 0
    for row in rows:
        term_frequencies = _weighted_term_frequencies(row)
        tokens = list(term_frequencies)
        for token in term_frequencies:
            idf_counts[token] += 1
        embedding = (
            get_embedding(row["vulnerable_code"] + "\n" + row["rule_summary"], config)
            if can_embed else []
        )
        if embedding:
            embedding_count += 1
        documents.append({
            **row,
            "tokens": tokens,
            "tf": dict(term_frequencies),
            "doc_length": float(sum(term_frequencies.values())),
            "embedding": embedding,
        })

    count = len(documents)
    idf = {
        token: math.log(1.0 + (count - frequency + 0.5) / (frequency + 0.5))
        for token, frequency in idf_counts.items()
    }
    index = {
        "meta": {
            "built_at": datetime.now(timezone.utc).isoformat(),
            "doc_count": count,
            "embed_model": embedding_model,
            "has_embeddings": embedding_count > 0,
            "indexed_split": indexed_split,
            "embedding_count": embedding_count,
            "avgdl": (sum(doc["doc_length"] for doc in documents) / count) if count else 0.0,
            "k1": 1.5,
            "b": 0.75,
        },
        "idf": idf,
        "docs": documents,
    }
    output_path = Path(index_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(index, handle, ensure_ascii=False)
    return index


def build_rag_index(corpus_path: str, index_path: str) -> None:
    _build_index(corpus_path, index_path)


def _load_index(config):
    global _INDEX_CACHE
    index_path = _project_path(config.get("rag_index_path", "data/rag_index.json"))
    try:
        modified = index_path.stat().st_mtime_ns
        if (_INDEX_CACHE is not None and _INDEX_CACHE[0] == index_path
                and _INDEX_CACHE[1] == modified):
            return _INDEX_CACHE[2]
        with open(index_path, "r", encoding="utf-8") as handle:
            index = json.load(handle)
        if not isinstance(index, dict) or not isinstance(index.get("docs"), list):
            return None
        _INDEX_CACHE = (index_path, modified, index)
        return index
    except (OSError, json.JSONDecodeError):
        return None


def _cosine(left, right):
    if not left or not right or len(left) != len(right):
        return None
    dot = sum(a * b for a, b in zip(left, right))
    left_norm = math.sqrt(sum(value * value for value in left))
    right_norm = math.sqrt(sum(value * value for value in right))
    if not left_norm or not right_norm:
        return None
    return max(0.0, min(1.0, (dot / (left_norm * right_norm) + 1.0) / 2.0))


def _search(query_text, top_k, index, config):
    query_tokens = set(_tokenize(query_text))
    if not query_tokens:
        return []
    docs = index.get("docs", [])
    if not docs:
        return []

    meta = index.get("meta", {})
    idf = index.get("idf", {})
    average_length = float(meta.get("avgdl") or 1.0)
    k1 = float(meta.get("k1", 1.5))
    b = float(meta.get("b", 0.75))
    bm25_scores = []
    for doc in docs:
        term_frequencies = doc.get("tf", {})
        length = float(doc.get("doc_length", average_length))
        score = 0.0
        for token in query_tokens:
            frequency = float(term_frequencies.get(token, 0.0))
            if frequency:
                denominator = frequency + k1 * (1.0 - b + b * length / average_length)
                score += float(idf.get(token, 0.0)) * frequency * (k1 + 1.0) / denominator
        bm25_scores.append(score)
    maximum_bm25 = max(bm25_scores, default=0.0)

    alpha = float(config.get("rag_hybrid_alpha", 0.5))
    alpha = max(0.0, min(1.0, alpha))
    query_embedding = []
    if meta.get("has_embeddings") and alpha > 0.0:
        query_embedding = get_embedding(query_text, config)
    if maximum_bm25 <= 0.0 and not query_embedding:
        return []

    scored = []
    for doc, bm25_score in zip(docs, bm25_scores):
        bm25_normalized = bm25_score / maximum_bm25 if maximum_bm25 else 0.0
        cosine = _cosine(query_embedding, doc.get("embedding", [])) if query_embedding else None
        if cosine is None:
            final_score = bm25_normalized
        else:
            final_score = alpha * cosine + (1.0 - alpha) * bm25_normalized
        result = {
            key: doc[key]
            for key in ("id", "lang", "cwe", "vuln_class", "vulnerable_code", "secure_code", "rule_summary")
            if key in doc
        }
        result["score"] = max(0.0, min(1.0, float(final_score)))
        scored.append(result)
    scored.sort(key=lambda result: (-result["score"], result["id"]))
    return scored[:max(0, int(top_k))]


def retrieve_similar(query_text: str, top_k: int = 2) -> list[dict]:
    config = _load_config()
    index = _load_index(config)
    if index is None:
        return []
    try:
        return _search(query_text, top_k, index, config)
    except (TypeError, ValueError, ZeroDivisionError):
        return []


def _color(text, code):
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def _read_split(config):
    path = _project_path(config.get("rag_split_path", "data/rag_split.json"))
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {"train": [], "eval": []}


def _print_stats(config):
    corpus_path = _project_path(config.get("rag_corpus_path", "data/rag_corpus.jsonl"))
    rows = _corpus_rows(corpus_path) if corpus_path.exists() else []
    split = _read_split(config)
    print(_color("RAG corpus statistics", "1;36"))
    print(f"Total: {len(rows)} | Train: {len(split.get('train', []))} | Eval: {len(split.get('eval', []))}")
    for field, label in (("vuln_class", "Class"), ("cwe", "CWE"), ("lang", "Language")):
        counts = Counter(row[field] for row in rows)
        print(_color(f"{label:<12} Count", "1"))
        for name, count in sorted(counts.items()):
            print(f"{name:<20} {count}")


def _show_train(count, config):
    index = _load_index(config)
    if index is None:
        print("RAG index not found; run --train first.")
        return 1
    for row in index.get("docs", [])[:max(0, count)]:
        print(f"{row.get('id')} | {row.get('cwe')} | {row.get('vuln_class')} | {row.get('rule_summary')}")
    return 0


def _print_query(query, top_k):
    results = retrieve_similar(query, top_k)
    if not results:
        print("No matching RAG examples (index may be missing or empty).")
        return 0
    for rank, row in enumerate(results, start=1):
        print(f"{rank}. score={row['score']:.4f} | {row['cwe']} | {row['vuln_class']} | {row['rule_summary']}")
        print(f"   secure_code: {row['secure_code']}")
    return 0


def _evaluate(config):
    index = _load_index(config)
    if index is None:
        print("RAG index not found; run --train first.")
        return 1
    corpus_path = _project_path(config.get("rag_corpus_path", "data/rag_corpus.jsonl"))
    rows = _corpus_rows(corpus_path) if corpus_path.exists() else []
    eval_ids = set(_read_split(config).get("eval", []))
    eval_rows = [row for row in rows if row["id"] in eval_ids]
    if not eval_rows:
        print("Eval split is empty.")
        return 0

    cwe_hits = {1: 0, 3: 0}
    class_hits = {1: 0, 3: 0}
    misses = []
    for row in eval_rows:
        results = retrieve_similar(row["vulnerable_code"], 3)
        cwe_ranks = [i for i, result in enumerate(results, 1) if result["cwe"] == row["cwe"]]
        class_ranks = [i for i, result in enumerate(results, 1) if result["vuln_class"] == row["vuln_class"]]
        for cutoff in (1, 3):
            cwe_hits[cutoff] += int(any(rank <= cutoff for rank in cwe_ranks))
            class_hits[cutoff] += int(any(rank <= cutoff for rank in class_ranks))
        if not cwe_ranks or cwe_ranks[0] > 3 or not class_ranks or class_ranks[0] > 3:
            misses.append(row["id"])

    total = len(eval_rows)
    for label, hits in (("CWE", cwe_hits), ("vuln_class", class_hits)):
        print(label)
        for cutoff in (1, 3):
            count = hits[cutoff]
            print(f"  hit@{cutoff}: {count}/{total} ({100.0 * count / total:.1f}%)")
    if misses:
        print("Missed within top-3: " + ", ".join(misses))
    return 0


def main():
    parser = argparse.ArgumentParser(description="Local stdlib RAG index and retrieval demo")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--train", action="store_true", help="Build the train-only RAG index")
    modes.add_argument("--stats", action="store_true", help="Show corpus and split distributions")
    modes.add_argument("--show-train", nargs="?", const=10, type=int, metavar="N")
    modes.add_argument("--query", metavar="TEXT")
    modes.add_argument("--eval", action="store_true", help="Evaluate retrieval on the eval split")
    parser.add_argument("--all", action="store_true", help="With --train, include train and eval docs")
    parser.add_argument("--no-embeddings", action="store_true", help="Build BM25-only index")
    parser.add_argument("--top-k", type=int, default=None)
    args = parser.parse_args()
    os.system("")
    config = _load_config()

    if args.all and not args.train:
        parser.error("--all can only be used with --train")
    if args.train:
        if args.no_embeddings:
            os.environ["RAG_DISABLE_EMBEDDINGS"] = "1"
        corpus_path = _project_path(config.get("rag_corpus_path", "data/rag_corpus.jsonl"))
        index_path = _project_path(config.get("rag_index_path", "data/rag_index.json"))
        started = time.monotonic()
        index = _build_index(corpus_path, index_path, include_eval=args.all)
        elapsed = time.monotonic() - started
        meta = index["meta"]
        embed_status = f"{meta['embedding_count']}/{meta['doc_count']} documents" if meta["has_embeddings"] else "unavailable; BM25 fallback"
        print(f"Indexed {meta['doc_count']} documents in {elapsed:.2f}s; embeddings: {embed_status}")
        return 0
    if args.stats:
        _print_stats(config)
        return 0
    if args.show_train is not None:
        return _show_train(args.show_train, config)
    if args.query is not None:
        return _print_query(args.query, args.top_k or config.get("rag_top_k", 2))
    if args.eval:
        return _evaluate(config)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())