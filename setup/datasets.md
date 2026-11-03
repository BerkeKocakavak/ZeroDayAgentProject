# Local Dataset Preparation

The downloaded ZIP files are expected in `verisetleri/`. Keep these archives outside Git; `.gitignore` excludes them and the expanded `data/raw/` directory.

Run the selective extractor from the project root:

```powershell
python setup/prepare_datasets.py
```

It extracts Juliet C/C++ testcases only for CWE IDs already mapped by the project. It also expands the CVEFixes CSV into `data/raw/cvefixes_unmapped/`. That CSV contains `code`, `language`, and `safety`, but no CVE/CWE IDs or vulnerable/fixed pair identifiers. Its license file is preserved beside it. The CSV is retained for later binary-safety evaluation and deliberately excluded from the labeled RAG corpus.

To skip expanding the 1.5 GB CVEFixes CSV:

```powershell
python setup/prepare_datasets.py --skip-cvefixes
```

Then generate the corpus and train/eval split:

```powershell
python data_prep.py
```

## Isolated Docker Benchmark

Start Docker Desktop, then build and run the offline benchmark:

```powershell
docker compose build
docker compose run --rm cve-rag-benchmark
```

The container has no network, publishes no ports, mounts source data read-only, and writes generated corpus/index files under `data/`. The first image build needs the `python:3.12-slim` base image available locally or network access to fetch it. Runtime does not require network access or Ollama; it uses BM25.