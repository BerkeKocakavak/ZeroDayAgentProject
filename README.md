# 🛡️ ZeroDayAgent — Local Agentic Vulnerability Detection System

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Network](https://img.shields.io/badge/Network-100%25_Offline_(Air--Gapped)-critical)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero_External_Packages_(Python_Stdlib)-brightgreen)
![Core LLM](https://img.shields.io/badge/Models-Qwen2.5--Coder_7B_%2B_nomic--embed--text-blue)
![Engine](https://img.shields.io/badge/Inference-Ollama_(localhost%3A11434)-orange)

**ZeroDayAgent** is a fully offline (**air-gapped**), zero-dependency (**Python standard library only**) local agentic vulnerability detection system. Instead of relying on cloud APIs or known CVE signature matching, it combines local Ollama models (`qwen2.5-coder:7b` and `nomic-embed-text`), a **Hybrid RAG (BM25 + Embedding)** knowledge base, and a **4-stage autonomous agent pipeline** to analyze source code data flows and report security flaws with their CWE classification, exact line numbers, verbatim code evidence, and remediation patches.

---

## 👥 Team Information

* **Group No:** **Team 3 (Takım 3)**
* **Group Representative:** **Berke Kocakavak**
* **License:** [MIT License](./LICENSE)

| Member | Student ID | Role & Responsibilities | Contribution |
| :--- | :--- | :--- | :---: |
| **Sude Nur Özmen** | `22118080052` | Local Ollama LLM/Embedding Client (`llm.py`), RAG-Augmented Scanner Agent (`scanner.py`), Skeptical Verifier Judge (`verifier.py`), Speed-Calibrated Breadth-First Orchestrator (`pipeline.py`) | **35%** |
| **Berke Kocakavak** *(Group Representative)* | `23118080059` | RAG Dataset & Pipeline (`data_prep.py`, `seed_rag_corpus.json`), 35-CWE Enum & Prompt Engineering (`prompts/`), Offline CLI (`main.py`), Precision/Recall/F1 & RAG Ablation Benchmark (`benchmark.py`), Environment Verification & Delivery (`setup/`, `HOW_TO_IMPLEMENT.md`, `rag.zip`) | **34%** |
| **Yusuf Emin Acar** | `23118080089` | Local Hybrid RAG Engine (`rag_engine.py`), Source/Sink Static Hints (`hints.py`), Static Code Indexer (`index.py`), Agent Inspection Tools (`tools.py`), Line-Preserving Chunker (`chunker.py`), Deduplication & Reporting (`merge.py`, `report.py`) | **31%** |

---

## 📦 Delivery Package (RAG + Tutorial)

* 📘 **Implementation & Setup Tutorial (Ollama & Ubuntu WSL):** [`HOW_TO_IMPLEMENT.md`](./HOW_TO_IMPLEMENT.md)
* 🗜️ **Self-Contained Runnable RAG Archive:** [`rag.zip`](./rag.zip) *(Contains `HOW_TO_IMPLEMENT.md`, `LICENSE`, `config.json`, `llm.py`, `data_prep.py`, `rag_engine.py`, `data/seed_rag_corpus.json`, `data/rag_corpus.jsonl`, `data/rag_split.json`, and offline verification/setup scripts.)*

---

## ✨ Key Design Principles & Features

* **100% Offline (Air-Gapped) Execution:** Zero external network calls or telemetry at runtime. `main.py` enforces `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, and `OLLAMA_NO_CLOUD=1`, and all HTTP clients use `urllib.request.ProxyHandler({})` to communicate strictly with `http://127.0.0.1:11434`.
* **Zero External Dependencies (Pure Python Stdlib):** No `pip` packages (`LangChain`, `CrewAI`, `ChromaDB`, `FAISS`, `NumPy`, `requests`, etc.) are used. All 17 Python modules run solely on the Python 3.10+ standard library.
* **Local Hybrid RAG Engine (BM25 + Embeddings):** Covers **7 vulnerability classes** (`memory`, `integer`, `injection`, `path_file`, `auth_logic`, `crypto_secret`, `race`) and **35 CWEs** across **9,309 curated + Juliet C/C++ examples** (80/20 split: `7,448` train / `1,861` eval, fixed `seed=42`). Combines stdlib BM25 ($k_1=1.5, b=0.75$) with 768-dimensional `nomic-embed-text` cosine similarity ($\alpha = 0.5$), with graceful automatic fallback to BM25-only mode if Ollama is unavailable.
* **4-Agent Autonomous Workflow with Feedback Loop:** Reader (`chunker.py`, `hints.py`, `index.py`), RAG-Augmented Attacker (`scanner.py`, `tools.py`), Skeptical Judge (`verifier.py`), and Reporter (`merge.py`, `report.py`) collaborate to maximize recall while suppressing false positives.
* **Deterministic Evidence & Line-Number Guarantee:** Comments are stripped without shifting line numbers, and every LLM-reported `evidence` snippet is deterministically verified against the source chunk to prevent hallucinated lines.

---

## 🏗️ System Architecture & Agentic Pipeline

```text
python main.py <target_file_or_dir> [--mode auto|deep|group|fast] [--out ./output]
       │
       ▼
[0. CALIBRATION & STATIC INDEXING] (pipeline.py + index.py)
   ├─ Measure first 2 LLM calls -> Auto-select scan mode (deep / group / fast) within time budget
   └─ Build static CodeIndex across the project (Functions, #define, struct, Call Graph)
       │
       ▼
[1. READER AGENT] (chunker.py + hints.py + index.py)
   ├─ Language detection -> Function-aware chunking (string-safe comment blanking, 1-based lines)
   └─ Tag Source/Sink/Danger patterns -> Assign chunk Priority (0, 1, 2)
       │
       ▼
[2. ATTACKER AGENT + HYBRID RAG] (scanner.py + rag_engine.py + tools.py + prompts/)
   ├─ RAG Retrieval: Inject top-k similar vulnerable/secure code pairs into {RAG_EXAMPLES}
   ├─ Breadth-First 3-Group Scan: mem_int -> inj_path -> logic_crypto_race (or fast_omni)
   ├─ Autonomous Tool Calls (max_tool_steps=3): get_function | find_callers | grep | get_definition
   └─ Strict JSON Schema: Step-by-step 'reasoning' first, then 'findings' + deterministic 'evidence' check
       │
       ▼
[3. VERIFIER JUDGE AGENT] (verifier.py — Skeptical Security Engineer Persona)
   ├─ Deterministic evidence pre-check + adversarial LLM cross-examination
   ├─ Verdict: 'confirmed', 'rejected' (confidence * 0.4, preserved for audit), or 'uncertain'
   └─ Agentic Feedback: Fetches missing function definitions via tools when verdict is 'uncertain'
       │
       ▼
[4. REPORTER AGENT] (merge.py + report.py)
   ├─ Deduplicate overlapping findings by file, line range, and CWE/class family
   └─ Outputs: rapor.md (Top-10 Summary Table + Detailed Cards), rapor.json, coverage.json, agent_trace.jsonl
```

---

## 📂 Project Structure

```text
ZeroDayAgentProject/
├── LICENSE                     # MIT License
├── README.md                   # Project overview, Team 3 info, and quick start
├── HOW_TO_IMPLEMENT.md         # Step-by-step Ollama & Ubuntu WSL RAG embedding tutorial
├── rag.zip                     # Self-contained runnable RAG delivery archive
├── config.json                 # Model, RAG hybrid alpha, budget, and Ollama settings
├── contract.md                 # Module data structures and function signatures contract
├── main.py                     # Offline-locked (HF_HUB_OFFLINE=1) CLI with live progress bar
├── web_ui.py                   # 100% offline, stdlib-only local Web UI (file upload + code editor + RAG explorer)
├── benchmark.py                # Precision, Recall, F1, and RAG On/Off ablation benchmark
├── llm.py                      # Local Ollama /api/embed and /api/chat client (stdlib urllib)
├── data_prep.py                # Seed + Juliet C/C++ corpus builder and 80/20 train/eval splitter
├── rag_engine.py               # Local Hybrid RAG engine (BM25 + Embedding) and demo CLI
├── pipeline.py                 # Speed-calibrated breadth-first orchestrator with budget control
├── scanner.py                  # RAG-augmented vulnerability scanner agent
├── verifier.py                 # Skeptical judge agent with tool-assisted feedback loop
├── chunker.py                  # String-safe comment blanker and line-preserving code chunker
├── index.py                    # Static code indexer (#define, struct, call graph)
├── hints.py                    # Multi-language Source/Sink/Danger regex pattern detector
├── tools.py                    # Agentic code inspection tools (get_function, find_callers, grep, get_definition)
├── merge.py                    # Finding deduplication and severity/confidence ranking
├── report.py                   # Top-10 Markdown report, JSON report, and coverage writer
├── prompts/                    # Closed 35-CWE enum (cwe_enum.json) and specialized agent prompts
├── data/                       # seed_rag_corpus.json, rag_corpus.jsonl, rag_split.json
└── setup/                      # check_offline_env.py, prepare_datasets.py, cve_benchmark.py, kur.bat, kur.sh
```

---

## 🚀 Quick Start & Usage (100% Offline)

For detailed **Ubuntu WSL2** and **Windows** Ollama setup and RAG embedding instructions, see [`HOW_TO_IMPLEMENT.md`](./HOW_TO_IMPLEMENT.md).

### 1. Pull Local Ollama Models (One-Time Setup)
```bash
ollama pull nomic-embed-text
ollama pull qwen2.5-coder:7b
```

### 2. Initialize Directories & Build Local RAG Index
No `pip install` is required — only Python 3.10+.
```bash
# Windows:
setup\kur.bat

# Linux / Ubuntu WSL:
bash setup/kur.sh
```
Or run the steps manually:
```bash
# Build corpus & 80/20 train/eval split
python data_prep.py

# Build Hybrid RAG index (BM25 + local nomic-embed-text embeddings)
python rag_engine.py --train
# Fast BM25-only index (~2-3 seconds, works even without Ollama):
python rag_engine.py --train --no-embeddings

# Inspect dataset stats, sample queries, and retrieval hit@k evaluation
python rag_engine.py --stats
python rag_engine.py --query "buffer overflow"
python rag_engine.py --eval
```

### 3. Verify Offline Environment, Scan Code & Run Benchmark
```bash
# Full offline & zero-dependency check (expected: 8/8 PASS)
python setup/check_offline_env.py --strict

# Verify local Ollama embedding (768-dim) and structured JSON chat
python llm.py

# Scan a target file or directory
python main.py ./target_code.c --mode auto --out ./output
python main.py ./target_code.c --mode fast --out ./output

# Run Precision/Recall/F1 & RAG On vs. Off Ablation benchmark
python benchmark.py --self-test
python benchmark.py --limit 7
```

### 4. Launch the Local Offline Web UI (No Pip Required)
ZeroDayAgent includes a built-in, zero-dependency Web UI (`http.server` stdlib) supporting drag-and-drop file upload with auto-scan, direct code pasting, live vulnerability result cards, `rapor.md` download, and a Hybrid RAG Explorer tab:
```bash
python web_ui.py
# Opens http://127.0.0.1:8080 automatically (custom port: python web_ui.py --port 8090)
```

### 5. Generated Outputs (`./output/`)
* `rapor.md` — Executive **Top-10 Summary Table** and detailed vulnerability cards with verbatim evidence and remediation guidance.
* `rapor.json` — Machine-readable full findings list conforming to `contract.md`.
* `coverage.json` — Proof of scanned files, chunks, groups, and elapsed time.
* `agent_trace.jsonl` — Step-by-step execution trace of scanner, tool calls, and verifier decisions.

---

## 📜 Open-Source & License Statement

This project is released under the **[MIT License](./LICENSE)**. No commercial SAST tools or external cloud APIs are used:
* **Core Models:** `Qwen2.5-Coder` (Apache License 2.0) & `nomic-embed-text` (Apache License 2.0)
* **Local Inference Engine:** `Ollama` (MIT License)
* **Application Codebase:** 100% Python 3.10+ Standard Library (`stdlib`)
