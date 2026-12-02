#!/usr/bin/env bash
set -euo pipefail

echo "=== ZeroDayAgent Yerel Kurulum ve Cevrimdisi Kontrol (Linux/macOS) ==="

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

mkdir -p data data/raw prompts output

PYTHON_BIN="python3"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
    PYTHON_BIN="python"
fi

if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
    echo "[HATA] Python 3.10+ bulunamadi."
    exit 1
fi

if [ ! -f "data/rag_corpus.jsonl" ]; then
    echo "[BILGI] RAG korpusu olusturuluyor..."
    "${PYTHON_BIN}" data_prep.py
fi

if [ ! -f "data/rag_index.json" ]; then
    echo "[BILGI] RAG indeksi olusturuluyor..."
    "${PYTHON_BIN}" rag_engine.py --train
fi

echo "[BILGI] Cevrimdisi ortam kontrol ediliyor..."
"${PYTHON_BIN}" setup/check_offline_env.py

echo ""
echo "[TAMAM] Kurulum ve dogrulama basarili!"
echo "Kullanim: ${PYTHON_BIN} main.py <hedef_dosya_veya_klasor>"
