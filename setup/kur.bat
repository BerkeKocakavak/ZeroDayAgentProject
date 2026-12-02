@echo off
setlocal
echo === ZeroDayAgent Yerel Kurulum ve Cevrimdisi Kontrol (Windows) ===

cd /d "%~dp0.."

if not exist data mkdir data
if not exist data\raw mkdir data\raw
if not exist prompts mkdir prompts
if not exist output mkdir output

python --version >nul 2>&1
if errorlevel 1 (
    echo [HATA] Python 3.10+ bulunamadi. Lutfen Python yukleyin.
    exit /b 1
)

if not exist data\rag_corpus.jsonl (
    echo [BILGI] RAG korpusu olusturuluyor...
    python data_prep.py
)

if not exist data\rag_index.json (
    echo [BILGI] RAG indeksi olusturuluyor...
    python rag_engine.py --train
)

echo [BILGI] Cevrimdisi ortam kontrol ediliyor...
python setup\check_offline_env.py
if errorlevel 1 (
    echo [UYARI] Ortam kontrolunde eksikler tespit edildi.
    exit /b 1
)

echo.
echo [TAMAM] Kurulum ve dogrulama basarili!
echo Kullanim: python main.py ^<hedef_dosya_veya_klasor^>
endlocal
