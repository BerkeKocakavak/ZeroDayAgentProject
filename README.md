# 🛡️ Yerel Agentic Zafiyet Tespit Sistemi (ZeroDayAgent)

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Network](https://img.shields.io/badge/A%C4%9F_Ba%C4%9Flant%C4%B1s%C4%B1-%25100_%C3%87evrimd%C4%B1%C5%9F%C4%B1_(Air--Gapped)-critical)
![Dependencies](https://img.shields.io/badge/Ba%C4%9F%C4%B1ml%C4%B1l%C4%B1k-S%C4%B1f%C4%B1r_Harici_Paket_(Python_Stdlib)-brightgreen)
![Core LLM](https://img.shields.io/badge/Model-Qwen2.5--Coder_7B_%2B_nomic--embed--text-blue)
![Engine](https://img.shields.io/badge/%C3%87%C4%B1kar%C4%B1m_Motoru-Ollama_(localhost%3A11434)-orange)

Bu proje, kaynak kodlar içerisindeki güvenlik açıklarını ve önceden bilinmeyen (**zero-day**) zafiyet örüntülerini **tamamen internetsiz (air-gapped)** yerel bir ortamda; yerel **Hibrit RAG (BM25 + `nomic-embed-text` Embedding)**, **4 Ajanlı Otonom Akış** ve **sıfır harici bağımlılık (Pure Python Stdlib)** mimarisiyle tespit etmek ve düzeltme önerileriyle raporlamak amacıyla geliştirilmiştir.

---

## 👥 Grup Bilgileri

* **Grup No:** **Takım 3**
* **Grup Temsilcisi:** **Berke Kocakavak**
* **Lisans:** [MIT License](./LICENSE)

| Üye Adı Soyadı | Öğrenci Numarası | Rol / Sorumluluk |
| :--- | :--- | :--- |
| **Berke Kocakavak** *(Grup Temsilcisi)* | `23118080059` | Veri Hazırlama, Seed/Juliet RAG Korpusu, Prompt Mühendisliği, Offline CLI (`main.py`), Benchmark & Ablation (`benchmark.py`), Ortam Doğrulama |
| **Sude Nur Özmen** | `22118080052` | Ollama LLM/Embedding İstemcisi (`llm.py`), RAG Destekli Saldırgan Ajan (`scanner.py`), Yargıç Ajan (`verifier.py`), Breadth-First Orkestratör (`pipeline.py`) |
| **Yusuf Emin Acar** | `23118080089` | Hibrit RAG Motoru (`rag_engine.py`), Source/Sink İpuçları (`hints.py`), Statik Kod İndeksi (`index.py`), Araçlar (`tools.py`), Parçalayıcı (`chunker.py`), Tekilleştirme & Raporlama (`merge.py`, `report.py`) |

---

## 📦 Proje Teslim Paketleri (RAG + Tutorial)

* 📘 **Uygulama ve Kurulum Rehberi (Ollama & Ubuntu WSL):** [`HOW_TO_IMPLEMENT.md`](./HOW_TO_IMPLEMENT.md)
* 🗜️ **Doğrudan Çalıştırılabilir RAG Teslim Arşivi:** [`rag.zip`](./rag.zip) *(İçeriğinde `HOW_TO_IMPLEMENT.md`, `rag_engine.py`, `llm.py`, `data_prep.py`, `config.json`, `data/seed_rag_corpus.json`, `data/rag_corpus.jsonl`, `data/rag_split.json` ve çevrimdışı doğrulama betikleri bulunur.)*

---

## ✨ Temel Tasarım İlkeleri ve Özellikler

* **%100 Çevrimdışı (Air-Gapped) Çalışma:** Çalışma anında dış ağa çıkan tek bir soket veya telemetri çağrısı yoktur. `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1` ve `OLLAMA_NO_CLOUD=1` kilitleriyle yalnızca `http://127.0.0.1:11434` (yerel Ollama) ile konuşur.
* **Sıfır Harici Bağımlılık (Pure Python Stdlib):** LangChain, CrewAI, ChromaDB, FAISS, NumPy veya `requests` gibi hiçbir harici `pip` paketi kullanılmaz. Tüm sistem Python 3.10+ standart kütüphanesiyle çalışır.
* **Yerel Hibrit RAG Motoru (BM25 + Embedding):** 7 zafiyet sınıfında (`memory`, `integer`, `injection`, `path_file`, `auth_logic`, `crypto_secret`, `race`) 35 CWE'yi kapsayan korpusu `nomic-embed-text` (768 boyutlu vektör) ve saf Python BM25 ($k_1=1.5, b=0.75$) skorlarıyla hibrit olarak indeksler; Ollama yoksa otomatik olarak BM25-only moda düşer.
* **4 Ajanlı Otonom Akış ve Geri Besleme Döngüsü:** Okuyucu (`chunker.py`, `hints.py`, `index.py`), RAG Destekli Saldırgan (`scanner.py`, `tools.py`), Kuşkucu Yargıç (`verifier.py`) ve Raporlayıcı (`merge.py`, `report.py`) ajanlar iş birliği yapar.
* **Kanıt (Evidence) Tabanlı Satır Garantisi:** Yorum satırları satır numarasını koruyacak şekilde boşaltılır; modelin alıntıladığı `evidence` satırı kodda deterministik olarak eşlenerek gerçek satır numarası doğrulanır.

---

## 🏗️ Sistem Mimarisi ve Agentic Akış

```text
python main.py <hedef_klasor_veya_dosya> [--mode auto|deep|group|fast] [--out ./output]
       │
       ▼
[0. KALİBRASYON & ÖN İNDEKSLEME] (pipeline.py + index.py)
   ├─ İlk 2 çağrı ile donanım hızını ölç -> Otomatik Mod Seçimi (deep / group / fast)
   └─ Tüm projeyi tarayıp statik CodeIndex oluştur (Fonksiyonlar, #define, struct, Call Graph)
       │
       ▼
[1. OKUYUCU AJAN] (chunker.py + hints.py + index.py)
   ├─ Dil tespiti -> Fonksiyon bazlı bölme (string-korumalı yorum boşaltma, 1-tabanlı satır koruma)
   └─ Source/Sink ipuçlarını işaretle -> Priority (0, 1, 2) ata
       │
       ▼
[2. SALDIRGAN AJAN + HİBRİT RAG] (scanner.py + rag_engine.py + tools.py + prompts/)
   ├─ RAG: rag_engine.retrieve_similar() ile en yakın zafiyet/yama örneklerini {RAG_EXAMPLES}'a enjekte et
   ├─ Breadth-First 3 Grup Taraması: mem_int -> inj_path -> logic_crypto_race
   ├─ Otonom Araç Çağırma (max_tool_steps=3): get_function | find_callers | grep | get_definition
   └─ Zorunlu JSON Şeması: Önce adım adım 'reasoning', ardından 'findings' ve 'evidence' doğrulaması
       │
       ▼
[3. YARGIÇ AJAN] (verifier.py — Kuşkucu Güvenlik Mühendisi Personası)
   ├─ Deterministik evidence ön kontrolü + LLM çapraz sorgulama
   ├─ Karar: 'confirmed', 'rejected' (güven * 0.4, silinmez) veya 'uncertain'
   └─ Eksik fonksiyon varsa araçla ek bağlam çekip tekrar değerlendirme
       │
       ▼
[4. RAPORLAYICI AJAN] (merge.py + report.py)
   ├─ CWE/satır bazlı tekilleştirme ve önceliklendirme
   └─ Çıktılar: rapor.md (Top-10 Özet Tablosu + Detay Kartları), rapor.json, coverage.json, agent_trace.jsonl
```

---

## 📂 Proje Klasör Yapısı

```text
ZeroDayAgentProject/
├── LICENSE                     # MIT Lisansı
├── README.md                   # Proje özeti, Grup Bilgileri (Takım 3) ve kurulum rehberi
├── HOW_TO_IMPLEMENT.md         # Ollama & Ubuntu WSL RAG Embedding Tutorial + Örnek Çalıştırmalar
├── rag.zip                     # Doğrudan çalıştırılabilir RAG teslim paketi
├── config.json                 # Model, RAG, zaman bütçesi ve Ollama ayarları
├── contract.md                 # Veri yapıları ve modül imzaları teknik sözleşmesi
├── main.py                     # Ortam kilitli (HF_HUB_OFFLINE=1), canlı ilerleme çubuklu CLI
├── benchmark.py                # Precision, Recall, F1 ve RAG Açık/Kapalı Ablation testi
├── llm.py                      # Ollama /api/embed ve /api/chat istemcisi (stdlib urllib)
├── data_prep.py                # Seed + Juliet C/C++ korpus üretici ve 80/20 train/eval ayırıcı
├── rag_engine.py               # Yerel Hibrit RAG motoru (BM25 + Embedding) ve demo CLI
├── pipeline.py                 # Hız kalibrasyonu, Breadth-First orkestratör, zaman bütçesi
├── scanner.py                  # RAG destekli saldırgan ajan
├── verifier.py                 # Kuşkucu yargıç ajan ve araç geri beslemesi
├── chunker.py                  # String-korumalı yorum boşaltıcı ve satır korumalı parçalayıcı
├── index.py                    # Statik kod indeksi (#define, struct, call graph)
├── hints.py                    # Source/Sink/Danger regex kalıp yakalayıcı
├── tools.py                    # Ajan kod inceleme araçları (get_function, find_callers, grep, get_definition)
├── merge.py                    # Bulgu tekilleştirme ve sıralama
├── report.py                   # Top-10 özetli rapor.md, rapor.json ve coverage.json üretici
├── prompts/                    # 35 CWE kapalı enum (cwe_enum.json) ve ajan prompt şablonları
├── data/                       # seed_rag_corpus.json, rag_corpus.jsonl, rag_split.json
└── setup/                      # check_offline_env.py, prepare_datasets.py, cve_benchmark.py, kur.bat, kur.sh
```

---

## 🚀 Hızlı Kurulum ve Kullanım (%100 Offline)

Ayrıntılı **Windows & Ubuntu WSL** Ollama ve RAG embedding adımları için [`HOW_TO_IMPLEMENT.md`](./HOW_TO_IMPLEMENT.md) dosyasına bakın.

### 1. Yerel Ollama Modelleri
```bash
ollama pull nomic-embed-text
ollama pull qwen2.5-coder:7b
```

### 2. RAG Veri Seti Hazırlama ve Hibrit İndeksleme
```bash
# Korpus ve %80/%20 train/eval ayrımını üret
python data_prep.py

# Yerel nomic-embed-text + BM25 hibrit indeksini kur
python rag_engine.py --train

# İstatistikler, örnek sorgu ve eval hit@k değerlendirmesi
python rag_engine.py --stats
python rag_engine.py --query "buffer overflow"
python rag_engine.py --eval
```

### 3. Ortam Kontrolü, Kod Taraması ve Benchmark
```bash
# Çevrimdışı ortam ve stdlib-only doğrulaması (8/8 PASS)
python setup/check_offline_env.py --strict

# Hedef dosya veya proje klasörünü tara
python main.py ./hedef_dosya.c --mode auto

# RAG Açık vs. RAG Kapalı Ablation Benchmark
python benchmark.py --limit 7
```

---

## 📜 Lisans

Bu proje **[MIT Lisansı](./LICENSE)** altında açık kaynak olarak sunulmaktadır.
* **Çekirdek Dil Modeli:** `Qwen2.5-Coder` (Apache License 2.0) & `nomic-embed-text` (Apache License 2.0)
* **Yerel Çıkarım Motoru:** `Ollama` (MIT License)
* **Proje Kod Tabanı:** Yalnızca Python 3.10+ Standart Kütüphanesi (`stdlib`)
