# 📘 How to Implement: Yerel Hibrit RAG & Ollama / Ubuntu WSL Embedding Rehberi

> **Proje:** Yerel Agentic Zafiyet Tespit Sistemi (ZeroDayAgent)  
> **Grup:** Takım 3 — Berke Kocakavak (`23118080059`, Grup Temsilcisi), Sude Nur Özmen (`22118080052`), Yusuf Emin Acar (`23118080089`)  
> **Lisans:** MIT License  
> **Bağımlılık:** Sıfır Harici Paket (Yalnızca Python 3.10+ Standart Kütüphanesi)

Bu doküman; **Ollama** (hem **Ubuntu WSL2** hem de **Windows** üzerinde) kullanarak tamamen çevrimdışı (air-gapped) bir ortamda **yerel embedding (`nomic-embed-text`)** ile **Hibrit RAG (BM25 + Kosinüs Benzerliği)** bilgi bankasının nasıl kurulacağını, kod seviyesinde nasıl uygulandığını (*How to Implement*) ve adım adım gerçek örnek çalıştırmalarını anlatır.

---

## 1. Ortam Kurulumu: Ollama ve Embedding Modeli

Sistem dış internete bağımlı değildir. Modeller yerel makineye **bir kez** indirildikten sonra internet bağlantısı tamamen kesilerek (air-gapped) çalıştırılabilir.

### Seçenek A: Ubuntu WSL2 Üzerinde Kurulum (Önerilen Linux/WSL Akışı)

1. **Python 3.10+ ve `unzip` kontrolü:**
   ```bash
   sudo apt update && sudo apt install -y python3 unzip curl
   python3 --version
   ```

2. **Ollama kurulumu (Ubuntu WSL içinde):**
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ```

3. **Ollama servisini arka planda başlatma:**
   ```bash
   # Systemd aktifse:
   sudo systemctl enable --now ollama

   # Systemd yoksa (klasik WSL):
   nohup ollama serve > /tmp/ollama.log 2>&1 &
   ```

4. **Embedding ve LLM modellerini indirme:**
   ```bash
   ollama pull nomic-embed-text
   ollama pull qwen2.5-coder:7b
   ```

5. **Yerel Ollama API erişimini doğrulama:**
   ```bash
   curl -s http://127.0.0.1:11434/api/tags
   ```
   Çıktıda `nomic-embed-text:latest` ve `qwen2.5-coder:7b` görünmelidir.

> **WSL İpucu:** Eğer Ollama'yı zaten Windows tarafında çalıştırıyorsanız ve Ubuntu WSL içinden bağlanmak istiyorsanız, WSL2 `mirrored` ağ modunda `http://127.0.0.1:11434` doğrudan çalışır. Standart NAT modunda ise Windows host IP'sini `ip route show | grep default | awk '{print $3}'` ile bulup `config.json` içindeki `ollama_url` alanına yazabilir veya doğrudan WSL içinde `ollama serve` çalıştırabilirsiniz.

---

### Seçenek B: Windows Üzerinde Kurulum

1. [Ollama Windows](https://ollama.com) kurulumunu tamamlayın ve Ollama uygulamasının çalıştığından emin olun.
2. PowerShell üzerinden modelleri indirin:
   ```powershell
   ollama pull nomic-embed-text
   ollama pull qwen2.5-coder:7b
   ollama list
   ```
3. Python 3.10+ yüklü olduğunu doğrulayın (`pip install` gerekmez!):
   ```powershell
   python --version
   ```

---

## 2. How to Implement: Mimari ve Kod Seviyesinde Anlatım

RAG alt sistemi, hiçbir harici vektör veritabanı (`ChromaDB`, `FAISS`) veya çerçeve (`LangChain`) kullanmadan yalnızca **4 çekirdek dosyadan** oluşur:

```text
data/seed_rag_corpus.json (+ opsiyonel data/raw/ Juliet C/C++)
        │
        ▼  [1] data_prep.py
data/rag_corpus.jsonl  +  data/rag_split.json (%80 Train / %20 Eval, seed=42)
        │
        ▼  [2] llm.py  ──►  Ollama http://127.0.0.1:11434/api/embed (nomic-embed-text)
        ▼  [3] rag_engine.py --train (Sadece Train Split İndekslenir)
data/rag_index.json (BM25 TF/IDF + 768-boyutlu Embedding Vektörleri)
        │
        ▼  [4] rag_engine.retrieve_similar(query, top_k=2)  ──►  scanner.py ({RAG_EXAMPLES})
```

### 2.1. Korpus Şeması ve Veri Hazırlama (`data_prep.py`)
Her RAG kaydı `data/rag_corpus.jsonl` içinde aşağıdaki sabit JSON şemasına uyar:
```json
{
  "id": "CWE-787-001",
  "lang": "c",
  "cwe": "CWE-787",
  "vuln_class": "memory",
  "vulnerable_code": "char b[8]; strcpy(b, user_input);",
  "secure_code": "char b[8]; snprintf(b, sizeof(b), \"%s\", user_input);",
  "rule_summary": "Unbounded strcpy may overflow a fixed-size buffer; use bounded copying."
}
```
* **7 Zafiyet Sınıfı (35 CWE):** `memory`, `integer`, `injection`, `path_file`, `auth_logic`, `crypto_secret`, `race`.
* **Veri Sızıntısı Önleme (Train/Eval Ayrımı):** `data_prep.py`, her sınıftaki kayıtları sabit `seed=42` ile karıştırıp **%80 `train` / %20 `eval`** olarak `data/rag_split.json` dosyasına ayırır. `eval` kayıtları indeksleme aşamasında dışarıda bırakılır.

### 2.2. Yerel Embedding İstemcisi (`llm.py`)
`llm.py`, yalnızca standart kütüphane (`urllib.request`, `json`) kullanarak yerel Ollama sunucusuna bağlanır:
* **Proxy Bypass (Air-Gapped Güvenliği):** Sistem proxy değişkenlerinin `127.0.0.1` isteklerini bozmaması için `urllib.request.build_opener(urllib.request.ProxyHandler({}))` kullanılır.
* **Çift Uç Nokta Desteği:** `get_embedding(text, cfg)` önce modern `/api/embed` (`embeddings[0]`), olmazsa `/api/embeddings` (`embedding`) ucunu dener.
* **Güvenli Fallback:** Ollama kapalıysa veya `nomic-embed-text` yüklü değilse exception fırlatmaz, boş liste `[]` döner; böylece RAG motoru otomatik olarak saf BM25 modunda çalışmaya devam eder.

### 2.3. Hibrit İndeksleme ve Skorlama (`rag_engine.py`)
1. **Tokenization:** Kod belirteçlerini (`strcpy`, `snprintf`, `memcpy` vb.) bozmadan yakalar; `snake_case` parçalarını ek token olarak üretir.
2. **Alan Ağırlıklı BM25 ($k_1=1.5, b=0.75$):** `rule_summary` (`1.5x`), `cwe` (`1.25x`), `vuln_class` (`1.1x`) ve `vulnerable_code` (`1.0x`) alanları üzerinden TF ve IDF tablosu çıkarır.
3. **Embedding Vektörleri:** Her `train` dokümanının `vulnerable_code + "\n" + rule_summary` metni `get_embedding()` ile **768 boyutlu** vektöre dönüştürülüp `data/rag_index.json` içine yazılır.
4. **Hibrit Arama (`retrieve_similar`):** Sorgu anında indeks belleğe lazy-load (`_INDEX_CACHE`) ile yüklenir ve her doküman için hibrit skor hesaplanır (`config.json` içinde `rag_hybrid_alpha = 0.5`):
   $$\text{final\_score} = \alpha \cdot \text{cosine\_norm}(q, d) + (1 - \alpha) \cdot \text{bm25\_norm}(q, d)$$
   *(Embedding yoksa otomatik olarak $\alpha = 0$ alınarak saf BM25 skoru kullanılır.)*

---

## 3. Adım Adım Örnek Çalıştırmalar ve Gerçek Çıktılar

### Adım 1: `rag.zip` Arşivini Açma
**Ubuntu WSL / Linux:**
```bash
unzip rag.zip -d rag_demo
cd rag_demo
```
**Windows PowerShell:**
```powershell
Expand-Archive -Path rag.zip -DestinationPath rag_demo
cd rag_demo
```

### Adım 2: Yerel Embedding ve LLM Bağlantısını Test Etme (`llm.py`)
```bash
python3 llm.py
```
**Gerçek Çıktı (Ollama aktifken):**
```text
Embedding boyutu: 768
Ilk 5 deger: [0.059254568, 0.024463953, -0.1507823, -0.08080406, 0.015522144]
Chat JSON yaniti: {"status": "ok"}
```
*(Not: Ollama kapalıysa program çökmez, `"Embedding yok, fallback kullanilacak"` mesajıyla sonlanır.)*

### Adım 3: RAG Korpusu ve Train/Eval Ayrımını Oluşturma (`data_prep.py`)
Eğer sadece 43 örnekli hızlı başlangıç setini (seed) üretmek isterseniz:
```bash
python3 data_prep.py --raw-dir ./empty_raw
```
*(Eğer `data/raw/` altında Juliet C/C++ veri seti varsa `python3 data_prep.py` komutu seed + Juliet kayıtlarını birleştirerek 9.309 satırlık tam korpusu üretir. `rag.zip` içinde hazır `data/rag_corpus.jsonl` ve `data/rag_split.json` halihazırda mevcuttur.)*

### Adım 4: Hibrit RAG İndeksini Oluşturma (`rag_engine.py --train`)
```bash
# 1) Hızlı deneme (Seed corpus - 36 train örneği, ~5 saniyede embedding ile biter):
python3 data_prep.py --raw-dir ./empty_raw
python3 rag_engine.py --train

# 2) Tam Juliet + Seed korpusu (7.448 train örneği, GPU üzerinde ~24 dk):
python3 rag_engine.py --train

# 3) Ollama olmadan anında BM25-only indeksleme (~2 saniye):
python3 rag_engine.py --train --no-embeddings
```
**Gerçek Çıktı (Tam korpus, yerel `nomic-embed-text` + GPU):**
```text
Indexed 7448 documents in 1459.47s; embeddings: 7445/7448 documents
```

### Adım 5: Eğitim Seti İstatistiklerini ve Örneklerini Görüntüleme
```bash
python3 rag_engine.py --stats
```
**Gerçek Çıktı:**
```text
RAG corpus statistics
Total: 9309 | Train: 7448 | Eval: 1861
Class        Count
auth_logic           6
crypto_secret        6
injection            6
integer              6048
memory               3231
path_file            6
race                 6
...
Language     Count
c                    9279
cpp                  4
java                 9
php                  4
python               13
```

```bash
python3 rag_engine.py --show-train 5
```
**Gerçek Çıktı:**
```text
CWE-120-001 | CWE-120 | memory | Copying an attacker-controlled string into a stack buffer without a bound can overflow it.
CWE-125-001 | CWE-125 | memory | An unchecked array index can read before or after the array bounds.
CWE-190-001 | CWE-190 | integer | Integer multiplication can overflow before allocation; validate arithmetic bounds.
CWE-190-003 | CWE-190 | integer | Multiplying an untrusted element count by element size can wrap and under-allocate; check the bound before multiplying.
CWE-191-001 | CWE-191 | integer | Unsigned subtraction with wrapped conversions can produce unexpected values.
```

### Adım 6: Hibrit Anlamsal + BM25 Sorgu Testi (`--query`)
```bash
python3 rag_engine.py --query "buffer overflow"
```
**Gerçek Çıktı (Hibrit BM25 + `nomic-embed-text`):**
```text
1. score=0.9590 | CWE-120 | memory | Copying an attacker-controlled string into a stack buffer without a bound can overflow it.
   secure_code: void f(char *s) { char b[32]; strncpy(b, s, sizeof(b)-1); b[sizeof(b)-1]='\0'; puts(b); }
2. score=0.8953 | CWE-787 | memory | Unbounded strcpy may overflow a fixed-size buffer; use bounded copying.
   secure_code: char b[8]; snprintf(b, sizeof(b), "%s", user_input);
```

### Adım 7: Retrieval Değerlendirmesi (`--eval`)
```bash
python3 rag_engine.py --eval
```
Eval ayrımındaki her örneğin `vulnerable_code` metnini sorgu olarak gönderir; `top-1` ve `top-3` içinde doğru **CWE** ve doğru **vuln_class** yakalama oranlarını (`hit@1`, `hit@3`) raporlar.

### Adım 8: Tam Proje Ortam Doğrulama, Tarama ve Ablation (Ana Repo İçinde)
```bash
# Çevrimdışı ortam, klasör, prompt ve stdlib-only doğrulaması:
python3 setup/check_offline_env.py --strict
```
**Gerçek Çıktı:**
```text
=== ZeroDayAgent Cevrimdisi Ortam Kontrolu ===
  [PASS] python_version       Python 3.12.9 (minimum 3.10)
  [PASS] directories          Tum gerekli klasorler mevcut
  [PASS] config_json          Gecerli (model=qwen2.5-coder:7b, embed=nomic-embed-text, url=http://127.0.0.1:11434)
  [PASS] prompts              Tum promptlar hazir (35 CWE)
  [PASS] rag_data             Seed, corpus, split (train=7448, eval=1861) ve indeks hazir
  [PASS] stdlib_only          17 Python dosyasinda harici bagimlilik yok (stdlib-only)
  [PASS] ollama_local         Ollama aktif; qwen2.5-coder:7b ve nomic-embed-text yuklu (7 yerel model)
  [PASS] offline_env_locks    main.py calisirken HF_HUB_OFFLINE=1 otomatik kilitlenir

Ozet: 8 PASS, 0 WARN, 0 FAIL (toplam 8)
```

```bash
# Zafiyetli bir C dosyasini RAG destekli ajanlarla tarama:
python3 main.py ./demo_vuln.c --mode deep

# RAG Acik vs RAG Kapali (Ablation) Benchmark testi:
python3 benchmark.py --self-test
```

---

## 4. Sık Karşılaşılan Sorunlar (Troubleshooting)

| Sorun | Nedeni | Çözüm |
|---|---|---|
| `Connection refused (127.0.0.1:11434)` | Ollama servisi çalışmıyor | Ubuntu WSL'de `ollama serve &`, Windows'ta Ollama uygulamasını başlatın. |
| `embeddings: unavailable; BM25 fallback` | `nomic-embed-text` indirilmemiş | `ollama pull nomic-embed-text` çalıştırın; sistem bu arada BM25 ile çalışmaya devam eder. |
| Kurumsal ağ / proxy hatası | `HTTP_PROXY` ortam değişkeni localhost'u engelliyor | `llm.py` ve `rag_engine.py` içinde `ProxyHandler({})` yerleşik olarak aktiftir; ayrıca `NO_PROXY=127.0.0.1,localhost` ayarlanır. |
| 7.448 Juliet dokümanını indekslemek uzun sürüyor | Tek tek embedding çağrısı | Hızlı demo için önce `python3 data_prep.py --raw-dir ./empty_raw && python3 rag_engine.py --train` (43 seed örneği, ~5 sn) veya `--no-embeddings` kullanabilirsiniz. |
