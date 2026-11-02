# YEREL AGENTIC ZAFİYET TESPİT SİSTEMİ - AI ASİSTAN YOL HARİTASI (v2.2 — RAG Eğitim Seti + Faz-1 Sprint)

## 🤖 AI KODLAMA ASİSTANI İÇİN ÇALIŞMA PROTOKOLÜ (ÖNCE BUNU OKU)

Sen bu projeyi geliştiren uzman bir yazılım mühendisisin. Kullanıcı sana aşağıdaki **üç moddan birini** söyleyecek:

| Kullanıcı Cümlesi | Mod | Ne Yaparsın |
|---|---|---|
| **"Ben Kişi A'yım"** / **"Ben Kişi B'yim"** / **"Ben Kişi C'yim"** | **Rol Modu** | Sadece o kişinin bölümündeki fazları sırasıyla yap |
| **"Faz-1 Sprint"** | **Sprint Modu** | Bölüm 3'teki sırayla C-1 → B-1 → A-1 fazlarını TEK OTURUMDA yap (rol izolasyonu bu modda askıya alınır, Teknik Sözleşme geçerliliğini korur) |
| **"Faz X-Y'yi yap"** (örn. "Faz A-2'yi yap") | **Tek Faz Modu** | Sadece o fazı yap |

### Kurallar (kesinlikle uyulacak)

0. **Önce Ön Koşulları Kontrol Et:** Her oturumun başında Bölüm 0'daki ön koşulları (klasörler, `config.json`, Ollama erişimi) kontrol et. Eksik olanı kullanıcıya bildir. İnsan eliyle yapılması gereken bir şeyi (model indirme, ham veri indirme) kendin yapmaya çalışma.
1. **Rol İzolasyonu (Rol Modunda):** Sadece kullanıcının belirttiği kişiye ait dosyaları oluştur/düzenle. Başka kişinin dosyasına ihtiyacın varsa Bölüm 2'deki **Teknik Sözleşme** imzalarını referans al veya geçici mock veri kullan. *(Sprint Modunda bu kural geçerli değildir ama Bölüm 2 sözleşmesi aynen korunur.)*
2. **RAG Eğitim Seti Önceliği (ACİL):** Hoca, RAG bilgi bankasının bu hafta oluşturulmaya başlanmasını ve **eğitim setinin gösterilmesini** istedi. Öncelik sırası: **C-1 (corpus) → B-1 (rag_engine) → A-1 (en azından `get_embedding`)**. *Not: RAG'de model ağırlığı eğitimi yoktur; "eğitim" = corpus oluşturma + train/eval ayrımı + indeksleme + retrieval değerlendirmesi demektir.*
3. **Adım Adım İlerleme ve Doğrulama:** Fazları sırayla yap. Bir fazı bitirince o fazın "Doğrulama" komutlarını çalıştırmayı teklif et ve **çıktıyı kullanıcıya göster**. Test başarılı olmadan sonraki faza geçme. Test başarısızsa hatayı düzelt; testi gevşetme.
4. **Sıfır Harici Bağımlılık (Stdlib Only):** `LangChain`, `CrewAI`, `requests`, `PyYAML`, `numpy`, `ChromaDB`, `FAISS`, `rank_bm25`, `rich`, `colorama` gibi **hiçbir pip paketi YASAKTIR**. İzin verilen standart kütüphaneler: `json`, `urllib.request`, `re`, `ast`, `pathlib`, `hashlib`, `time`, `argparse`, `os`, `sys`, `math`, `collections`, `csv`, `sqlite3`, `random`, `shutil`, `glob`, `textwrap`, `datetime`, `typing`, `itertools`, `zipfile`, `io`, `logging`. Python 3.10+ kullanılır.
5. **Bağımsız Çalışabilme (`__main__` Kuralı):** Her Python modülünün en altında `if __name__ == "__main__":` bloğu olmalı ve modül tek başına test edilebilmelidir.
6. **Tamamen Çevrimdışı (Air-Gapped):** Kod içinde dış internete çıkan çağrı olamaz. Tek ağ iletişimi `http://127.0.0.1:11434` (yerel Ollama) adresidir. Sistem proxy ortam değişkenleri localhost isteklerini bozmasın diye `urllib.request.build_opener(urllib.request.ProxyHandler({}))` kullan.
7. **Terminal Renkleri (stdlib ile):** Renkli çıktı ANSI escape kodlarıyla yapılır. Windows'ta renklerin çalışması için programın başında `os.system("")` çağır. Çıktı bir dosyaya/pipe'a yönlendirilmişse (`not sys.stdout.isatty()`) renkleri kapat.
8. **Veri Kalitesi Kuralı (corpus için):** Corpus'a eklenen her örnekte (a) `cwe` ve `vuln_class` doğru eşleşmeli, (b) `vulnerable_code` gerçekten o açığı içermeli, (c) `secure_code` aynı işlevin güvenli hali olmalı, (d) `id` benzersiz olmalı. **Emin olmadığın CWE numarasını uydurma**; bilemiyorsan örneği ekleme ve kullanıcıya bildir. Kullanıcı seed corpus'u elle gözden geçirecektir.
9. **Hatalı Yeri Sessizce Düzeltme:** Bu dosyada veya sözleşmede bir çelişki/hata bulursan sessizce kendi yorumunla ilerleme. Kullanıcıya tek cümleyle bildir ve en az riskli yorumu uygula.

---

## 0. ÖN KOŞULLAR (İNSAN TARAFINDAN YAPILIR — AJAN SADECE KONTROL EDER)

Ajan şunları kontrol eder, eksik varsa kullanıcıya bildirir:

* [ ] Proje klasöründe `data/`, `data/raw/`, `prompts/`, `setup/`, `output/` klasörleri var (yoksa ajan oluşturabilir).
* [ ] `config.json` var (yoksa Bölüm 1'deki içerikle oluşturulur).
* [ ] Ollama çalışıyor: `http://127.0.0.1:11434` erişilebilir (`/api/tags` yanıt veriyor).
* [ ] `nomic-embed-text` modeli yerelde yüklü (kullanıcı `ollama pull nomic-embed-text` ile indirir). *Yoksa sistem BM25/TF-IDF-only moda düşer, demo yine çalışır.*
* [ ] `qwen2.5-coder:7b` modeli yüklü (A-1 chat testi için).
* [ ] (İsteğe bağlı) Juliet / CVEfixes alt kümesi geliştirme makinesinde önceden indirilip `data/raw/` altına konmuş. **Ajan internetten veri indirmez.**

---

## 1. ORTAK KURULUM VE KONFİGÜRASYON

### Dosya: `config.json`
```json
{
  "model": "qwen2.5-coder:7b",
  "embed_model": "nomic-embed-text",
  "ollama_url": "http://127.0.0.1:11434",
  "ollama_options": {
    "num_ctx": 8192,
    "num_predict": 1024,
    "temperature": 0.1,
    "top_p": 0.9,
    "seed": 42
  },
  "keep_alive": "30m",
  "chunk_max_lines": 110,
  "chunk_overlap_lines": 20,
  "scan_mode": "auto",
  "vuln_groups": [
    {"name": "mem_int", "classes": ["memory", "integer"]},
    {"name": "inj_path", "classes": ["injection", "path_file"]},
    {"name": "logic_crypto_race", "classes": ["auth_logic", "crypto_secret", "race"]}
  ],
  "use_hints": true,
  "use_tools": true,
  "max_tool_steps": 3,
  "verify": true,
  "verify_min_confidence": 0.35,
  "verify_top_k_per_chunk": 3,
  "per_call_timeout_sec": 90,
  "total_budget_sec": 1800,
  "max_findings_per_call": 4,
  "output_dir": "./output",
  "seed_corpus_path": "./data/seed_rag_corpus.json",
  "raw_data_dir": "./data/raw",
  "rag_corpus_path": "./data/rag_corpus.jsonl",
  "rag_split_path": "./data/rag_split.json",
  "rag_index_path": "./data/rag_index.json",
  "rag_top_k": 2,
  "rag_hybrid_alpha": 0.5
}
```
*(`rag_hybrid_alpha`: hibrit skorda embedding ağırlığı. `final = alpha * emb_cosine + (1-alpha) * bm25_norm`. Embedding yoksa alpha=0 kabul edilir.)*

---

## 2. TEKNİK SÖZLEŞME (`contract.md` — DEĞİŞTİRİLEMEZ VERİ YAPILARI VE İMZALAR)

### 2.1. RAG Corpus Satırı (`rag_corpus.jsonl` formatı) — DEĞİŞMEZ
```json
{
    "id": "CWE-787-001",
    "lang": "c",
    "cwe": "CWE-787",
    "vuln_class": "memory",
    "vulnerable_code": "void vuln(char *input) { char buf[64]; strcpy(buf, input); }",
    "secure_code": "void secure(char *input) { char buf[64]; snprintf(buf, sizeof(buf), \"%s\", input); }",
    "rule_summary": "Unbounded string copy via strcpy leads to stack buffer overflow. Always use bounded copies like snprintf."
}
```
`vuln_class` değerleri sadece şunlardan biri olabilir: `memory`, `integer`, `injection`, `path_file`, `auth_logic`, `crypto_secret`, `race`.

### 2.2. Zorunlu Fonksiyon İmzaları — DEĞİŞMEZ
* `llm.py` (Kişi A): `chat_json(system: str, user: str, schema: dict, cfg: dict) -> dict`, `get_embedding(text: str, cfg: dict) -> list[float]`
* `rag_engine.py` (Kişi B): `build_rag_index(corpus_path: str, index_path: str) -> None`, `retrieve_similar(query_text: str, top_k: int = 2) -> list[dict]`
* `data_prep.py` (Kişi C): `convert_raw_to_corpus(raw_dir: str, output_path: str) -> None`
* `scanner.py` (Kişi A): `scan_chunk(chunk: dict, vuln_group: dict, index: object, cfg: dict) -> list[dict]`

### 2.3. Sözleşme Açıklamaları ve Ek Dosyalar (v2.2 — imzaları DEĞİŞTİRMEZ, belirsizlikleri giderir)

* **`retrieve_similar` dönüşü:** Corpus satırının tüm alanları + `"score": float` (0-1 arası, yüksek = benzer). Sonuçlar skora göre azalan sıralıdır. İndeks yoksa veya boşsa `[]` döner (exception fırlatmaz).
* **`retrieve_similar` yapılandırma:** `config.json`'u ve `rag_index_path`'i kendisi okur; indeksi ilk çağrıda belleğe yükler (lazy-load, modül düzeyinde cache).
* **`get_embedding` hata davranışı:** Boş liste `[]` döner. `rag_engine` bu durumda sadece BM25/TF-IDF ile çalışır.
* **`scan_chunk(..., index, ...)`'deki `index`:** Bu, `index.py`'nin ürettiği **statik kod indeksidir** (`#define`, `struct`, call graph). RAG indeksi DEĞİLDİR; RAG'e `rag_engine.retrieve_similar` üzerinden erişilir.
* **`data/rag_split.json` (yeni, `data_prep.py` üretir):**
```json
{
  "seed": 42,
  "train": ["CWE-787-001", "CWE-787-002"],
  "eval": ["CWE-787-003"]
}
```
* **`data/rag_index.json` (yeni, `rag_engine.py` üretir):** En az şu üst düzey anahtarlar: `meta` (`built_at`, `doc_count`, `embed_model`, `has_embeddings`, `indexed_split`), `idf` (kelime → idf), `docs` (her doküman için `id`, `tokens`/`tf`, `embedding` (boş olabilir) ve corpus alanları).

---

## 3. FAZ-1 SPRINT PLANI (Kullanıcı "Faz-1 Sprint" derse BUNU uygula)

Amaç: Hocaya gösterilecek **RAG eğitim seti + indeksleme + retrieval değerlendirmesi** demosu. Bu sırayı değiştirme:

```
 [Adım 1] C-1  seed_rag_corpus.json + data_prep.py
              └─ çıktı: data/rag_corpus.jsonl + data/rag_split.json
                  │
 [Adım 2] A-1  llm.py → önce get_embedding(), sonra chat_json()
              └─ çıktı: embedding çalışıyor VEYA boş liste fallback'i çalışıyor
                  │
 [Adım 3] B-1  rag_engine.py (--train, --stats, --query, --eval, --show-train)
              └─ çıktı: data/rag_index.json + demo komutları
```

**Kabul kriterleri (hepsi sağlanmadan Sprint "bitti" sayılmaz):**

1. `python data_prep.py` → `data/rag_corpus.jsonl` ve `data/rag_split.json` üretir; konsola toplam satır, sınıf başına dağılım ve train/eval sayısını yazar. Toplam **en az 35**, 7 sınıfın her birinde **en az 5** örnek.
2. `python llm.py` → embedding vektör boyutunu yazar (Ollama yoksa "embedding yok, fallback" mesajı basar, çökmez).
3. `python rag_engine.py --train` → indeksi kurar, süreyi ve doküman sayısını yazar.
4. `python rag_engine.py --stats` → eğitim setinin dağılımını renkli tablo olarak gösterir.
5. `python rag_engine.py --query "strcpy"` → en yakın kural + `secure_code` önerisini tablo olarak gösterir.
6. `python rag_engine.py --eval` → eval setinde hit@1 ve hit@3 sonuçlarını (CWE bazında ve vuln_class bazında) yazar.
7. Hiçbir adımda harici paket import edilmemiş (`import` satırlarını tara ve kullanıcıya listele).

---

## 👤 BÖLÜM A: KİŞİ A'NIN GÖREVLERİ (LLM, RAG ENTEGRASYONU, ORKESTRASYON VE SALDIRGAN/YARGIÇ)

> **AI Asistana Not:** "Ben Kişi A'yım" denirse **A-1, A-2, A-3, A-4** fazlarını sırasıyla uygula. *(A-5 yoktur.)*

### Faz A-1: `llm.py` — Ollama JSON Chat ve Yerel Embedding İstemcisi
1. **Görev:** `urllib.request` ile Ollama API'ye bağlanan iki fonksiyon yaz (Kural 6'daki proxy bypass'ı kullan):
   - `get_embedding(text: str, cfg: dict) -> list[float]` (**önce bunu yaz**): `cfg["embed_model"]` ile Ollama embedding uç noktasına bağlanır. Önce `/api/embed` (yanıt: `embeddings[0]`) dener; olmazsa `/api/embeddings` (yanıt: `embedding`) dener. Servis yoksa, model yoksa veya hata olursa **boş liste** döner (exception fırlatmaz). Zaman aşımı 20 sn.
   - `chat_json(system: str, user: str, schema: dict, cfg: dict) -> dict`: `cfg["ollama_options"]` (num_ctx: 8192 dahil) ile `/api/chat` POST isteği atar, `format` alanına `schema` verir, `stream: false`, `keep_alive` cfg'den. Bozuk JSON gelirse 1 kez retry yapar; ikinci hata durumunda `{"error": "..."}` döner.
2. **Doğrulama (`__main__`):** `python llm.py` → (a) örnek bir metnin embedding boyutunu ve ilk 5 değerini, (b) basit bir şema ile chat_json yanıtını yazdırır. Ollama kapalıysa her iki test de anlamlı bir mesajla çökmeden biter.

### Faz A-2: `scanner.py` — RAG Bilgi Bankası Destekli Saldırgan Ajan
1. **Görev:** `scan_chunk(chunk: dict, vuln_group: dict, index: object, cfg: dict) -> list[dict]` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   - **RAG Entegrasyonu:** Taramadan önce `rag_engine.retrieve_similar(chunk["text"], top_k=cfg["rag_top_k"])` çağır. Dönen örnekleri prompt'un `{RAG_EXAMPLES}` alanına enjekte et. `retrieve_similar` boş dönerse örneksiz devam et.
   - **Prefix Caching & Reason Schema:** Sabit kod/bağlam en üstte, sınıf checklist en altta. JSON şemasında `"reasoning"` alanı en başta. Satır numaralarını deterministik olarak `evidence` metniyle eşleyip düzelt.
3. **Doğrulama (`__main__`):** Sahte zafiyetli bir C chunk'ı ile `python scanner.py` çalıştır; RAG örneklerinin prompt'a girdiğini ve doğru zafiyetin bulunduğunu göster.

### Faz A-3: `verifier.py` — Yargıç Ajan ve Geri Besleme Döngüsü
1. **Görev:** `verify(finding: dict, chunk: dict, index: object, cfg: dict) -> dict` fonksiyonunu yaz.
2. **Kritik Detaylar:** Evidence deterministik ön kontrolü, kuşkucu güvenlik mühendisi promptu, 'uncertain' durumunda `missing_function` yakalanırsa araçla ek tur (`tool_trace`), bulguyu asla silmeme (rejected bulgunun güvenini 0.4 ile çarpma).

### Faz A-4: `pipeline.py` — Otomatik Hız Kalibrasyonu ve Breadth-First Orkestratör
1. **Görev:** `run(target_path: str, cfg: dict) -> dict` fonksiyonunu yaz. İlk 2 çağrıda süre ölçerek otomatik mod seçimi (Derin, Grup, Hızlı), Breadth-First tarama sırası (`mem_int` → `inj_path` → `logic_crypto_race`), zaman bütçesi kontrolü (1800 sn) ve `agent_trace.jsonl` kaydı.

---

## 👤 BÖLÜM B: KİŞİ B'NİN GÖREVLERİ (RAG ENGINE, İNDEKSLEME, OKUYUCU VE RAPOR)

> **AI Asistana Not:** "Ben Kişi B'yim" denirse **B-1, B-2, B-3** fazlarını sırasıyla uygula. *(B-4, B-5 yoktur.)* **B-1 hocaya gösterilecek RAG demosudur.**

### Faz B-1: `rag_engine.py` — Yerel RAG Bilgi Bankası, İndeksleme ve Değerlendirme Motoru (ACİL)
1. **Görev:** `build_rag_index(corpus_path, index_path) -> None` ve `retrieve_similar(query_text, top_k=2) -> list[dict]` fonksiyonlarını yaz (Bölüm 2.2 ve 2.3'e uygun).
2. **Kritik Detaylar (Stdlib Only):**
   - `rag_corpus.jsonl` satır satır okunur. `rag_split.json` varsa **sadece `train` id'leri indekslenir**; eval örnekleri indekse GİRMEZ. `rag_split.json` yoksa tüm corpus indekslenir ve uyarı basılır.
   - Tokenizer: küçük harfe çevir; `re` ile identifier/kelime bölme (`strcpy`, `buf`, `memcpy` gibi C çağrıları tek token kalmalı); camelCase ve snake_case parçalama opsiyonel ek token olarak.
   - Skorlama: **BM25** (k1=1.5, b=0.75) tüm alanlar üzerinde (`vulnerable_code`, `rule_summary`, `cwe`, `vuln_class`; `rule_summary` ve `cwe` hafif ağırlıklı). Embedding varsa her dokümanın `vulnerable_code + rule_summary` metni için `get_embedding` çağrılıp indekse yazılır; sorguda kosinüs benzerliği ile `rag_hybrid_alpha` oranında hibrit skor hesaplanır. Embedding yoksa saf BM25.
   - İndeks `data/rag_index.json`'a serialize edilir (Bölüm 2.3 yapısı).
   - Harici veritabanı/paket kullanma.
3. **Canlı Demo CLI (`__main__`, `argparse` ile):**
   - `--train` : corpus'u okur, indeksler; doküman sayısı, süre, embedding var/yok bilgisini yazar. `--all` ile birlikte kullanılırsa train+eval hepsini indeksler (final tarama için).
   - `--stats` : toplam örnek, **sınıf bazında**, **CWE bazında**, **dil bazında** dağılım ve train/eval sayısı. Renkli terminal tablosu (Kural 7).
   - `--show-train N` : indekse giren ilk N örneğin `id`, `cwe`, `vuln_class`, `rule_summary` alanlarını listeler (varsayılan N=10).
   - `--query "metin"` : en yakın `top_k` örneği tablo olarak gösterir: sıra, skor, CWE, vuln_class, kural özeti, `secure_code` önerisi.
   - `--eval` : eval örneklerinin `vulnerable_code`'unu sorgu olarak kullanır, top-1 ve top-3'te aynı `cwe` ve aynı `vuln_class`'ın çıkma oranını (hit@1, hit@3) hem sayı hem yüzde olarak yazdırır; kaçırılan örnekleri listeler.
4. **Doğrulama:** Sırayla `python rag_engine.py --train`, `--stats`, `--show-train 5`, `--query "strcpy"`, `--query "buffer overflow"`, `--eval` komutlarını çalıştır ve çıktıları göster.

### Faz B-2: `hints.py`, `index.py` ve `tools.py` — İpuçları, Statik İndeks ve Agentic Araçlar
1. **Görev:** Source/Sink ipucu yakalayıcı (`hints.py`), `#define`, `struct` ve call graph çıkaran statik `index.py` ve araç çalıştıran `tools.py` modüllerini yaz.

### Faz B-3: `chunker.py` ve `merge.py` / `report.py` — String Korumalı Parçalayıcı ve Raporlama
1. **Görev:** Yorumları stringler (`"http://..."`) içinde bozmadan boşaltan, satır numaralarını koruyan `chunker.py`; bulguları tekilleştiren `merge.py` ve en üstte **Top-10 Özet Tablosu** bulunduran `rapor.md` üreten `report.py` modüllerini yaz.

---

## 👤 BÖLÜM C: KİŞİ C'NİN GÖREVLERİ (VERİ DÖNÜŞTÜRÜCÜ, BAŞLANGIÇ KORPUSU, CLI VE BENCHMARK)

> **AI Asistana Not:** "Ben Kişi C'yim" denirse **C-1, C-2, C-3** fazlarını sırasıyla uygula. *(C-4 yoktur.)* **C-1 hocaya gösterilecek eğitim setidir.**

### Faz C-1: `data/seed_rag_corpus.json` ve `data_prep.py` — Başlangıç RAG Eğitim Seti (ACİL)
1. **Görev:**
   - `data/seed_rag_corpus.json`: Bölüm 2.1 formatında bir JSON dizisi. **Toplam en az 42 örnek; 7 sınıfın (`memory`, `integer`, `injection`, `path_file`, `auth_logic`, `crypto_secret`, `race`) her birinden en az 6 örnek.** Ağırlık C/C++ olsun (bu projenin hedef dili); bazı sınıflarda (injection, auth_logic, crypto_secret, path_file) birkaç Python/Java/PHP örneği de olabilir (`lang` alanı doldurulur). Her örnekte açıklı kod, yamalı güvenli kod, doğru CWE ve kısa/net `rule_summary` olmalı. Aynı CWE'den farklı varyasyonlar (örn. `strcpy`, `sprintf`, `gets`, `memcpy` boyut hatası) tercih edilir. Örnekler kısa (1-15 satır) ve kendi kendine yeterli olsun. Kural 8'e uy.
   - `data_prep.py`: `convert_raw_to_corpus(raw_dir: str, output_path: str) -> None` fonksiyonunu yaz.
     - `raw_dir` altındaki ham veriyi (Juliet `.c` dosyaları, CVEfixes `.csv`/`.sqlite`, vb. — stdlib `csv`, `sqlite3`, `pathlib` ile) Bölüm 2.1 formatına çevirir. `raw_dir` yoksa veya boşsa **hata vermez**, sadece "ham veri yok, sadece seed kullanılacak" der.
     - Seed dosyasını `cfg["seed_corpus_path"]`'ten okuyup birleştirir. `id` çakışmasında seed örneği kazanır.
     - Şemayı doğrular (zorunlu alanlar, geçerli `vuln_class`, benzersiz `id`); geçersiz satırları atlar ve sayıp raporlar.
     - Sonucu `output_path`'e JSONL olarak yazar.
     - **Train/Eval ayrımı:** Her `vuln_class` için örnekleri `id`'ye göre sıralayıp sabit seed (42) ile karıştırır; her sınıftan yaklaşık %80'ini `train`, %20'sini `eval` yapar (sınıfta en az 5 örnek varsa en az 1 eval garantili). Sonucu `data/rag_split.json`'a yazar (Bölüm 2.3 formatı).
2. **Doğrulama (`__main__`):** `python data_prep.py` → `data/rag_corpus.jsonl` ve `data/rag_split.json` üretir; toplam satır, sınıf başına dağılım, atlanan geçersiz satır sayısı ve train/eval sayısını yazar. Kabul kriteri: Bölüm 3, madde 1.

### Faz C-2: `prompts/` klasörü ve Kapalı CWE Enum Listesi
1. **Görev:** `prompts/cwe_enum.json`, `prompts/group_mem_int.txt`, `prompts/group_inj_path.txt`, `prompts/group_logic_crypto_race.txt`, `prompts/fast_omni.txt` ve `prompts/verifier.txt` dosyalarını oluştur. `{RAG_EXAMPLES}` yer tutucusunu grup prompt'larına ekle. `cwe_enum.json` içindeki CWE'ler corpus'ta kullanılan CWE'leri kapsamalıdır.

### Faz C-3: `main.py`, `benchmark.py` ve `setup/` — Offline CLI ve Test Altyapısı
1. **Görev:** Ortam değişkeni kilitli (`HF_HUB_OFFLINE=1`), canlı ilerleme çubuklu CLI `main.py`; Recall, Precision, F1 ve Ablation tablosu (RAG açık/kapalı karşılaştırması dahil) üreten `benchmark.py` ve çevrimdışı doğrulama betiği `setup/check_offline_env.py` dosyalarını yaz.
