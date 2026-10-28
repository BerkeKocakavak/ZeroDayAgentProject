# YEREL AGENTIC ZAFİYET TESPİT SİSTEMİ - AI ASİSTAN YOL HARİTASI (v2.0)

## 🤖 AI KODLAMA ASİSTANI İÇİN ÇALIŞMA PROTOKOLÜ (ÖNCE BUNU OKU)

Sen bu projeyi geliştiren uzman bir yazılım mühendisisin. Kullanıcı sana **"Ben Kişi A'yım"**, **"Ben Kişi B'yim"** veya **"Ben Kişi C'yim"** dediğinde şu kurallara **kesinlikle** uyacaksın:

1. **Rol İzolasyonu:** Sadece kullanıcının belirttiği kişiye (A, B veya C) ait olan dosyaları oluştur ve düzenle. Başka bir kişinin sorumluluğundaki dosyayı (ortak dosyalar hariç) asla değiştirme. Başka bir modüle ihtiyacın varsa Bölüm 2'deki **Teknik Sözleşme (Contract)** imzalarını referans al veya geçici mock (sahte) veri kullan.
2. **Adım Adım İlerleme ve Doğrulama:** Görevleri faz sırasına göre tek tek yap. Bir dosyayı yazdıktan sonra, o dosyanın altındaki **"Doğrulama Komutu"**nu çalıştırmayı teklif et. Test başarılı olmadan bir sonraki adıma geçme.
3. **Sıfır Harici Bağımlılık (Zero-Dependency / Stdlib Only):** Projede `LangChain`, `CrewAI`, `requests`, `PyYAML` gibi harici `pip` paketleri kullanmak **YASAKTIR**. Sadece Python 3.10+ standart kütüphaneleri (`json`, `urllib.request`, `re`, `ast`, `pathlib`, `hashlib`, `time`, `argparse`, `os`, `sys`) kullanılacaktır.
4. **Bağmsız Çalışabilme (`__main__` Kuralı):** Yazdığın her Python modülünün en altında mutlaka bir `if __name__ == "__main__":` bloğu bulunmalı ve bu blok modülü tek başına test edebilmelidir.
5. **Tamamen Çevrimdışı (Air-Gapped):** Kod içinde dış internete çıkan hiçbir çağrı olamaz. Tek ağ iletişimi `http://127.0.0.1:11434` (Yerel Ollama sunucusu) adresinedir.

---

## 1. ORTAK KURULUM VE KONFİGÜRASYON (İLK GÜN HERKESİN ORTAK ADIMI)

Kullanıcı hangi kişi olursa olsun, eğer proje klasöründe `config.json` yoksa önce bu dosyayı oluştur:

### Dosya: `config.json`
```json
{
  "model": "qwen2.5-coder:7b",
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
  "output_dir": "./output"
}
```

---

## 2. TEKNİK SÖZLEŞME (`contract.md` — DEĞİŞTİRİLEMEZ VERİ YAPILARI VE İMZALAR)

Tüm modüller birbirleriyle aşağıdaki standart sözlük (dict) veya `@dataclass` yapıları üzerinden konuşur.

### 2.1. `Chunk` Yapısı
```python
{
    "file": str,          # Göreli dosya yolu (örn: "src/auth.c")
    "lang": str,          # "c", "cpp", "python", "java", "php", "js", "unknown"
    "name": str,          # Fonksiyon/sınıf adı (bulunamazsa "part_1", "part_2")
    "line_start": int,    # Gerçek başlangıç satırı (1-tabanlı)
    "line_end": int,      # Gerçek bitiş satırı (1-tabanlı)
    "text": str,          # Satır numaralı kod ("12: void foo() {\n13: ...") - Yorumlar boşaltılmış!
    "context": str,       # Global değişkenler, #define makroları, struct tanımları, çağrılan imzalar
    "file_summary": str,  # Dosya özeti (opsiyonel, "" olabilir)
    "hints": list[dict],  # [{"line": int, "type": "source"|"sink"|"danger", "pattern": str, "note": str}]
    "priority": int       # 0: Source+Sink var (En yüksek), 1: Sadece Sink veya Source var, 2: İpucu yok
}
```

### 2.2. `Finding` (Bulgu) Yapısı
```python
{
    "id": str,                 # Benzersiz ID: sha1(f"{file}:{line_start}:{cwe}".encode()).hexdigest()[:8]
    "file": str,               # Dosya yolu
    "line_start": int,         # Zafiyet başlangıç satırı (evidence ile doğrulanmış)
    "line_end": int,           # Zafiyet bitiş satırı
    "cwe": str,                # Kapalı listeden CWE kodu (örn: "CWE-787")
    "vuln_class": str,         # "memory", "injection", "auth_logic", "crypto_secret", "path_file", "race", "integer"
    "vuln_type": str,          # Spesifik açıklama (örn: "Stack-based Buffer Overflow")
    "severity": str,           # "low", "medium", "high", "critical"
    "confidence": float,       # 0.0 - 1.0 arası güven puanı
    "reasoning": str,          # Saldırganın bulguyu üretmeden önceki adım adım veri akışı muhakemesi
    "description": str,        # Zafiyetin detaylı açıklaması (kaynaktan hedefe akış)
    "evidence": str,           # Koddan birebir alıntılanan zafiyetli satır (satır düzeltme için kritik!)
    "fix": str,                # Somut düzeltme önerisi
    "exploit_hint": str,       # Kısa sömürü senaryosu ("" olabilir)
    "source": str,             # "scanner", "scanner+tool", "hint_fallback"
    "tool_trace": list[dict],  # [{"tool": str, "arg": str, "result_summary": str}]
    "verified": str | None,    # "confirmed", "uncertain", "rejected" veya None
    "verifier_note": str       # Yargıç ajanın gerekçesi
}
```

### 2.3. Kapalı CWE Listesi (Enum)
* `memory`: `["CWE-119", "CWE-120", "CWE-125", "CWE-787", "CWE-416", "CWE-415", "CWE-476", "CWE-134"]`
* `injection`: `["CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-79", "CWE-502"]`
* `auth_logic`: `["CWE-287", "CWE-862", "CWE-863", "CWE-306", "CWE-639", "CWE-840"]`
* `crypto_secret`: `["CWE-798", "CWE-327", "CWE-328", "CWE-330", "CWE-295"]`
* `path_file`: `["CWE-22", "CWE-59", "CWE-434", "CWE-732"]`
* `race`: `["CWE-362", "CWE-367"]`
* `integer`: `["CWE-190", "CWE-191", "CWE-681"]`

### 2.4. Zorunlu Fonksiyon İmzaları
* `llm.py` (Kişi A): `chat_json(system: str, user: str, schema: dict, cfg: dict) -> dict`
* `pipeline.py` (Kişi A): `run(target_path: str, cfg: dict) -> dict`
* `scanner.py` (Kişi A): `scan_chunk(chunk: dict, vuln_group: dict, index: object, cfg: dict) -> list[dict]`
* `verifier.py` (Kişi A): `verify(finding: dict, chunk: dict, index: object, cfg: dict) -> dict`
* `chunker.py` (Kişi B): `chunk_path(path: str, cfg: dict, index: object = None) -> list[dict]`
* `index.py` (Kişi B): `build_index(path: str) -> CodeIndex`
* `hints.py` (Kişi B): `find_hints(chunk_text: str, lang: str) -> list[dict]`
* `tools.py` (Kişi B): `run_tool(name: str, args: dict, index: object) -> str`
* `merge.py` (Kişi B): `merge_and_rank(findings: list[dict]) -> list[dict]`
* `report.py` (Kişi B): `write_report(findings: list[dict], coverage: dict, traces: list[dict], out_dir: str) -> None`
* `main.py` (Kişi C): CLI Giriş Noktası (`python main.py <target_path>`)

---

## 👤 BÖLÜM A: KİŞİ A'NIN GÖREVLERİ (LLM, ORKESTRASYON, SALDIRGAN VE YARGIÇ)

> **AI Asistana Not:** Kullanıcı **"Ben Kişi A'yım"** dediyse sadece aşağıdaki **A-1, A-2, A-3 ve A-4** adımlarını sırasıyla uygula. Kişi B veya C'nin dosyalarına dokunma!

### Faz A-1: `llm.py` — Sıfır Bağımlılıklı Ollama İstemcisi
1. **Görev:** `urllib.request` kullanarak `cfg["ollama_url"] + "/api/chat"` adresine POST isteği atan `chat_json(system: str, user: str, schema: dict, cfg: dict) -> dict` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * İstek gövdesinde `"model": cfg["model"]`, `"messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]`, `"stream": False`, `"format": schema`, `"options": cfg["ollama_options"]` (`num_ctx: 8192` dahil) ve `"keep_alive": cfg.get("keep_alive", "30m")` bulunmalıdır.
   * `timeout=cfg.get("per_call_timeout_sec", 90)` olarak ayarlanmalıdır.
   * Dönen yanıtın `message.content` alanını `json.loads()` ile parse et. Eğer model bozuk JSON döndürürse veya timeout olursa **1 kez yeniden dene (retry)**. İkinci deneme de başarısız olursa sistemi çökertme, hatayı standart çıktıya logla ve güvenli boş bir dict (`{"reasoning": "error", "findings": [], "tool_request": None}`) döndür.
   * Ollama sunucusuna hiç ulaşılamıyorsa (`URLError`), ekrana net bir Türkçe mesaj bas: `"HATA: Yerel Ollama servisine (127.0.0.1:11434) ulaşılamıyor. Lütfen 'ollama serve' komutunu çalıştırın."`
3. **Doğrulama (`__main__`):** Basit bir JSON şeması ile Ollama'ya `"Merhaba, 2+2 kaçtır?"` sorusu gönderip yanıt süresini ve JSON çıktısını ekrana yazdıran test bloğunu ekle ve `python llm.py` ile doğrula.

### Faz A-2: `scanner.py` — Prefix-Cache Destekli ve Araç Çağıran Saldırgan Ajan
1. **Görev:** `scan_chunk(chunk: dict, vuln_group: dict, index: object, cfg: dict) -> list[dict]` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * **Prefix Caching (KV-Cache) Prompt Dizilimi:** `USER` mesajının **en başına** sabit olan bilgileri (`chunk["file"]`, `chunk["lang"]`, `chunk["context"]`, `chunk["hints"]` ve `chunk["text"]`) yerleştir. Değişen görev bilgisini (`vuln_group["name"]`, ilgili checklist ve izin verilen CWE listesi) **en sona** ekle. Böylece aynı chunk için 2. ve 3. grup sorulduğunda Ollama kodu tekrar hesaplamaz!
   * **Önce Düşün (`reasoning`) JSON Şeması:** `llm.chat_json`'a gönderilen şemada `"reasoning"` alanı `"tool_request"` ve `"findings"` alanlarından **önce** gelmelidir.
   * **Agentic Araç Döngüsü (`max_tool_steps`):** Eğer `cfg["use_tools"] == True` ise ve model yanıtında `tool_request` dolu döndüyse (`name` ve `arg`), `tools.run_tool(name, arg, index)` fonksiyonunu çağır (eğer `tools.py` henüz yoksa mock yanıt dön). Dönen sonucu prompt'a `=== TOOL RESULT ===` olarak ekleyip LLM'i tekrar çağır (en fazla `cfg["max_tool_steps"]` kez). Tüm araç çağrılarını `tool_trace` listesine kaydet.
   * **Deterministik Satır Numarası Düzeltmesi (Evidence Matching):** Modelin ürettiği her bulgu için `finding["evidence"]` satırını `chunk["text"]` içindeki satırlarda (`strip()` ederek) ara. Eşleşen satırın başındaki gerçek satır numarasını (`123: kod`) çekip `line_start` ve `line_end` değerlerini otomatik düzelt!
3. **Doğrulama (`__main__`):** Sahte bir `Chunk` (içinde `strcpy(buf, input)` olan 10 satırlık C kodu) ile `scan_chunk` fonksiyonunu çalıştır ve `Finding` nesnesinin doğru satır numarasıyla döndüğünü `python scanner.py` ile doğrula.

### Faz A-3: `verifier.py` — Yargıç (Eleştirmen) Ajan ve Geri Besleme Döngüsü
1. **Görev:** `verify(finding: dict, chunk: dict, index: object, cfg: dict) -> dict` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * **Deterministik Ön Kontrol:** İlk olarak `finding["evidence"]` metninin (boşluklar temizlenmiş halde) gerçekten `chunk["text"]` içinde geçip geçmediğini kontrol et. Eğer model kodda olmayan hayali bir satır uydurduysa LLM'e bile sormadan `finding["confidence"] *= 0.3`, `finding["verified"] = "rejected"` yap ve dön.
   * **Yargıç LLM Çağrısı:** Kuşkucu güvenlik mühendisi personasıyla (`prompts/verifier.txt` veya dahili şablon) bulguyu sorgula. Şema: `{"reasoning": str, "verdict": "confirmed"|"uncertain"|"rejected", "confidence": float, "corrected_line_start": int, "corrected_line_end": int, "missing_function": str|None, "reason": str}`.
   * **Agentic Geri Besleme (Feedback Loop):** Eğer Yargıç `"verdict": "uncertain"` dönerse VE `"missing_function"` alanı doluysa (ve `index` mevcutsa), `tools.run_tool("get_function", {"name": missing_function}, index)` ile o yardımcı fonksiyonun kodunu çek, bağlama ekle ve Yargıç'a **1 kez daha** sor! Bu etkileşimi `finding["tool_trace"]` içine ekle.
   * **Güven Kalibrasyonu (Asla Silme!):**
     * `"confirmed"` ise: `finding["confidence"] = max(finding["confidence"], 0.85)`
     * `"uncertain"` ise: `finding["confidence"]` olduğu gibi kalır.
     * `"rejected"` ise: `finding["confidence"] = round(finding["confidence"] * 0.4, 3)` (Bulgu listeden SİLİNMEZ!).
3. **Doğrulama (`__main__`):** Bir gerçek bulgu ve bir yanlış alarm (sanitize edilmiş girdi) içeren 2 test bulgusunu `verify()` fonksiyonuna sokup güven puanlarının doğru değiştiğini `python verifier.py` ile doğrula.

### Faz A-4: `pipeline.py` — Otomatik Hız Kalibrasyonu ve Breadth-First Orkestratör
1. **Görev:** `run(target_path: str, cfg: dict) -> dict` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * Kişi B'nin modüllerini (`index.build_index`, `chunker.chunk_path`, `merge.merge_and_rank`, `report.write_report`) import et. Eğer Kişi B henüz bitirmediyse `try/except ImportError` ile basit bir yedek (fallback) parçalayıcı kullan ki pipeline her zaman çalışsın.
   * **Otomatik Mod Seçimi (1. Dakika Kalibrasyonu):** İlk 2 LLM çağrısının ortalama süresini (`avg_sec`) ölç.
     * `avg_sec < 4`: Derin Mod (3 grup + tam araç + yargıç)
     * `4 <= avg_sec <= 12`: Dengeli Grup Modu (Varsayılan)
     * `12 < avg_sec <= 25`: Öncelik Odaklı Hızlı Mod (Priority 0 ve 1 olanlar 3 grupla, Priority 2 olanlar tek birleşik prompt ile)
     * `avg_sec > 25`: Acil Durum (`fast`) Modu (Tüm parçalar tek birleşik prompt ile taranır).
   * **Breadth-First (Genişlik Öncelikli) Tarama Sırası:** Chunk'ları `priority` (0, 1, 2) sırasına diz. Bir chunk'ta tüm grupları bitirmek yerine; **önce tüm Chunk'ları Grup 1 (`mem_int`) ile tara**, sonra tüm Chunk'ları Grup 2 (`inj_path`) ile, sonra Grup 3 ile tara. Her adımda `total_budget_sec` (1800 sn) kontrolü yap. Süre dolarsa taramayı kibarca durdur ve o ana kadar bulunanları raporla!
   * **Top-K Yargıç Filtresi:** Her chunk taramasından sonra sadece `confidence >= cfg["verify_min_confidence"]` olan en yüksek puanlı `verify_top_k_per_chunk` (3) bulguyu `verifier.verify()` fonksiyonuna gönder.
   * Tüm ajan kararlarını ve araç çağrılarını `output/agent_trace.jsonl` dosyasına, tarama kapsamını ise `coverage` sözlüğüne kaydet.
3. **Doğrulama (`__main__`):** `python pipeline.py <ornek_dosya>` çalıştırıldığında tüm akışın uçtan uca hatasız tamamlandığını doğrula.

---

## 👤 BÖLÜM B: KİŞİ B'NİN GÖREVLERİ (OKUYUCU, İNDEKS, İPUÇLARI, ARAÇLAR VE RAPOR)

> **AI Asistana Not:** Kullanıcı **"Ben Kişi B'yim"** dediyse sadece aşağıdaki **B-1, B-2, B-3, B-4 ve B-5** adımlarını sırasıyla uygula. Kişi A veya C'nin dosyalarına dokunma!

### Faz B-1: `hints.py` — Source ve Sink Kalıp Yakalayıcı
1. **Görev:** `find_hints(chunk_text: str, lang: str) -> list[dict]` ve `calculate_priority(hints: list[dict]) -> int` fonksiyonlarını yaz.
2. **Kritik Detaylar:**
   * C/C++, Python, Java, PHP ve JS dilleri için hem **Source** (kullanıcı girdisi: `argv`, `getenv`, `gets`, `fgets`, `scanf`, `recv`, `fread`, `input`, `request.args`, `$_GET`, `$_POST`, `req.body`, `req.query`, `ServletRequest.getParameter`) hem de **Sink** (tehlikeli işlem: `strcpy`, `strcat`, `sprintf`, `memcpy`, `malloc`, `free`, `system`, `popen`, `eval`, `exec`, `pickle.loads`, `yaml.load`, `shell=True`, `innerHTML`, `unserialize`, SQL string birleştirme, hardcoded `password/secret/api_key`) regex kalıplarını tanımla.
   * `chunk_text` içindeki her satır zaten `"123: kod..."` formatındadır. Satır başındaki numarayı parse et ve eşleşen kalıplar için `{"line": 123, "type": "source"|"sink"|"danger", "pattern": "strcpy", "note": "Unbounded memory copy"}` üret.
   * **Öncelik Hesabı:** Parçada hem `source` hem `sink` varsa `priority = 0` (En Yüksek), sadece biri veya `danger` varsa `priority = 1`, hiç ipucu yoksa `priority = 2` döndür.
3. **Doğrulama (`__main__`):** İçinde `fgets` ve `strcpy` geçen örnek bir metinle `python hints.py` çalıştırıp Priority 0 döndüğünü doğrula.

### Faz B-2: `index.py` ve `tools.py` — Statik Kod İndeksi ve Agentic Araçlar
1. **Görev:** `index.py` içinde `CodeIndex` sınıfını ve `build_index(path: str) -> CodeIndex` fonksiyonunu; `tools.py` içinde ise `run_tool(name: str, args: dict, index: CodeIndex) -> str` fonksiyonunu yaz.
2. **Kritik Detaylar (`index.py`):**
   * Verilen dosya veya klasördeki tüm kaynak dosyaları tarayarak şunları belleğe kaydet:
     * `functions`: `{func_name: {"file": str, "line_start": int, "line_end": int, "signature": str, "body_numbered": str, "calls": list[str]}}`
     * `macros_and_structs`: C/C++ `#define` sabitleri, `struct` ve `typedef` tanımları.
   * `CodeIndex` şu metotları sunmalıdır:
     * `get_function(name: str) -> str`: Fonksiyonun satır numaralı gövdesini döndürür (bulunamazsa `"Function not found"`).
     * `find_callers(name: str) -> list[str]`: Bu fonksiyonu çağıran fonksiyonların adını, dosyasını ve satırını döndürür.
     * `grep(pattern: str, max_results: int = 20) -> list[str]`: Tüm kod tabanında regex araması yapıp `"dosya:satır: kod"` listesi döndürür.
     * `build_chunk_context(func_name: str, chunk_raw_text: str) -> str`: Bu fonksiyonda geçen `#define` makrolarını, `struct` tanımlarını, fonksiyonun çağırdığı diğer fonksiyonların imzalarını (`signature`) ve bu fonksiyonu çağıranları birleştirip kısa bir özet metin olarak döndürür.
3. **Kritik Detaylar (`tools.py`):**
   * Saldırgan veya Yargıç ajanın istediği `get_function`, `find_callers` ve `grep` çağrılarını `index` üzerinden güvenli şekilde çalıştırıp sonucu string olarak döndürür.
4. **Doğrulama (`__main__`):** `python index.py <dosya_veya_klasor>` ve `python tools.py` çalıştırıldığında fonksiyonların, makroların ve çağıranların doğru listelendiğini doğrula.

### Faz B-3: `chunker.py` — String-Korumalı Yorum Boşaltma ve Fonksiyon Bölücü
1. **Görev:** `chunk_path(path: str, cfg: dict, index: object = None) -> list[dict]` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * **Asla Satır Kaydırma!** Yorumları (`//...`, `/*...*/`, `#...`) silmek yerine, yorum karakterlerini boşlukla değiştir (satır sonu `\n` karakterlerini koru).
   * **String Koruması:** Çift tırnak `"..."` veya tek tırnak `'...'` içindeki `//` veya `/*` ifadelerini (örneğin `"http://example.com"`) **kesinlikle yorum sanıp silme!** Bunun için karakter/durum tabanlı (state-machine) veya string+yorum birleşik regex tokenizer kullan.
   * **Satır Numaralama:** Her satırın başına gerçek 1-tabanlı satır numarasını `"123: "` biçiminde ekle.
   * **Fonksiyon Bazlı ve Örtüşmeli (Overlap) Bölme:** Kodu fonksiyon sınırlarından böl. Eğer bir fonksiyon `cfg["chunk_max_lines"]` (110) satırdan uzunsa, `cfg["chunk_overlap_lines"]` (20) satır örtüşecek şekilde `part_1`, `part_2` olarak böl.
   * Her Chunk için `hints.find_hints()` ile ipuçlarını ve önceliği hesapla; `index` verilmişse `index.build_chunk_context()` ile `context` alanını doldur. Son olarak listeyi `priority` (0 -> 1 -> 2) sırasına göre sıralayarak döndür.
3. **Doğrulama (`__main__`):** İçinde `"http://test.com"` string'i, çok satırlı `/* ... */` yorumu ve 250 satırlık fonksiyon bulunan bir dosyada `python chunker.py` çalıştırarak satır numaralarının 1 satır bile kaymadığını doğrula.

### Faz B-4: `merge.py` — CWE Ailesi Bazlı Tekilleştirme ve Sıralama
1. **Görev:** `merge_and_rank(findings: list[dict]) -> list[dict]` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * Aynı `file` içinde, satır aralıkları kesişen veya birbirine `±3` satır yakın olan VE aynı `vuln_class` (veya aynı CWE) değerine sahip bulguları tek bir bulguda birleştir.
   * Birleştirirken en yüksek `confidence` puanını, en yüksek `severity` değerini ve en detaylı `description`/`reasoning` metnini koru. Biri `"confirmed"` ise birleşen bulguyu `"confirmed"` yap.
   * Sonuç listesini önce `verified == "confirmed"` olmasına, sonra `confidence` puanına (büyükten küçüğe), sonra `severity` (`critical` > `high` > `medium` > `low`) derecesine göre sırala.
3. **Doğrulama (`__main__`):** Birbiriyle örtüşen 4 sahte bulguyu `python merge.py` ile birleştirip 1 tekil bulguya düştüğünü doğrula.

### Faz B-5: `report.py` — Top-10 Vitrinli Rapor ve Kapsam Üretici
1. **Görev:** `write_report(findings: list[dict], coverage: dict, traces: list[dict], out_dir: str) -> None` fonksiyonunu yaz.
2. **Kritik Detaylar:**
   * `out_dir` klasörünü oluştur ve şu 4 dosyayı yaz:
     1. `rapor.json`: Tüm tekilleştirilmiş bulguların makine okunur tam JSON çıktısı.
     2. `coverage.json`: Taranan parça sayısı, kullanılan mod, geçen süre ve parça bazlı kapsam günlüğü.
     3. `agent_trace.jsonl`: Agentic araç çağrıları ve Yargıç-Saldırgan geri besleme kayıtları.
     4. `rapor.md`: İnsan (ve Jüri/Hoca) okunur Markdown raporu. **Çok Önemli:** Hiçbir bulgu silinmediği için `rapor.md` dosyasının en başında **"🔥 En Olası 10 Kritik Bulgu (Top-10 Özet Tablosu)"** ve bu ilk 10 bulgunun detaylı kartları (Dosya, Satır, CWE, Güven, Kanıt, Açıklama, Düzeltme Önerisi, Araç İzi) yer almalıdır. Güven puanı `< 0.40` veya `rejected` olan bulgular raporun en altındaki **"Düşük Güvenli / İkincil Bulgular"** tablosunda toplanmalıdır.
3. **Doğrulama (`__main__`):** Örnek bulgularla `python report.py` çalıştırıp `output/rapor.md` ve `output/rapor.json` dosyalarının eksiksiz oluştuğunu doğrula.

---

## 👤 BÖLÜM C: KİŞİ C'NİN GÖREVLERİ (PROMPTLAR, CLI, BENCHMARK, VERİ VE PAKETLEME)

> **AI Asistana Not:** Kullanıcı **"Ben Kişi C'yim"** dediyse sadece aşağıdaki **C-1, C-2, C-3 ve C-4** adımlarını sırasıyla uygula. Kişi A veya B'nin dosyalarına dokunma!

### Faz C-1: `prompts/` ve `cwe_enum.json` — Grup Promptları ve Kapalı CWE Şablonları
1. **Görev:** `prompts/` klasörü altında Saldırgan ve Yargıç ajanların kullanacağı optimize edilmiş İngilizce prompt şablonlarını ve kapalı CWE listesini oluştur:
   * `prompts/cwe_enum.json`: Bölüm 2.3'teki kapalı CWE eşlemeleri ve her grup için izin verilen CWE listesi.
   * `prompts/group_mem_int.txt`: `memory` + `integer` grubu için kontrol listesi (Buffer overflow, off-by-one, use-after-free, double free, format string, integer overflow/underflow in allocation size, signed/unsigned mismatch).
   * `prompts/group_inj_path.txt`: `injection` + `path_file` grubu için kontrol listesi (SQLi, Command injection, Code eval, Deserialization, XSS, Path traversal `../`, symlink following, arbitrary file write).
   * `prompts/group_logic_crypto_race.txt`: `auth_logic` + `crypto_secret` + `race` grubu için kontrol listesi (Missing auth check, broken access control / IDOR, logic bypass, hardcoded secrets/keys, weak hashes MD5/SHA1, TOCTOU, unlocked shared state).
   * `prompts/fast_omni.txt`: Acil durum (`--fast`) modu için tüm kritik sınıfları tek geçişte tarayan kompakt kontrol listesi.
   * `prompts/verifier.txt`: Kuşkucu güvenlik mühendisi Yargıç prompt şablonu.
2. **Doğrulama:** Tüm prompt dosyalarının varlığını ve JSON dosyasının geçerliliğini Python ile kontrol et.

### Faz C-2: `main.py` — Offline Kilitli CLI ve Canlı İlerleme Ekranı
1. **Görev:** Komut satırı giriş noktası olan `main.py` dosyasını yaz.
2. **Kritik Detaylar:**
   * **Offline Ortam Kilidi:** Dosyanın en üstünde (diğer importlardan bile önce) şu ortam değişkenlerini zorunlu olarak ayarla:
     ```python
     import os
     os.environ["HF_HUB_OFFLINE"] = "1"
     os.environ["TRANSFORMERS_OFFLINE"] = "1"
     os.environ["OLLAMA_NOPRUNE"] = "1"
     ```
   * `argparse` ile şu argümanları destekle: `target` (dosya veya klasör yolu), `--config` (varsayılan `config.json`), `--out` (çıktı klasörü), `--fast` (`scan_mode = "fast"` yapar), `--no-tools` (`use_tools = False`), `--no-verify` (`verify = False`), `--model` (config'deki modeli ezer).
   * Başlangıçta hedef yolun varlığını ve Ollama servisinin (`http://127.0.0.1:11434/api/tags`) ayakta olup olmadığını kontrol et.
   * `pipeline.run(target, cfg)` fonksiyonunu çağır. Çalışma bittiğinde ekrana taranan parça sayısını, geçen süreyi, bulunan toplam zafiyet sayısını ve **En Yüksek Güvenli İlk 5 Bulgunun** özet tablosunu (Dosya, Satır, CWE, Önem, Güven) şık bir terminal çıktısıyla bas.
3. **Doğrulama:** `python main.py --help` ve örnek bir dosya üzerinde `python main.py tests_own/sample.c --fast` komutunu çalıştırarak doğrula.

### Faz C-3: `tests_own/` ve `benchmark.py` — Sıfır Gün Test Senaryoları ve Ablation Ölçümü
1. **Görev:** Sistemin sıfır gün (zero-day) yakalama başarısını ve yanlış alarm (Precision) oranını ölçen `benchmark.py` betiğini ve `tests_own/` altındaki başlangıç test setini oluştur.
2. **Kritik Detaylar (`tests_own/`):**
   * `tests_own/ground_truth.json` dosyası oluştur: Her test dosyası için beklenen `file`, `line_start`, `line_end`, `cwe`, `vuln_class` ve `is_vulnerable` (`true` veya negatif örnekler için `false`) bilgilerini tutar.
   * En az 6 adet gerçekçi test dosyası üret:
     1. `vuln_cross_func.c`: Girdinin bir fonksiyondan alınıp yardımcı fonksiyonda `memcpy` boyut taşmasına (Integer Overflow -> Buffer Overflow) yol açtığı çok fonksiyonlu açık (Araç çağırmayı test eder!).
     2. `vuln_auth_logic.py`: Yetki kontrolünde mantıksal atlama (Business logic / Auth bypass) içeren Python kodu.
     3. `vuln_cmd_path.php`: Girdinin kısmen temizlenip yine de komut/dosya enjeksiyonuna yol açtığı PHP kodu.
     4. `safe_sanitized.c`: İçinde `strcpy` ve `malloc` geçen ama sınır kontrolleri (`if (len >= sizeof(buf)) return -1;`) tam yapılmış **Negatif (Güvenli) Örnek** (Yargıç ajanın yanlış alarmı düşürmesini test eder!).
     5. `safe_parameterized.py`: Parametreli SQL sorgusu kullanan **Negatif (Güvenli) Örnek**.
     6. `edge_tricky_comments.c`: İçinde `"http://..."` stringleri ve karmaşık `/* ... */` yorumları barındıran satır kayması testi.
3. **Kritik Detaylar (`benchmark.py`):**
   * `ground_truth.json` içindeki dosyaları tarar. Eşleşme kuralı: Aynı dosya + satır aralığı kesişimi (`±5` satır tolerans) + aynı `vuln_class` (veya CWE).
   * `True Positive (TP)`, `False Positive (FP)`, `False Negative (FN)`, `Recall`, `Precision`, `F1 Score` ve `Ortalama Süre` hesaplar.
   * `--ablation` bayrağı verildiğinde sistemi 4 farklı konfigürasyonda (1: Fast Tek Prompt, 2: Grup Bazlı Araçsız/Yargıçsız, 3: Grup + Yargıç, 4: Tam Agentic Mod [Grup + Araçlar + Yargıç]) çalıştırıp sunum için **Ablation Karşılaştırma Tablosu** (`results/ablation_report.md`) üretir.
4. **Doğrulama:** `python benchmark.py` komutunu çalıştırıp metriklerin hesaplandığını doğrula.

### Faz C-4: `setup/` ve `README.md` — Offline Kurulum Paketi ve Dokümantasyon
1. **Görev:** İnternetsiz ortamda tek komutla doğrulama yapan `setup/check_offline_env.py` betiğini ve kapsamlı `README.md` dosyasını oluştur.
2. **Kritik Detaylar (`setup/check_offline_env.py`):**
   * Python sürümünü (`>=3.10`), proje kodunda `127.0.0.1:11434` dışında hiçbir `http://` veya `https://` ağ çağrısı olmadığını (statik tarama ile), Ollama servisinin çalıştığını ve `qwen2.5-coder:7b` modelinin yerel olarak yüklü olduğunu denetleyip `"✅ SİSTEM %100 OFFLINE ÇALIŞMAYA HAZIR"` raporu veren bir denetim betiği yaz.
3. **Doğrulama:** `python setup/check_offline_env.py` komutunu çalıştırarak tüm kontrollerin yeşil geçtiğini doğrula.