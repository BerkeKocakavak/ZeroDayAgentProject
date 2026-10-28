# 🛡️ Yerel Agentic Zafiyet Tespit Sistemi (v2.0)

![Network](https://img.shields.io/badge/A%C4%9F_Ba%C4%9Flant%C4%B1s%C4%B1-%25100_%C3%87evrimd%C4%B1%C5%9F%C4%B1_(Air--Gapped)-critical)
![Dependencies](https://img.shields.io/badge/Ba%C4%9F%C4%B1ml%C4%B1l%C4%B1k-S%C4%B1f%C4%B1r_Harici_Paket_(Python_Stdlib)-brightgreen)
![Core LLM](https://img.shields.io/badge/Model-Qwen2.5--Coder_7B%2F14B_%7C_Llama--3.1-blue)
![Engine](https://img.shields.io/badge/%C3%87%C4%B1kar%C4%B1m_Motoru-Ollama_(localhost%3A11434)-orange)

Bu proje, kaynak kodlar içerisindeki önceden bilinmeyen (**sıfır gün / zero-day**) ve mantıksal güvenlik zafiyetlerini **tamamen internetsiz (air-gapped)** yerel bir makinede analiz ederek; zafiyetin CWE türünü, tam satır aralığını, sömürü mekanizmasını, önem derecesini ve düzeltme önerisini otonom ajan mimarisiyle raporlamak amacıyla geliştirilmiştir.

Sistem, `%100 Kod Kapsamı Garantisi` (Breadth-First tarama ile hiçbir kod parçasının atlanmaması) ve `Çok Katmanlı Kanıt Doğrulaması` ilkeleriyle tasarlanmıştır.

---

## ✨ Temel Tasarım İlkeleri ve Özellikler

* **%100 Çevrimdışı (Air-Gapped) Çalışma:** Çalışma anında dış ağa çıkan tek bir soket veya telemetri çağrısı yoktur. `HF_HUB_OFFLINE=1` ve `TRANSFORMERS_OFFLINE=1` ortam kilitleriyle yalnızca `127.0.0.1:11434` (Ollama) üzerinden yerel çıkarım yapar.
* **Sıfır Harici Bağımlılık (Pure Python Stdlib):** LangGraph, CrewAI, PyYAML veya `requests` gibi harici `pip` paketleri kullanılmaz. Tüm sistem Python 3.10+ standart kütüphanesiyle (`json`, `urllib.request`, `re`, `ast`, `pathlib`, `concurrent`) çalışır; işletim sistemi ve kurulum uyumsuzluğu riski sıfırdır.
* **4 Ajanlı Otonom Akış ve Geri Besleme Döngüsü:** Okuyucu, Saldırgan, Yargıç ve Raporlayıcı ajanlar iş birliği yapar. Saldırgan ajan ihtiyaç duyduğunda otonom araç (`get_function`, `find_callers`, `grep`) çağırır; Yargıç ajan kararsız (`uncertain`) kaldığında Saldırgan'ı eksik fonksiyonu incelemesi için yeniden göreve çağırır.
* **Prefix Caching (KV-Cache) ve 3'lü Grup Taraması:** Sabit kod ve statik bağlam promptun en üstünde tutularak Ollama KV-Cache mekanizması tetiklenir. Zafiyet sınıfları ilişkili 3 grupta (`mem_int`, `inj_path`, `logic_crypto_race`) taranarak çağrı maliyeti %57 azaltılır.
* **Kanıt (Evidence) Tabanlı Satır Garantisi:** Yorum satırları silinmez, satır numaralarını korumak için içi boşaltılır. Modelin alıntıladığı `evidence` satırı kod içinde deterministik olarak aranarak olası satır kaymaları otomatik düzeltilir.

---

## 🏗️ Sistem Mimarisi ve Agentic Akış

```text
python main.py <hedef_klasor_veya_dosya> [--config config.json] [--fast]
       │
       ▼
[0. KALİBRASYON & ÖN İNDEKSLEME] (pipeline.py + index.py)
   ├─ İlk 2 çağrı ile donanım hızını ölç -> Otomatik Mod Seçimi (Derin / Grup / Hızlı / Acil)
   └─ Tüm projeyi tarayıp AST/Regex tabanlı CodeIndex oluştur (Fonksiyonlar, #define, struct, Call Graph)
       │
       ▼
[1. OKUYUCU AJAN] (chunker.py + hints.py + index.py)
   ├─ Dil tespiti -> Fonksiyon bazlı bölme (string-korumalı yorum boşaltma, 1-tabanlı satır koruma)
   ├─ Statik Bağlam Enjeksiyonu: Çağıran/çağrılan imzaları + kullanılan struct/#define tanımlarını ekle
   └─ Source (argv, recv, input) ve Sink (strcpy, system, eval) ipuçlarını işaretle -> Priority (0, 1, 2) ata
       │
       ▼
[2. SALDIRGAN AJAN] (scanner.py + tools.py + prompts/)
   ├─ Breadth-First Döngüsü: Önce en yüksek öncelikli zafiyet grupları tüm Chunk'lar üzerinde çalıştırılır
   ├─ Prefix-Cache Prompt: [Sabit Kod + Bağlam] (Üstte) + [Zafiyet Sınıfı Checklist] (Altta)
   ├─ Otonom Araç Çağırma (max_tool_steps=3): get_function(name) | find_callers(name) | grep(pattern)
   └─ Zorunlu JSON Şeması: Önce adım adım 'reasoning' (veri akışı izi), ardından 'findings' ve 'evidence' kontrolü
       │
       ▼
[3. YARGIÇ AJAN] (verifier.py — Kuşkucu Güvenlik Mühendisi Personası)
   ├─ Filtre: Güven puanı >= 0.35 olan ve parça başına Top-3 bulgu incelenir
   ├─ Deterministik Ön Kontrol: Alıntılanan 'evidence' gerçekten o satırda var mı?
   ├─ Karar: 'confirmed' (güven >= 0.85), 'rejected' (güven * 0.4, silinmez) veya 'uncertain'
   └─ AGENTIC GERİ BESLEME: Karar 'uncertain' ise eksik yardımcı fonksiyonu çekip Saldırgan'a 1 ek tur yaptırır!
       │
       ▼
[4. RAPORLAYICI AJAN] (merge.py + report.py)
   ├─ Aynı dosya + örtüşen satır (±3) + aynı vuln_class/CWE ailesindeki tekrarları tekilleştir
   └─ Çıktılar: rapor.json, rapor.md (En Olası Top-10 Vitrini + Tüm Bulgular), coverage.json, agent_trace.jsonl
```

---

## ⚡ Otomatik Hız Kalibrasyonu ve Zaman Bütçesi Yönetimi

Sistem çalışma anında ilk 2 LLM çağrısının süresini ölçer ve 30 dakikalık (1800 sn) toplam bütçeye sığmak için otomatik vites değiştirir:

| Ölçülen Çağrı Süresi | Tahmini Donanım | Seçilen Otomatik Mod | Çalışma Prensibi ve Kapsam Garantisi |
| :--- | :--- | :--- | :--- |
| **< 4 saniye** | Güçlü Harici GPU | **Derin Mod (Tam Analiz)** | 3 Zafiyet Grubu × Tüm Parçalar + Araç Çağırma (3 adım) + Yargıç Doğrulaması. |
| **4 – 12 saniye** | Orta GPU / Apple M | **Dengeli Grup Modu** | Breadth-First 3 Zafiyet Grubu. Priority 0/1 tam araç ve Yargıç; Priority 2 hızlı geçiş. |
| **12 – 25 saniye** | Giriş GPU / Hızlı CPU | **Öncelik Odaklı Hızlı Mod** | Priority 0/1 parçalar 3 grupla; Priority 2 parçalar tek birleşik prompt ile taranır. |
| **> 25 saniye** | Sadece CPU | **Acil Durum (Fast) Modu** | Tüm parçalar Priority sırasıyla tek birleşik prompt ile taranır; hiçbir parça atlanmaz. |

---

## 📂 Proje Klasör Yapısı

```text
project/
├── main.py              # CLI giriş noktası, ortam kilidi (HF_HUB_OFFLINE=1)
├── config.json          # Model, zaman bütçesi ve Ollama num_ctx=8192 ayarları
├── contract.md          # Veri yapıları ve modül imzaları teknik sözleşmesi
├── llm.py               # urllib.request ile Ollama API istemcisi, JSON şema zorlama
├── pipeline.py          # Hız kalibrasyonu, Breadth-First tarama döngüsü, zaman bütçesi
├── scanner.py           # Saldırgan ajan, Prefix-Cache prompt birleştirme, araç döngüsü
├── verifier.py          # Yargıç ajan, kanıt (evidence) kontrolü, Saldırgan geri beslemesi
├── chunker.py           # Fonksiyon bölme, string-korumalı yorum boşaltma, satır numaralama
├── index.py             # Fonksiyon haritası, #define/struct çıkarımı, Call Graph, grep
├── hints.py             # Source ve Sink regex kalıpları, öncelik (priority) hesaplama
├── tools.py             # get_function, find_callers, grep araçlarının çalıştırılması
├── merge.py             # CWE ailesi / vuln_class bazlı tekilleştirme ve sıralama
├── report.py            # rapor.json, rapor.md (Top-10 + Tam Liste), coverage.json, trace
├── prompts/             # grup_*.txt, sinif_*.txt, verifier.txt, cwe_enum.json
├── benchmark.py         # Etiketli veri üzerinde Recall, Precision, F1 ve Ablation ölçümü
├── data/                # Juliet/SARD, CVEfixes (açıklı + düzeltilmiş negatif örnekler)
├── tests_own/           # Ekibin yazdığı çok fonksiyonlu/mantık hatalı sıfır gün testleri
└── setup/               # Offline kurulum rehberi, model yedekleme ve test betikleri
```

---

## 🚀 Kurulum ve Kullanım (100% Offline)

### 1. Ön Hazırlık (Yerel Ollama Servisi)
Yerel makinede Ollama servisinin çalıştığından ve modelin yüklü olduğundan emin olun:
```bash
ollama list
# Çıktıda qwen2.5-coder:7b (veya 14b / llama3.1:8b) görünmelidir.
```

### 2. Tarama Çalıştırma
Harici hiçbir `pip` kurulumuna gerek yoktur. Doğrudan Python 3.10+ ile çalıştırılır:
```bash
# Standart otomatik kalibrasyonlu tarama
python main.py ./tests_own/ornek_proje

# Özel konfigürasyon ve çıktı klasörü ile çalıştırma
python main.py ./hedef_kod --config config.json --out ./output

# Hızlı mod veya Ablation test bayrakları
python main.py ./hedef_kod --fast
python main.py ./hedef_kod --no-tools --no-verify
```

### 3. Üretilen Çıktılar (`./output/`)
* `rapor.md`: En Olası 10 Kritik Bulgu (Top-10) özet tablosu ve detaylı zafiyet/düzeltme açıklamaları.
* `rapor.json`: Otomatik değerlendirme için makine okunur tam bulgu listesi.
* `coverage.json`: Taranan tüm kod parçalarının (chunk) kapsam ve süre kanıtı.
* `agent_trace.jsonl`: Saldırgan ve Yargıç ajanların araç çağırma ve geri besleme karar izleri.

---

## 📜 Açık Kaynak ve Lisans Beyanı (Ticari Ürün Yasağı Kanıtı)

Bu projede hiçbir ticari ürün, kapalı kaynak SAST aracı (Semgrep, Snyk vb.) veya dış API (OpenAI vb.) **kullanılmamıştır**:
* **Çekirdek Dil Modeli:** `Qwen2.5-Coder` — **Apache License 2.0** (Tamamen açık kaynak).
* **Yerel Çıkarım Motoru:** `Ollama` — **MIT License** (Tamamen açık kaynak).
* **Sistem Kod Tabanı:** Yalnızca Python Standart Kütüphanesi (`stdlib`) kullanılarak geliştirilmiştir.
