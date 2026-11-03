# Teknik Sözleşme

Bu dosya, ZeroDayAgent modülleri arasındaki değiştirilemez veri yapıları ve fonksiyon imzalarını tanımlar. Ortak modüllerdeki uyumsuzluklar burada tanımlanan sözleşmeyi bozmamalıdır.

## 2.1. `Chunk` Yapısı

```python
{
    "file": str,          # Göreli dosya yolu (örn: "src/auth.c")
    "lang": str,          # "c", "cpp", "python", "java", "php", "js", "unknown"
    "name": str,          # Fonksiyon/sınıf adı; bulunamazsa "part_1", "part_2"
    "line_start": int,    # Gerçek başlangıç satırı (1-tabanlı)
    "line_end": int,      # Gerçek bitiş satırı (1-tabanlı)
    "text": str,          # Satır numaralı kod; yorumlar satır numarasını koruyacak şekilde boşaltılmıştır
    "context": str,       # Global değişkenler, #define, struct ve çağrılan fonksiyon imzaları
    "file_summary": str,  # Dosya özeti; opsiyonel, varsayılan ""
    "hints": list[dict],  # [{"line": int, "type": "source"|"sink"|"danger", "pattern": str, "note": str}]
    "priority": int       # 0 kaynak+sink, 1 kaynak veya sink, 2 ipucu yok
}
```

## 2.2. `Finding` Yapısı

```python
{
    "id": str,                 # sha1(f"{file}:{line_start}:{cwe}".encode()).hexdigest()[:8]
    "file": str,
    "line_start": int,
    "line_end": int,
    "cwe": str,                # Kapalı CWE listesinden değer
    "vuln_class": str,         # memory, injection, auth_logic, crypto_secret, path_file, race veya integer
    "vuln_type": str,
    "severity": str,           # low, medium, high, critical
    "confidence": float,       # 0.0 ile 1.0 arasında
    "reasoning": str,          # Kaynaktan hedefe adım adım veri akışı muhakemesi
    "description": str,
    "evidence": str,           # Koddan birebir alıntılanan satır veya satırlar
    "fix": str,
    "exploit_hint": str,       # Kısa sömürü senaryosu; opsiyonel
    "source": str,             # scanner, scanner+tool veya hint_fallback
    "tool_trace": list[dict],  # [{"tool": str, "arg": str, "result_summary": str}]
    "verified": str | None,    # confirmed, uncertain, rejected veya None
    "verifier_note": str
}
```

Yeni `Finding` nesnesi oluşturulurken `exploit_hint`, `tool_trace`, `verified` ve `verifier_note` alanları uygun varsayılanlarla doldurulur; `verified` varsayılanı `None`, `tool_trace` varsayılanı `[]` ve metin alanları varsayılan olarak `""` olmalıdır.

## 2.3. Kapalı CWE Listesi

* `memory`: `["CWE-119", "CWE-120", "CWE-125", "CWE-787", "CWE-416", "CWE-415", "CWE-476", "CWE-134","CWE-789"]`
* `injection`: `["CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-79", "CWE-502"]`
* `auth_logic`: `["CWE-287", "CWE-862", "CWE-863", "CWE-306", "CWE-639", "CWE-840"]`
* `crypto_secret`: `["CWE-798", "CWE-327", "CWE-328", "CWE-330", "CWE-295"]`
* `path_file`: `["CWE-22", "CWE-59", "CWE-434", "CWE-732"]`
* `race`: `["CWE-362", "CWE-367"]`
* `integer`: `["CWE-190", "CWE-191", "CWE-681"]`

## 2.4. Ortak Fonksiyon İmzaları

* `llm.py`: `chat_json(system: str, user: str, schema: dict, cfg: dict) -> dict`
* `pipeline.py`: `run(target_path: str, cfg: dict) -> dict`
* `scanner.py`: `scan_chunk(chunk: dict, vuln_group: dict, index: object, cfg: dict) -> list[dict]`
* `verifier.py`: `verify(finding: dict, chunk: dict, index: object, cfg: dict) -> dict`
* `chunker.py`: `chunk_path(path: str, cfg: dict, index: object = None) -> list[dict]`
* `index.py`: `build_index(path: str) -> CodeIndex`
* `hints.py`: `find_hints(chunk_text: str, lang: str) -> list[dict]`
* `tools.py`: `run_tool(name: str, args: dict, index: object) -> str`
* `merge.py`: `merge_and_rank(findings: list[dict]) -> list[dict]`
* `report.py`: `write_report(findings: list[dict], coverage: dict, traces: list[dict], out_dir: str) -> None`

## 2.5. Ortak Davranış Kuralları

* Modüller arası JSON benzeri veriler Python `dict` ve `list` yapılarını kullanır.
* `Finding` nesneleri, güven puanını düşüren doğrulama kararlarında bile listeden silinmez.
* Evidence satırı parça metninde bulunursa gerçek satır numarası deterministik olarak düzeltilmelidir.
* LLM hataları güvenli boş bir sonuçla ele alınır; örnek hata gövdesi `{"reasoning": "error", "findings": [], "tool_request": None}` şeklindedir.
* Harici Python paketi kullanılmaz; ağ erişimi yalnızca yerel Ollama adresi olan `127.0.0.1:11434` ile sınırlıdır.
