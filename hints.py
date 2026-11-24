#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Faz B-1: hints.py — Source, Sink ve Danger Kalıp Yakalayıcı (v2).
Sıfır harici bağımlılık (stdlib only) ilkesine uygun olarak sadece 're', 'json' ve 'typing' kullanır.

Sözleşme (contract.md):
    find_hints(chunk_text: str, lang: str) -> list[dict]
    calculate_priority(hints: list[dict]) -> int
"""

import json
import re
import sys
from typing import NamedTuple

# ---------------------------------------------------------------------------
# 0. SABİTLER
# ---------------------------------------------------------------------------
VALID_LANGS = frozenset({"c", "cpp", "python", "java", "php", "js", "unknown"})

# Chunker'dan farklı bir dil adı gelirse sözleşmedeki değerlere çevirmek için
LANG_ALIASES = {
    "c++": "cpp", "cc": "cpp", "cxx": "cpp", "h": "c", "hpp": "cpp",
    "py": "python", "python3": "python",
    "javascript": "js", "node": "js", "nodejs": "js", "ts": "js", "typescript": "js",
}

# Minified JS gibi çok uzun satırlarda regex'in takılmasını önlemek için üst sınır
MAX_LINE_LEN = 4000

# Dil kümeleri (okunabilirlik için)
C_FAM = {"c", "cpp"}
PY = {"python"}
PHP = {"php"}
JS = {"js"}
JAVA = {"java"}
ALL = {"c", "cpp", "python", "java", "php", "js"}


# ---------------------------------------------------------------------------
# 1. SATIR NUMARASI AYRIŞTIRMA REGEX'İ
# ---------------------------------------------------------------------------
# chunk_text içindeki her satır "123: void foo() {" formatında gelir.
LINE_PREFIX_RE = re.compile(r"^\s*(\d+)\s*:\s?(.*)$")


# ---------------------------------------------------------------------------
# 2. SQL KALIPLARI İÇİN ORTAK PARÇA
# ---------------------------------------------------------------------------
# Sadece SELECT..FROM, INSERT INTO, UPDATE..SET, DELETE FROM yapısı SQL sayılır
# (böyle yapınca "Select an option" gibi düz yazılar yanlış alarm vermez).
# \1 = ilgili kalıbın BAŞINDAKİ tırnak grubu (aynı tırnak türüne kadar ilerler,
# böylece "SELECT ... name='" + x  gibi iç içe tırnaklı sorgular da yakalanır).
_SQL = (
    r"(?:SELECT\s(?:(?!\1).)*?\bFROM\b"
    r"|INSERT\s+INTO\b"
    r"|UPDATE\s(?:(?!\1).)*?\bSET\b"
    r"|DELETE\s+FROM\b)"
)
_SQL_NOTE = "SQL query built via string concatenation/formatting (SQL Injection risk)"


# ---------------------------------------------------------------------------
# 3. DİL BAZLI VE ORTAK SOURCE / SINK / DANGER KALIP TABLOSU
# ---------------------------------------------------------------------------
# Her kayıt: (kalıp_adı, kategori_tipi, regex, açıklama_notu, geçerli_diller_kümesi)
# Aynı kalıp_adı birden fazla kayıtta kullanılabilir (farklı dillerin regex'i farklı olabilir);
# find_hints() aynı satırda aynı ada iki kez ipucu yazmaz.
# lang="unknown" gelirse TÜM kalıplar denenir.
RAW_PATTERNS = [
    # ================= C / C++ SOURCE =================
    ("argv", "source",
     r"\bargv\s*\[\s*[^\]\s]|\b(?:sys|process)\.argv\b",
     "Command-line argument input (untrusted user input)",
     {"c", "cpp", "python", "js", "php"}),
    ("getenv", "source",
     r"\bgetenv\s*\(|\bos\.environ\b|\$_ENV\b|\bprocess\.env\b",
     "Environment variable input (untrusted external input)",
     {"c", "cpp", "php", "python", "js", "java"}),
    ("gets", "source",
     r"\bgets\s*\(",
     "Unbounded standard input read (inherently unsafe source)",
     C_FAM),
    ("fgets", "source",
     r"\bfgets\s*\(",
     "Stream/file input read into buffer",
     {"c", "cpp", "php"}),
    ("scanf", "source",
     r"\b(?:scanf|sscanf|fscanf|vscanf|vsscanf|vfscanf)\s*\(",
     "Formatted input read (potential buffer overflow or integer taint)",
     C_FAM),
    ("read", "source",
     r"(?<![.\w>])(?:read|pread|getline|getdelim|getchar|fgetc|getc|readline)\s*\(",
     "Raw read from file descriptor/stdin (attacker-controlled length/content)",
     C_FAM),
    ("cin", "source",
     r"\bcin\s*(?:>>|\.\s*(?:get|getline|read)\b)",
     "C++ standard input read",
     {"cpp"}),
    ("recv", "source",
     r"\b(?:recv|recvfrom|recvmsg|WSARecv|SSL_read|BIO_read)\s*\(",
     "Network socket input read",
     {"c", "cpp", "python"}),
    ("fread", "source",
     r"\bfread\s*\(",
     "Binary file/stream input read",
     {"c", "cpp", "php"}),

    # ================= PYTHON SOURCE =================
    ("input", "source",
     r"(?<![.\w])(?:input|raw_input)\s*\(|\bsys\.stdin\b",
     "Interactive user input from stdin",
     PY),
    ("request.args", "source",
     r"\brequest\.(?:args|form|values|json|data|files|headers|cookies|GET|POST|META|body"
     r"|query_params|path_params|get_json)\b",
     "HTTP request user input parameter (Flask/Django/FastAPI)",
     PY),

    # ================= PHP SOURCE =================
    ("$_GET", "source",
     r"\$_GET\b",
     "HTTP GET superglobal user input",
     PHP),
    ("$_POST", "source",
     r"\$_(?:POST|REQUEST|COOKIE|FILES|SERVER)\b",
     "HTTP POST/REQUEST superglobal user input",
     PHP),
    ("php_input", "source",
     r"php://input",
     "Raw HTTP request body stream",
     PHP),

    # ================= JAVASCRIPT / NODE.JS SOURCE =================
    ("req.body", "source",
     r"\breq(?:uest)?\.body\b",
     "HTTP request body user input",
     JS),
    ("req.query", "source",
     r"\breq(?:uest)?\.(?:query|params|headers|cookies)\b",
     "HTTP query/route parameter user input",
     JS),
    ("location", "source",
     r"\b(?:window\.|document\.)?location\.(?:search|hash|href|pathname)\b"
     r"|\bdocument\.(?:cookie|referrer|URL)\b",
     "Browser-controlled value (URL/cookie) — DOM XSS source",
     JS),

    # ================= JAVA SOURCE =================
    ("ServletRequest.getParameter", "source",
     r"\b\w*[Rr]eq(?:uest)?\s*\.\s*get(?:Parameter|ParameterValues|ParameterMap|Header|Headers"
     r"|QueryString|InputStream|Reader|Cookies|PathInfo|RequestURI)\s*\(",
     "Java Servlet HTTP parameter/stream input",
     JAVA),
    ("java_input", "source",
     r"\.\s*readLine\s*\(|\bSystem\.in\b"
     r"|@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b",
     "Java stdin / Spring request-binding user input",
     JAVA),

    # ================= C / C++ SINK =================
    ("strcpy", "sink",
     r"\b(?:strcpy|wcscpy|stpcpy|lstrcpy)\s*\(",
     "Unbounded memory copy (Stack/Heap Buffer Overflow risk)",
     C_FAM),
    ("strncpy", "sink",
     r"\b(?:strncpy|strncat|wcsncpy|wcsncat)\s*\(",
     "Bounded copy — check size argument, off-by-one and missing NUL termination",
     C_FAM),
    ("strcat", "sink",
     r"\b(?:strcat|wcscat|lstrcat)\s*\(",
     "Unbounded string concatenation (Buffer Overflow risk)",
     C_FAM),
    ("sprintf", "sink",
     r"\b(?:sprintf|vsprintf|wsprintf)\s*\(",
     "Unbounded formatted write into buffer (Buffer Overflow risk)",
     C_FAM),
    ("snprintf", "sink",
     r"\b(?:snprintf|vsnprintf)\s*\(",
     "Bounded formatted write — check size argument, truncation and return value",
     C_FAM),
    ("memcpy", "sink",
     r"\b(?:memcpy|memmove|bcopy|wmemcpy)\s*\(",
     "Raw memory copy (check length calculation and signedness)",
     C_FAM),
    ("alloc_arith", "sink",
     # Boyut argümanında 'a * b', 'len + 1', 'n - 1', '<<' gibi aritmetik var mı?
     # 'p->len' ve 'sizeof(*p)' gibi zararsız yapıları dışarıda bırakır.
     r"\b(?:malloc|realloc|alloca)\s*\([^;]*?(?:[\w)\]]\s*[*+]\s*[\w(]|[\w)\]]\s*-(?!>)\s*[\w(]|<<)",
     "Allocation size computed with arithmetic (Integer Overflow -> undersized buffer)",
     C_FAM),
    ("format_string", "sink",
     r"\b(?:v?printf)\s*\(\s*[A-Za-z_]\w*\s*[,)]"
     r"|\b(?:fprintf|dprintf|syslog)\s*\(\s*\w+\s*,\s*[A-Za-z_]\w*\s*[,)]",
     "Non-literal format string (Format String vulnerability risk)",
     C_FAM),
    ("system", "sink",
     r"\bsystem\s*\(",
     "OS command execution via shell (Command Injection risk)",
     {"c", "cpp", "php", "python"}),
    ("popen", "sink",
     r"\bpopen\s*\(",
     "Process pipe execution (Command Injection risk)",
     {"c", "cpp", "php", "python"}),
    ("exec_family", "sink",
     r"(?<![.\w>])(?:execl|execlp|execle|execv|execvp|execve|execvpe|WinExec|ShellExecute\w*"
     r"|CreateProcess\w*)\s*\(",
     "Process execution (Command Injection / untrusted path risk)",
     C_FAM),
    ("file_op", "sink",
     r"(?<![.\w>])(?:fopen|freopen|open|openat|unlink|rename|chmod|chown|symlink|readlink"
     r"|opendir|mkdir|rmdir)\s*\(",
     "File system operation (Path Traversal / symlink / TOCTOU risk if path is tainted)",
     C_FAM),

    # ================= PYTHON / JS / PHP / JAVA SINK =================
    ("eval", "sink",
     # (?<![.\w]) sayesinde PyTorch'taki model.eval() ve literal_eval yanlış alarm vermez
     r"(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(",
     "Dynamic code evaluation (Arbitrary Code Execution risk)",
     {"python", "js", "php"}),
    ("exec", "sink",
     r"(?<![.\w>$])(?:exec|shell_exec|passthru|proc_open|pcntl_exec)\s*\(",
     "Dynamic command or code execution sink",
     {"python", "php"}),
    ("exec", "sink",
     # (?<![.\w]) sayesinde regex.exec(str) yanlış alarm vermez
     r"\bchild_process\s*\.\s*(?:exec|execSync|execFile|spawn|spawnSync|fork)\s*\("
     r"|(?<![.\w])(?:exec|execSync)\s*\(",
     "Dynamic command execution sink (Node.js child_process)",
     JS),
    ("exec", "sink",
     r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\s*\(",
     "OS command execution (Command Injection risk)",
     JAVA),
    ("pickle.loads", "sink",
     r"\b(?:pickle|cPickle|dill|shelve)\.loads?\s*\(|\btorch\.load\s*\(",
     "Insecure Python object deserialization (RCE risk)",
     PY),
    ("yaml.load", "sink",
     # yaml.load(x, Loader=SafeLoader) güvenli sayılır
     r"\byaml\.(?:load|unsafe_load)\s*\((?![^)]*Safe)",
     "Potentially unsafe YAML deserialization",
     PY),
    ("shell=True", "sink",
     r"\bshell\s*=\s*True\b",
     "Subprocess execution with system shell enabled (Command Injection risk)",
     PY),
    ("innerHTML", "sink",
     r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)|\bdocument\.write(?:ln)?\s*\("
     r"|\.\s*insertAdjacentHTML\s*\(|\bdangerouslySetInnerHTML\b"
     r"|\$\([^)]*\)\s*\.\s*(?:html|append)\s*\(",
     "Raw DOM HTML injection (DOM XSS risk)",
     JS),
    ("unserialize", "sink",
     r"\b(?:unserialize|readObject)\s*\(",
     "Untrusted object deserialization (Object Injection / RCE risk)",
     {"php", "java"}),
    ("php_include", "sink",
     r"\b(?:include|require)(?:_once)?\s*\(?\s*\$",
     "Dynamic include of variable path (LFI/RFI risk)",
     PHP),

    # ----- Dosya/yol işlemleri (Path Traversal) -----
    ("file_op", "sink",
     r"(?<![.\w])open\s*\(|\bos\.(?:remove|unlink|rename|rmdir|mkdir|makedirs|listdir|chmod|symlink)\s*\("
     r"|\bshutil\.\w+\s*\(|\bos\.path\.join\s*\(|\b(?:send_file|send_from_directory)\s*\(",
     "File system operation (Path Traversal risk if path is tainted)",
     PY),
    ("file_op", "sink",
     r"(?<![\w>:$.])(?:fopen|file_get_contents|file_put_contents|readfile|unlink|move_uploaded_file"
     r"|copy|rename|mkdir|rmdir|scandir|opendir|file)\s*\(",
     "File system operation (Path Traversal risk if path is tainted)",
     PHP),
    ("file_op", "sink",
     r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync"
     r"|createReadStream|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|rename|renameSync)\s*\("
     r"|\bres\.(?:sendFile|download)\s*\(|\bpath\.join\s*\(",
     "File system operation (Path Traversal risk if path is tainted)",
     JS),
    ("file_op", "sink",
     r"\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\("
     r"|\bPaths\s*\.\s*get\s*\(|\bFiles\s*\.\s*(?:read|write|newInputStream|newOutputStream|delete|copy|move|lines)\w*\s*\(",
     "File system operation (Path Traversal risk if path is tainted)",
     JAVA),

    # ----- SQL Injection (5 farklı yazım biçimi) -----
    # 1) Python f-string:      f"SELECT ... {x}"
    ("sql_concat", "sink",
     r"(?i)\b(?:f|rf|fr)([\"'])\s*" + _SQL + r"(?:(?!\1).)*\{",
     _SQL_NOTE, ALL),
    # 2) + / % / .format() / PHP '.' ile birleştirme:  "SELECT ..." + x
    ("sql_concat", "sink",
     r"(?i)([\"'])\s*" + _SQL + r"(?:(?!\1).)*\1\s*(?:\+|%|\.format\s*\(|\.\s*\$)",
     _SQL_NOTE, ALL),
    # 3) PHP çift tırnak içinde değişken: "SELECT ... $id"
    ("sql_concat", "sink",
     r"(?i)(\")\s*" + _SQL + r"(?:(?!\1).)*\$\w",
     _SQL_NOTE, {"php"}),
    # 4) JS template literal:  `SELECT ... ${x}`
    ("sql_concat", "sink",
     r"(?i)(`)\s*" + _SQL + r"(?:(?!\1).)*\$\{",
     _SQL_NOTE, JS),
    # 5) String.format("SELECT ... %s", x)
    ("sql_concat", "sink",
     r"(?i)\bformat\s*\(\s*([\"'])\s*" + _SQL + r"(?:(?!\1).)*%[sdif]",
     _SQL_NOTE, {"java", "php", "python"}),

    # ================= DANGER (BELLEK YÖNETİMİ, SIRLAR, ZAYIF KRİPTO, RACE) =================
    ("malloc", "danger",
     r"\b(?:malloc|calloc|realloc)\s*\(",
     "Dynamic memory allocation (check for integer overflow in size and NULL return)",
     C_FAM),
    ("free", "danger",
     r"\bfree\s*\(",
     "Dynamic memory deallocation (check for Use-After-Free or Double Free)",
     C_FAM),
    ("hardcoded_secret", "danger",
     # Başta \b YOK: db_password, MY_API_KEY, secret_key gibi birleşik adlar da yakalanır.
     # Ayrıca JSON/PHP/Go yazımları: "password": "x", 'password' => 'x', password := "x"
     r"(?i)(?:password|passwd|pwd|secret|api_?key|private_?key|access_?key"
     r"|(?:access|auth|bearer|refresh)_?token)\w*[\"']?\s*(?:=>|:=|=(?!=)|:)\s*[rbuf]?[\"'][^\"'\s]{4,}[\"']",
     "Hardcoded credential, secret, or API key in source code",
     ALL),
    ("private_key_block", "danger",
     r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
     "Embedded private key material in source code",
     ALL),
    ("aws_access_key", "danger",
     r"\bAKIA[0-9A-Z]{16}\b",
     "Embedded AWS access key id in source code",
     ALL),
    ("weak_hash", "danger",
     r"(?i)\b(?:md5|sha1)\s*\(|\bhashlib\s*\.\s*(?:md5|sha1)\b"
     r"|\bMessageDigest\s*\.\s*getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']"
     r"|\bcreateHash\s*\(\s*[\"'](?:md5|sha1)[\"']|\bEVP_(?:md5|sha1)\b",
     "Weak hash algorithm (MD5/SHA1) — unsuitable for passwords/signatures",
     ALL),
    ("toctou", "danger",
     r"(?<![.\w>])(?:access|stat|lstat)\s*\(",
     "Check-then-use on file path (TOCTOU race condition risk)",
     C_FAM),
    ("toctou", "danger",
     r"\bos\.access\s*\(|\bos\.path\.(?:exists|isfile|isdir)\s*\(",
     "Check-then-use on file path (TOCTOU race condition risk)",
     PY),
    ("toctou", "danger",
     r"\b(?:file_exists|is_file|is_writable|is_readable)\s*\(",
     "Check-then-use on file path (TOCTOU race condition risk)",
     PHP),
    ("temp_file", "danger",
     r"\b(?:tmpnam|tempnam|mktemp)\s*\(",
     "Predictable temporary file name (race / symlink attack risk)",
     {"c", "cpp", "php", "python"}),
    # ================= YAMA: EKSIK SINIFLAR ICIN EK KALIPLAR (memory/integer/injection/race/auth/crypto) =================
    ("gets_unbounded", "sink",
     r"\bgets\s*\(",
     "gets() can never be used safely: unbounded write (Buffer Overflow)",
     C_FAM),
    ("scanf_str", "sink",
     r"\b(?:scanf|sscanf|fscanf)\s*\([^;]*%(?![0-9*])[s\[]",
     "scanf %s/%[ without field width writes unbounded input (Buffer Overflow)",
     C_FAM),
    ("str_to_int", "sink",
     r"(?<![.\w>])(?:atoi|atol|atoll|strtol|strtoul|strtoll|strtoull)\s*\(",
     "String-to-integer conversion: check range/error handling (Integer Overflow/truncation)",
     C_FAM),
    ("sql_exec", "sink",
     r"(?<![.\w>])(?:sqlite3_exec|mysql_query|mysql_real_query|PQexec)\s*\(",
     "SQL execution API: check the query is not built from untrusted input (SQL Injection)",
     C_FAM),
    ("argv_pass", "source",
     r"\bgetopt(?:_long(?:_only)?)?\s*\(\s*\w+\s*,\s*\w*argv\b",
     "getopt processes command-line arguments (untrusted user input)",
     C_FAM),
    ("race_primitive", "danger",
     r"(?<![.\w>])(?:signal|sigaction|fork|vfork|pthread_create)\s*\(",
     "Concurrency/signal primitive: check shared state and async-signal-safety (race condition)",
     C_FAM),
    ("priv_change", "danger",
     r"(?<![.\w>])(?:setuid|seteuid|setgid|setreuid|setresuid|chroot)\s*\(",
     "Privilege/identity change: check return value and ordering (auth/privilege logic)",
     C_FAM),
    ("strcmp_literal", "danger",
     r"(?i)\b(?:strcmp|strncmp|strcasecmp)\s*\((?=[^;]*(?:pass|pwd|token|secret|admin|auth|login))[^;]*\"[^\"]*\"",
     "Credential compared with string literal: hardcoded secret / non-constant-time compare (auth logic)",
     C_FAM),
    ("weak_crypto", "danger",
     r"\b(?:MD5_Init|SHA1_Init|DES_ecb_encrypt|DES_set_key\w*|RC4_set_key|RC4|AES_ecb_encrypt)\s*\("
     r"|\bEVP_(?:des\w*|rc4\w*|\w+_ecb)\s*\(",
     "Weak/legacy cipher or ECB mode (crypto weakness)",
     C_FAM),
]


# ---------------------------------------------------------------------------
# 4. DERLEME VE DİLE GÖRE ÖN FİLTRELEME
# ---------------------------------------------------------------------------
class Pattern(NamedTuple):
    name: str
    ptype: str
    regex: "re.Pattern"
    note: str
    langs: frozenset


# Performans: tüm regex'ler modül yüklenirken BİR kez derlenir
COMPILED_PATTERNS = [
    Pattern(name, ptype, re.compile(regex), note, frozenset(langs))
    for name, ptype, regex, note, langs in RAW_PATTERNS
]

# Her dil için uygulanacak kalıplar baştan hazırlanır (her satırda dil kontrolü yapılmaz).
# "unknown" dilinde TÜM kalıplar denenir.
PATTERNS_BY_LANG = {
    lang: tuple(p for p in COMPILED_PATTERNS if lang == "unknown" or lang in p.langs)
    for lang in VALID_LANGS
}


def _normalize_lang(lang) -> str:
    """Dil adını sözleşmedeki değerlerden birine çevirir; tanınmazsa 'unknown'."""
    if not isinstance(lang, str):
        return "unknown"
    value = lang.strip().lower()
    value = LANG_ALIASES.get(value, value)
    return value if value in VALID_LANGS else "unknown"


# ---------------------------------------------------------------------------
# 5. İPUCU YAKALAMA FONKSİYONU (ZORUNLU SÖZLEŞME İMZASI)
# ---------------------------------------------------------------------------
def find_hints(chunk_text: str, lang: str) -> list[dict]:
    """
    Numaralandırılmış kod metnini ('123: kod...') tarayarak Source, Sink ve Danger
    ipuçlarını bulur ve Teknik Sözleşme'ye (contract.md) uygun liste döndürür.

    Args:
        chunk_text (str): Satır numaralı kod parçası.
        lang (str): "c", "cpp", "python", "java", "php", "js", "unknown".

    Returns:
        list[dict]: [{"line": int, "type": str, "pattern": str, "note": str}, ...]
    """
    # Boş / geçersiz girdi: asla çökme, boş liste dön
    if not isinstance(chunk_text, str) or not chunk_text.strip():
        return []

    patterns = PATTERNS_BY_LANG[_normalize_lang(lang)]

    hints: list[dict] = []
    seen_on_line: set[tuple[int, str]] = set()  # aynı satırda aynı kalıp tekrar yazılmasın

    for fallback_idx, raw_line in enumerate(chunk_text.split("\n"), start=1):
        raw_line = raw_line.rstrip("\r")
        match = LINE_PREFIX_RE.match(raw_line)
        if match:
            line_num = int(match.group(1))
            code_part = match.group(2)
        else:
            # Numara yoksa çökme; satır sırasını kullan
            line_num = fallback_idx
            code_part = raw_line

        if not code_part.strip():
            continue

        # Aşırı uzun satırlarda regex yavaşlamasını önle
        if len(code_part) > MAX_LINE_LEN:
            code_part = code_part[:MAX_LINE_LEN]

        for p in patterns:
            if p.regex.search(code_part):
                key = (line_num, p.name)
                if key not in seen_on_line:
                    seen_on_line.add(key)
                    hints.append({
                        "line": line_num,
                        "type": p.ptype,
                        "pattern": p.name,
                        "note": p.note,
                    })

    return hints


# ---------------------------------------------------------------------------
# 6. ÖNCELİK HESAPLAMA FONKSİYONU (ZORUNLU SÖZLEŞME İMZASI)
# ---------------------------------------------------------------------------
def calculate_priority(hints: list[dict]) -> int:
    """
      - 0 (En Yüksek): Hem 'source' hem 'sink' aynı parçada mevcut.
      - 1 (Orta)     : Sadece 'source', sadece 'sink' veya 'danger' mevcut.
      - 2 (Düşük)    : Hiçbir ipucu yok.
    """
    if not hints:
        return 2

    found_types = {h.get("type") for h in hints if isinstance(h, dict)}

    if "source" in found_types and "sink" in found_types:
        return 0
    if found_types & {"source", "sink", "danger"}:
        return 1
    return 2


# ---------------------------------------------------------------------------
# 7. BAĞIMSIZ DOĞRULAMA VE TEST BLOĞU (__main__ KURALI)
# ---------------------------------------------------------------------------
def _numbered(code: str, start: int = 1) -> str:
    """Test için kodu '12: kod' biçimine çevirir."""
    return "\n".join(f"{i}: {ln}" for i, ln in enumerate(code.strip("\n").split("\n"), start=start))


def _check(title: str, code: str, lang: str, must=(), must_not=()):
    """Beklenen kalıplar bulundu mu / bulunmaması gerekenler bulunmadı mı?"""
    names = {h["pattern"] for h in find_hints(_numbered(code), lang)}
    for m in must:
        assert m in names, f"[{title}] '{m}' bulunmalıydı ama bulunamadı. Bulunanlar: {sorted(names)}"
    for m in must_not:
        assert m not in names, f"[{title}] '{m}' bulunmamalıydı ama bulundu (yanlış alarm)."
    print(f"  OK  {title}")


if __name__ == "__main__":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    print("=== Faz B-1: hints.py Doğrulama Testi Başlatılıyor ===\n")

    # ---- Roadmap'in istediği 3 temel test ----
    sample_c_chunk = (
        "10: void handle_client(FILE *fp) {\n"
        "11:     char buf[64];\n"
        "12:     char input[256];\n"
        "13:     if (fgets(input, sizeof(input), fp) != NULL) {\n"
        "14:         strcpy(buf, input);\n"
        "15:     }\n"
        "16: }"
    )
    c_hints = find_hints(sample_c_chunk, lang="c")
    c_priority = calculate_priority(c_hints)
    print("[Test 1] C Kodu (fgets + strcpy):")
    print(json.dumps(c_hints, indent=2, ensure_ascii=False))
    print(f"Hesaplanan Öncelik (Priority): {c_priority} (Beklenen: 0)\n")
    assert c_priority == 0
    assert any(h["pattern"] == "fgets" and h["line"] == 13 and h["type"] == "source" for h in c_hints)
    assert any(h["pattern"] == "strcpy" and h["line"] == 14 and h["type"] == "sink" for h in c_hints)

    sample_py_chunk = (
        "40: def connect_db():\n"
        "41:     api_key = \"sk_live_9876543210abcdef\"\n"
        "42:     return True"
    )
    py_priority = calculate_priority(find_hints(sample_py_chunk, lang="python"))
    print(f"[Test 2] Python (Hardcoded Secret) -> Priority: {py_priority} (Beklenen: 1)")
    assert py_priority == 1

    clean = "1: int add(int a, int b) {\n2:     return a + b;\n3: }"
    clean_priority = calculate_priority(find_hints(clean, lang="c"))
    print(f"[Test 3] Temiz Kod -> Priority: {clean_priority} (Beklenen: 2)\n")
    assert clean_priority == 2

    # ---- Ek testler: v2'de düzeltilen hatalar ve yeni kalıplar ----
    print("[Ek Testler]")

    # SQL: iç tırnaklı klasik SQLi (v1'de KAÇIYORDU) ve güvenli parametreli sorgu
    _check("SQLi iç tırnaklı + birleştirme",
           """cur.execute("SELECT * FROM users WHERE name='" + name + "'")""",
           "python", must=["sql_concat"])
    _check("SQLi f-string",
           """cur.execute(f"SELECT * FROM users WHERE id = {uid}")""",
           "python", must=["sql_concat"])
    _check("SQLi PHP değişken enterpolasyonu",
           """$r = mysqli_query($c, "SELECT * FROM t WHERE id=$id");""",
           "php", must=["sql_concat"])
    _check("SQLi JS template literal",
           "db.query(`SELECT * FROM t WHERE id = ${req.query.id}`)",
           "js", must=["sql_concat", "req.query"])
    _check("Parametreli sorgu güvenli",
           """cur.execute("SELECT * FROM users WHERE id = %s", (uid,))""",
           "python", must_not=["sql_concat"])
    _check("Düz yazı SQL sanılmaz",
           """print("Select an option: " + choice)""",
           "python", must_not=["sql_concat"])

    # Hardcoded secret: birleşik değişken adları (v1'de KAÇIYORDU)
    _check("db_password", 'db_password = "hunter2hunter2"', "python", must=["hardcoded_secret"])
    _check("MY_API_KEY", 'const MY_API_KEY = "abcd1234efgh";', "js", must=["hardcoded_secret"])
    _check("JSON password", '{"password": "abc12345"}', "js", must=["hardcoded_secret"])
    _check("PHP => password", "$c = ['password' => 'abc12345'];", "php", must=["hardcoded_secret"])
    _check("password == karşılaştırma secret sayılmaz", 'if password == "abcdef":', "python",
           must_not=["hardcoded_secret"])

    # eval / exec yanlış alarmları
    _check("model.eval() PyTorch", "model.eval()", "python", must_not=["eval"])
    _check("eval(x)", "eval(user_code)", "python", must=["eval"])
    _check("regex.exec(str)", "const m = /a+/.exec(text);", "js", must_not=["exec"])
    _check("exec(cmd) JS", "exec(cmd)", "js", must=["exec"])
    _check("child_process.exec", "child_process.exec(cmd)", "js", must=["exec"])
    _check("cursor.execute", "cursor.execute(q)", "python", must_not=["exec"])

    # Yeni/iyileşen kaynaklar
    _check("sys.argv", "path = sys.argv[1]", "python", must=["argv"])
    _check("main imzası argv sayılmaz", "int main(int argc, char *argv[]) {", "c", must_not=["argv"])
    _check("argv[1] kullanımı", "strcpy(buf, argv[1]);", "c", must=["argv", "strcpy"])
    _check("Java httpServletRequest", 'String id = httpServletRequest.getParameter("id");', "java",
           must=["ServletRequest.getParameter"])
    _check("os.environ", 'home = os.environ["HOME"]', "python", must=["getenv"])

    # Yeni sink'ler
    _check("malloc aritmetik", "p = malloc(n * sizeof(int));", "c", must=["alloc_arith", "malloc"])
    _check("malloc sizeof(*p) güvenli", "p = malloc(sizeof(*p));", "c", must_not=["alloc_arith"])
    _check("malloc p->len güvenli", "p = malloc(h->len);", "c", must_not=["alloc_arith"])
    _check("printf(buf) format string", "printf(buf);", "c", must=["format_string"])
    _check("printf literal güvenli", 'printf("%s", buf);', "c", must_not=["format_string"])
    _check("innerHTML +=", "el.innerHTML += userInput;", "js", must=["innerHTML"])
    _check("yaml.load güvenli Loader", "yaml.load(f, Loader=yaml.SafeLoader)", "python", must_not=["yaml.load"])
    _check("yaml.load güvensiz", "yaml.load(f)", "python", must=["yaml.load"])
    _check("md5", "h = hashlib.md5(data)", "python", must=["weak_hash"])
    _check("PHP dinamik include", "include $_GET['page'];", "php", must=["php_include", "$_GET"])

    # Dil davranışı
    _check("dil filtresi: Python'da strcpy aranmaz", "strcpy(a, b)", "python", must_not=["strcpy"])
    _check("lang='C++' -> cpp", "strcpy(a, b);", "C++", must=["strcpy"])
    _check("lang bilinmiyor -> hepsi aranır", "strcpy(a, b);", "rust", must=["strcpy"])

    # Dayanıklılık
    assert find_hints("", "c") == [] and find_hints(None, "c") == []  # type: ignore[arg-type]
    assert find_hints("   \n  ", "c") == []
    nn = find_hints("system(cmd);", "c")  # satır numarası yok -> yedek numara
    assert nn and nn[0]["line"] == 1
    long_line = "1: " + "a" * 200000 + ' strcpy(a,b);'  # çok uzun satır takılmamalı
    find_hints(long_line, "c")
    assert calculate_priority([]) == 2
    print("  OK  dayanıklılık (boş/None/numarasız/çok uzun satır)")

    print("\n✅ TÜM TESTLER BAŞARIYLA GEÇTİ! hints.py sözleşmeye uyumlu.")
