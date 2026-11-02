import json
import os
import sys
import urllib.error
import urllib.request


def _post_json(url, payload, timeout):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def get_embedding(text: str, cfg: dict) -> list[float]:
    base_url = str(cfg.get("ollama_url", "http://127.0.0.1:11434")).rstrip("/")
    model = cfg.get("embed_model")
    if not model or not text.strip():
        return []

    endpoints = (
        ("api/embed", {"model": model, "input": text}, "embeddings"),
        ("api/embeddings", {"model": model, "prompt": text}, "embedding"),
    )
    for endpoint, payload, response_key in endpoints:
        try:
            response = _post_json(f"{base_url}/{endpoint}", payload, 20)
            if response_key == "embeddings":
                embeddings = response.get("embeddings")
                if isinstance(embeddings, list) and embeddings and isinstance(embeddings[0], list):
                    return [float(value) for value in embeddings[0]]
            elif isinstance(response.get(response_key), list):
                return [float(value) for value in response[response_key]]
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                json.JSONDecodeError, OSError, TypeError, ValueError):
            continue
    return []


def _extract_chat_content(response):
    message = response.get("message")
    if isinstance(message, dict) and isinstance(message.get("content"), str):
        return message["content"]
    if isinstance(response.get("response"), str):
        return response["response"]
    return ""


def chat_json(system: str, user: str, schema: dict, cfg: dict) -> dict:
    base_url = str(cfg.get("ollama_url", "http://127.0.0.1:11434")).rstrip("/")
    chat_url = base_url + "/api/chat"
    payload = {
        "model": cfg.get("model"),
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "format": schema,
        "stream": False,
        "options": cfg.get("ollama_options", {}),
        "keep_alive": cfg.get("keep_alive", "30m"),
    }

    last_error = "Ollama yaniti JSON degil"
    for _ in range(2):
        try:
            response = _post_json(
                chat_url,
                payload,
                int(cfg.get("per_call_timeout_sec", 90)),
            )
            content = _extract_chat_content(response).strip()
            if content.startswith("```"):
                lines = content.splitlines()
                if lines and lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].strip() == "```":
                    lines = lines[:-1]
                content = "\n".join(lines).strip()
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                return parsed
            last_error = "Ollama yaniti JSON nesnesi degil"
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
            last_error = str(exc) or exc.__class__.__name__

    return {"error": last_error}


if __name__ == "__main__":
    os.system("")
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as handle:
            cfg = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Yapilandirma okunamadi: {exc}")
        sys.exit(0)

    embedding = get_embedding("strcpy buffer overflow", cfg)
    if embedding:
        print(f"Embedding boyutu: {len(embedding)}")
        print(f"Ilk 5 deger: {embedding[:5]}")
    else:
        print("Embedding yok, fallback kullanilacak; Ollama veya embed_model kullanilabilir degil.")

    schema = {
        "type": "object",
        "properties": {"status": {"type": "string"}},
        "required": ["status"],
    }
    result = chat_json(
        "Kisa bir JSON yaniti ver.",
        "Durumu 'ok' olarak bildir.",
        schema,
        cfg,
    )
    if "error" in result:
        print(f"Chat JSON kullanilamadi: {result['error']}")
    else:
        print(f"Chat JSON yaniti: {json.dumps(result, ensure_ascii=False)}")