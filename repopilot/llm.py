"""One small client for every OpenAI-compatible API: ServeLLM, OpenAI, Gemini, Groq, OpenRouter, Ollama.

* Replies are cached on disk when the request is deterministic (temperature 0 or a seed),
  so re-running an evaluation is free and gives identical results.
* Token usage is counted per client, for cost-per-task numbers.
* FakeLLM returns scripted replies: every test runs offline.
"""
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

from .config import LLMSettings


class LLMError(RuntimeError):
    pass


class LLM:
    def __init__(self, settings: LLMSettings | None = None, cache: bool = True):
        self.s = settings or LLMSettings.from_env()
        self.cache_dir = Path(self.s.cache_dir) if cache else None
        self.usage = {"calls": 0, "cached": 0, "prompt_tokens": 0, "completion_tokens": 0}

    def chat(self, messages, temperature: float = 0.0, max_tokens: int = 1024, seed: int | None = None) -> str:
        body = {"model": self.s.model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}
        if seed is not None:
            body["seed"] = seed
        deterministic = temperature == 0 or seed is not None
        key = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        if deterministic and (hit := self._cache_get(key)) is not None:
            self.usage["cached"] += 1
            return hit
        data = self._post("/chat/completions", body)
        text = data["choices"][0]["message"].get("content") or ""
        u = data.get("usage") or {}
        self.usage["calls"] += 1
        self.usage["prompt_tokens"] += u.get("prompt_tokens", 0)
        self.usage["completion_tokens"] += u.get("completion_tokens", 0)
        if deterministic:
            self._cache_put(key, text)
        return text

    def embed(self, texts):
        if not self.s.embed_model:
            raise LLMError("No REPOPILOT_EMBED_MODEL configured")
        out = []
        for i in range(0, len(texts), 64):
            data = self._post("/embeddings", {"model": self.s.embed_model, "input": texts[i:i + 64]})
            out += [d["embedding"] for d in sorted(data["data"], key=lambda d: d["index"])]
        return out

    def _post(self, path, body, retries: int = 4):
        req = urllib.request.Request(self.s.base_url.rstrip("/") + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {self.s.api_key}"})
        for attempt in range(retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=180) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(2 ** attempt)              # rate limited or overloaded: back off
                    continue
                raise LLMError(f"HTTP {e.code} from {self.s.base_url}: {e.read()[:500]!r}") from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < retries:
                    time.sleep(2 ** attempt)
                    continue
                raise LLMError(f"Can't reach {self.s.base_url}: {e}") from e

    def _cache_get(self, key):
        if self.cache_dir and (f := self.cache_dir / f"{key}.json").exists():
            return json.loads(f.read_text(encoding="utf-8"))["text"]
        return None

    def _cache_put(self, key, text):
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            (self.cache_dir / f"{key}.json").write_text(json.dumps({"text": text}), encoding="utf-8")


class FakeLLM:
    """Scripted replies for tests: a list (returned in order) or a function(messages) -> str."""

    def __init__(self, replies):
        self.replies = replies
        self.calls = []
        self.usage = {"calls": 0, "cached": 0, "prompt_tokens": 0, "completion_tokens": 0}

    def chat(self, messages, temperature=0.0, max_tokens=1024, seed=None):
        self.calls.append(messages)
        self.usage["calls"] += 1
        if callable(self.replies):
            return self.replies(messages)
        if not self.replies:
            raise LLMError("FakeLLM ran out of scripted replies")
        return self.replies.pop(0)

    def embed(self, texts):
        raise LLMError("FakeLLM has no embeddings")


def extract_json(text: str):
    """The first JSON object in a reply (inside ```json fences or bare). None if there isn't one."""
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    candidates = fenced + [text[m.start():] for m in re.finditer(r"\{", text)]
    decoder = json.JSONDecoder(strict=False)       # allow raw newlines inside strings: models write code that way
    for c in candidates:
        try:
            obj, _ = decoder.raw_decode(c.strip())
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None
