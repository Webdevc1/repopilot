"""Settings, read from environment variables or a .env file in the current folder.

  REPOPILOT_BASE_URL     any OpenAI-compatible API. Default: your own ServeLLM on localhost.
  REPOPILOT_API_KEY      the provider's key ("none" for ServeLLM)
  REPOPILOT_MODEL        model name
  REPOPILOT_EMBED_MODEL  optional embeddings model; without it search uses a built-in hashing embedder
  REPOPILOT_CACHE        where LLM replies are cached (re-running an eval costs nothing)
"""
import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv(path=".env"):
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class LLMSettings:
    base_url: str = "http://localhost:8000/v1"
    api_key: str = "none"
    model: str = "local"
    embed_model: str | None = None
    cache_dir: str = ".repopilot_cache"

    @classmethod
    def from_env(cls) -> "LLMSettings":
        load_dotenv()
        e = os.environ
        return cls(base_url=e.get("REPOPILOT_BASE_URL", cls.base_url), api_key=e.get("REPOPILOT_API_KEY", cls.api_key),
                   model=e.get("REPOPILOT_MODEL", cls.model), embed_model=e.get("REPOPILOT_EMBED_MODEL") or None,
                   cache_dir=e.get("REPOPILOT_CACHE", cls.cache_dir))
