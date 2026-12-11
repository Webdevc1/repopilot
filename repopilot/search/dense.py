"""Vector ("dense") search.

With REPOPILOT_EMBED_MODEL set, chunks are embedded by that model. Without it, a built-in
hashing embedder turns tokens into a fixed-size vector, so search works fully offline.
Vectors are stored in one numpy matrix: exact cosine search is fast enough at repository scale.
"""
import math
import zlib
from collections import Counter

import numpy as np

from .tokenize import tokenize


class HashingEmbedder:
    name = "hashing-1024"

    def __init__(self, dim: int = 1024):
        self.dim = dim

    def embed(self, texts):
        out = np.zeros((len(texts), self.dim), dtype=np.float32)
        for i, t in enumerate(texts):
            for tok, c in Counter(tokenize(t)).items():
                h = zlib.crc32(tok.encode())
                out[i, h % self.dim] += (1 + math.log(c)) * (1 if (h >> 16) & 1 else -1)
        norms = np.linalg.norm(out, axis=1, keepdims=True)
        return out / np.maximum(norms, 1e-9)


class APIEmbedder:
    def __init__(self, llm):
        self.llm = llm
        self.name = llm.s.embed_model

    def embed(self, texts):
        v = np.asarray(self.llm.embed([t[:4000] for t in texts]), dtype=np.float32)
        return v / np.maximum(np.linalg.norm(v, axis=1, keepdims=True), 1e-9)


def make_embedder(llm=None):
    if llm is not None and getattr(getattr(llm, "s", None), "embed_model", None):
        return APIEmbedder(llm)
    return HashingEmbedder()
