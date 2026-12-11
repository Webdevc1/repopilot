"""The repository index: chunks plus three rankers fused into one.

  BM25 keywords  +  dense vectors  +  name match (query words in the function name or path)

The rankings are combined with Reciprocal Rank Fusion: score = sum(weight / (rrf_k + rank)).
RRF needs no score calibration between rankers, which is why it is the usual choice for hybrid search.
"""
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np

from ..repo.chunker import Chunk, chunk_file
from ..repo.files import iter_files, read_text
from .bm25 import BM25
from .dense import HashingEmbedder, make_embedder
from .tokenize import tokenize


@dataclass
class SearchConfig:
    top_k: int = 8
    bm25_weight: float = 1.0
    dense_weight: float = 1.0
    name_weight: float = 0.5
    rrf_k: int = 60
    expansions: dict = field(default_factory=dict)   # learned: query word -> extra words (see ask/improve.py)

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


def search_text(c: Chunk) -> str:
    return f"{c.path} {c.name} {c.doc} {c.text}"


class RepoIndex:
    def __init__(self, root, chunks, embedder=None, vectors=None):
        self.root, self.chunks = str(root), chunks
        self.embedder = embedder or HashingEmbedder()
        toks = [tokenize(search_text(c)) for c in chunks]
        self.bm25 = BM25(toks)
        self.name_tokens = [set(tokenize(f"{c.path} {c.name}")) for c in chunks]
        self.vectors = vectors if vectors is not None else (
            self.embedder.embed([search_text(c) for c in chunks]) if chunks else np.zeros((0, 1), np.float32))

    @classmethod
    def build(cls, root, max_lines: int = 120, llm=None):
        chunks = []
        for path in iter_files(root):
            chunks += chunk_file(path, read_text(Path(root) / path), max_lines)
        return cls(root, chunks, make_embedder(llm))

    # ---------------- search ----------------
    def expand(self, tokens, cfg):
        extra = [e for t in tokens for e in cfg.expansions.get(t, [])]
        return tokens + extra

    def rank(self, query: str, cfg: SearchConfig):
        """All chunk indices, best first, with their fused scores."""
        n = len(self.chunks)
        if n == 0:
            return []
        q = self.expand(tokenize(query), cfg)
        fused = np.zeros(n)
        if cfg.bm25_weight:
            fused += cfg.bm25_weight * self._rrf(np.asarray(self.bm25.scores(q)), cfg.rrf_k)
        if cfg.dense_weight:
            qv = self.embedder.embed([" ".join([query] + q[len(tokenize(query)):])])[0]
            fused += cfg.dense_weight * self._rrf(self.vectors @ qv, cfg.rrf_k)
        if cfg.name_weight:
            qs = set(q)
            fused += cfg.name_weight * self._rrf(np.array([len(qs & nt) for nt in self.name_tokens], float), cfg.rrf_k)
        order = np.argsort(-fused, kind="stable")
        return [(int(i), float(fused[i])) for i in order]

    @staticmethod
    def _rrf(scores, k):
        ranks = np.empty(len(scores))
        order = np.argsort(-scores, kind="stable")
        ranks[order] = np.arange(1, len(scores) + 1)
        out = 1.0 / (k + ranks)
        out[scores <= 0] = 0.0                       # no evidence at all: no credit
        return out

    def search(self, query: str, cfg: SearchConfig | None = None):
        cfg = cfg or SearchConfig()
        return [self.chunks[i] for i, _ in self.rank(query, cfg)[:cfg.top_k]]

    # ---------------- persistence ----------------
    def save(self, folder=None):
        folder = Path(folder or Path(self.root) / ".repopilot")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "chunks.json").write_text(json.dumps({"embedder": getattr(self.embedder, "name", "?"),
                                                        "chunks": [c.to_dict() for c in self.chunks]}))
        np.save(folder / "vectors.npy", self.vectors)

    @classmethod
    def load(cls, root, folder=None, llm=None):
        folder = Path(folder or Path(root) / ".repopilot")
        data = json.loads((folder / "chunks.json").read_text())
        chunks = [Chunk(**c) for c in data["chunks"]]
        return cls(root, chunks, make_embedder(llm), np.load(folder / "vectors.npy"))
