"""BM25: the classic keyword ranking. Rare words that appear often in a chunk score high."""
import math
from collections import Counter, defaultdict


class BM25:
    def __init__(self, docs, k1: float = 1.2, b: float = 0.75):
        self.k1, self.b, self.n = k1, b, len(docs)
        self.lengths = [len(d) for d in docs]
        self.avg = sum(self.lengths) / max(self.n, 1)
        self.postings = defaultdict(list)                 # token -> [(doc, count)]
        for i, d in enumerate(docs):
            for tok, c in Counter(d).items():
                self.postings[tok].append((i, c))
        self.idf = {t: math.log(1 + (self.n - len(p) + 0.5) / (len(p) + 0.5)) for t, p in self.postings.items()}

    def scores(self, query_tokens):
        s = [0.0] * self.n
        for tok in set(query_tokens):
            idf = self.idf.get(tok)
            if idf is None:
                continue
            for i, c in self.postings[tok]:
                norm = c + self.k1 * (1 - self.b + self.b * self.lengths[i] / (self.avg or 1))
                s[i] += idf * c * (self.k1 + 1) / norm
        return s

    def df(self, tok) -> int:
        return len(self.postings.get(tok, ()))
