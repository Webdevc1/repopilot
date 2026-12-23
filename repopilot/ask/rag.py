"""Ask questions about a codebase; answers cite the exact lines they come from.

Optional query rewriting (needs an LLM):
  multi - the LLM rewrites the question as 3 search queries using likely identifier names
  hyde  - the LLM drafts code that WOULD answer it; we search with that draft
          (Hypothetical Document Embeddings, Gao et al. 2022)
Rankings from several queries are merged with reciprocal rank fusion.
"""
import re
from collections import defaultdict
from dataclasses import dataclass

from ..repo.files import main_language
from ..search.index import RepoIndex, SearchConfig


@dataclass
class AskConfig(SearchConfig):
    rewrite: str = "none"            # none | multi | hyde
    max_context_chars: int = 12000


REWRITE_PROMPTS = {
    "multi": ("Rewrite this question about a {lang} codebase as 3 short search queries that use likely "
              "function, class or variable names. One query per line, no numbering.\n\nQuestion: {q}"),
    "hyde": ("Write a short {lang} function that would implement or answer the following. Code only, "
             "no explanation.\n\n{q}"),
}

ANSWER_PROMPT = """Answer the question about this codebase using ONLY the sources below.
Cite every claim with its source number, like [2]. If the sources don't contain the answer,
say "I don't know based on the code I found."

Question: {question}

Sources:
{sources}"""


def rewrite_queries(question, mode, llm, lang="Python"):
    prompt = REWRITE_PROMPTS[mode].format(q=question, lang=lang)
    reply = llm.chat([{"role": "user", "content": prompt}], temperature=0, max_tokens=300)
    if mode == "multi":
        return [l.strip(" -*0123456789.").strip() for l in reply.splitlines() if l.strip()][:3]
    return [reply.strip()[:1500]]


def ranking(index: RepoIndex, question, cfg: AskConfig, llm=None, depth=50):
    """Chunk indices, best first."""
    queries = [question]
    if cfg.rewrite in REWRITE_PROMPTS and llm is not None:
        queries += rewrite_queries(question, cfg.rewrite, llm, main_language(c.path for c in index.chunks))
    hits = [[i for i, s in index.rank(q, cfg)[:depth] if s > 0] for q in queries]   # score 0 = no match at all
    if len(hits) == 1:
        return hits[0]
    fused = defaultdict(float)
    for ranked in hits:
        for r, i in enumerate(ranked):
            fused[i] += 1.0 / (cfg.rrf_k + r + 1)
    return sorted(fused, key=lambda i: -fused[i])[:depth]


def retrieve(index, question, cfg: AskConfig | None = None, llm=None):
    cfg = cfg or AskConfig()
    return [index.chunks[i] for i in ranking(index, question, cfg, llm)[:cfg.top_k]]


@dataclass
class Answer:
    text: str
    sources: list
    cited: list

    def render(self):
        refs = "\n".join(f"  [{n}] {self.sources[n - 1].header()}" for n in self.cited if 0 < n <= len(self.sources))
        return self.text + ("\n\nSources:\n" + refs if refs else "")


def answer(index, question, llm, cfg: AskConfig | None = None) -> Answer:
    cfg = cfg or AskConfig()
    chunks = retrieve(index, question, cfg, llm)
    parts, used = [], 0
    for n, c in enumerate(chunks, 1):
        block = f"[{n}] {c.header()}\n```\n{c.text}\n```"
        if used + len(block) > cfg.max_context_chars:
            break
        parts.append(block)
        used += len(block)
    text = llm.chat([{"role": "user", "content": ANSWER_PROMPT.format(question=question, sources="\n\n".join(parts))}],
                    temperature=0, max_tokens=800)
    cited = sorted({int(n) for n in re.findall(r"\[(\d+)\]", text) if 0 < int(n) <= len(parts)})
    return Answer(text, chunks[:len(parts)], cited)
