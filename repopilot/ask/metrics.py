"""Retrieval metrics and failure diagnosis.

  recall@k  is the right code in the top k?          MRR  1/rank of the right code, averaged
  nDCG@k    rewards ranking it higher within top k   hit@1  is it the very first result?
Each miss is diagnosed: "ranking" (found, but below k) or "retrieval" (not in the top 50 at all).
"""
import math

from .rag import ranking


def gold_rank(index, ranked, gold):
    for r, i in enumerate(ranked, 1):
        c = index.chunks[i]
        if any(c.overlaps(g["path"], g["start"], g["end"]) for g in gold):
            return r
    return None


def evaluate(index, items, cfg, llm=None, depth=50):
    per = []
    for it in items:
        r = gold_rank(index, ranking(index, it["question"], cfg, llm, depth), it["gold"])
        diagnosis = "ok" if r is not None and r <= cfg.top_k else ("ranking" if r is not None else "retrieval")
        per.append({"id": it["id"], "question": it["question"], "rank": r, "diagnosis": diagnosis})
    n = max(len(per), 1)
    k = cfg.top_k
    return {
        "n": len(per),
        "recall@k": sum(p["diagnosis"] == "ok" for p in per) / n,
        "mrr": sum(1 / p["rank"] for p in per if p["rank"]) / n,
        "ndcg@k": sum(1 / math.log2(p["rank"] + 1) for p in per if p["rank"] and p["rank"] <= k) / n,
        "hit@1": sum(p["rank"] == 1 for p in per) / n,
        "per_item": per,
    }
