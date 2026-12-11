"""The self-improvement loop.

Each round:
  1. run the current setup on the TRAIN questions and diagnose every failure;
  2. propose changes: query expansions learned from the failures (question words -> the
     identifier words of the code that should have been found), ranker weights, fusion
     constant, and, with an LLM, query rewriting strategies;
  3. score every candidate on train, take the best three to DEV;
  4. PROMOTE a candidate only if it beats the current setup on dev by a margin.
     Otherwise keep the current setup (the gate: a change can never make things worse on
     data it wasn't tuned on).
The TEST split is touched once, at the very end, for the number you report.
"""
import json
import time
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

from ..search.tokenize import tokenize
from .evalset import split_of
from .metrics import evaluate


def learn_expansions(index, items, failures, cfg, max_terms=3):
    """Words the questions use -> identifier words the right code uses, learned from misses."""
    by_id = {it["id"]: it for it in items}
    min_support = 2 if len(failures) >= 6 else 1
    n = max(len(index.chunks), 1)
    pairs = Counter()
    for f in failures:
        it = by_id[f["id"]]
        q = set(tokenize(it["question"]))
        gold = [c for c in index.chunks if any(c.overlaps(g["path"], g["start"], g["end"]) for g in it["gold"])]
        answer_words = set().union(*(tokenize(f"{c.path} {c.name}") for c in gold)) if gold else set()
        for qt in q:
            for gt in answer_words - q:
                pairs[(qt, gt)] += 1
    exp = defaultdict(list, {k: list(v) for k, v in cfg.expansions.items()})
    for (qt, gt), count in pairs.most_common():
        if count < min_support or index.bm25.df(gt) > 0.5 * n or index.bm25.df(qt) > 0.5 * n:
            continue                                  # too rare to trust, or too common to help
        if gt not in exp[qt] and len(exp[qt]) < max_terms:
            exp[qt].append(gt)
    return dict(exp)


def candidates(index, items, failures, cfg, llm=None):
    out = []
    exp = learn_expansions(index, items, failures, cfg)
    if exp != cfg.expansions:
        out.append(("learned query expansions", replace(cfg, expansions=exp)))
    for w in (0.5, 2.0):
        out.append((f"BM25 weight x{w}", replace(cfg, bm25_weight=cfg.bm25_weight * w)))
        out.append((f"vector weight x{w}", replace(cfg, dense_weight=cfg.dense_weight * w)))
    for w in (0.0, 1.0, 2.0):
        if w != cfg.name_weight:
            out.append((f"name-match weight {w}", replace(cfg, name_weight=w)))
    for k in (20, 120):
        if k != cfg.rrf_k:
            out.append((f"fusion constant {k}", replace(cfg, rrf_k=k)))
    if llm is not None:
        for mode in ("multi", "hyde"):
            if mode != getattr(cfg, "rewrite", "none"):
                out.append((f"query rewriting: {mode}", replace(cfg, rewrite=mode)))
    return out


def improve(index, items, cfg, llm=None, rounds=3, metric="mrr", min_gain=0.005, log_path=None):
    train = [i for i in items if split_of(i["id"]) == "train"]
    dev = [i for i in items if split_of(i["id"]) == "dev"]
    current = cfg
    dev_score = evaluate(index, dev, current, llm)[metric]
    train_eval = evaluate(index, train, current, llm)
    history = [{"round": 0, "change": "baseline", "train": train_eval[metric], "dev": dev_score, "promoted": True,
                "failures": dict(Counter(p["diagnosis"] for p in train_eval["per_item"]))}]
    for r in range(1, rounds + 1):
        failures = [p for p in train_eval["per_item"] if p["diagnosis"] != "ok" or (p["rank"] or 99) > 1]
        scored = []
        for name, cand in candidates(index, items, failures, current, llm):
            scored.append((evaluate(index, train, cand, llm)[metric], name, cand))
        scored.sort(key=lambda x: -x[0])
        best = None
        for tr, name, cand in scored[:3]:
            d = evaluate(index, dev, cand, llm)[metric]
            if d > dev_score + min_gain and (best is None or d > best[0]):
                best = (d, name, cand, tr)
        if best is None:
            history.append({"round": r, "change": "nothing beat the current setup on dev", "train": train_eval[metric],
                            "dev": dev_score, "promoted": False})
            break
        dev_score, name, current, _ = best
        train_eval = evaluate(index, train, current, llm)
        history.append({"round": r, "change": name, "train": train_eval[metric], "dev": dev_score, "promoted": True,
                        "failures": dict(Counter(p["diagnosis"] for p in train_eval["per_item"]))})
    if log_path:
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": time.strftime("%Y-%m-%d %H:%M"), "history": history,
                                "final_config": current.to_dict()}) + "\n")
    return current, history


def report(history, test_before=None, test_after=None, metric="mrr"):
    lines = ["| Round | Change | Train " + metric.upper() + " | Dev " + metric.upper() + " | Promoted |",
             "| --- | --- | --- | --- | --- |"]
    for h in history:
        lines.append(f"| {h['round']} | {h['change']} | {h['train']:.3f} | {h['dev']:.3f} | {'yes' if h['promoted'] else 'no'} |")
    if test_before is not None:
        lines += ["", f"Held-out test {metric.upper()}: {test_before:.3f} -> **{test_after:.3f}** (measured once, after tuning)"]
    return "\n".join(lines)
