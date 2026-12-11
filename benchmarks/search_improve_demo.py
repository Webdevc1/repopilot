"""Self-improving search, end to end, with no LLM needed.

    python benchmarks/search_improve_demo.py <repo> [<repo> ...] [--k 5] [--rounds 4]

Builds the index, makes questions from docstrings, runs the improvement loop (learn on train,
promote only on dev), and reports the held-out test split once at the end.

Docstring questions share words with the code, so they are EASY for keyword search. For the
numbers you put on your resume, use LLM-written questions instead:
    python -m repopilot evalset <repo> --llm --out ev.jsonl
    python -m repopilot improve <repo> --evalset ev.jsonl --with-llm
"""
import argparse
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from repopilot.ask.evalset import from_docstrings, split_of  # noqa: E402
from repopilot.ask.improve import improve, report  # noqa: E402
from repopilot.ask.metrics import evaluate  # noqa: E402
from repopilot.ask.rag import AskConfig  # noqa: E402
from repopilot.search.index import RepoIndex  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("repos", nargs="+")
    p.add_argument("--k", type=int, default=5)
    p.add_argument("--rounds", type=int, default=4)
    p.add_argument("--max-items", type=int, default=400)
    a = p.parse_args()
    for repo in a.repos:
        t = time.time()
        idx = RepoIndex.build(repo)
        items = from_docstrings(idx, max_items=a.max_items)
        splits = Counter(split_of(i["id"]) for i in items)
        print(f"\n## {repo}\n{len(idx.chunks)} chunks, {len(items)} questions "
              f"(train {splits['train']} / dev {splits['dev']} / test {splits['test']}), indexed in {time.time() - t:.1f}s\n")
        start = AskConfig(top_k=a.k)
        final, history = improve(idx, items, start, rounds=a.rounds)
        test = [i for i in items if split_of(i["id"]) == "test"]
        before, after = evaluate(idx, test, start), evaluate(idx, test, final)
        print(report(history, before["mrr"], after["mrr"]))
        print(f"Held-out test recall@{a.k}: {before['recall@k']:.3f} -> {after['recall@k']:.3f}, "
              f"hit@1: {before['hit@1']:.3f} -> {after['hit@1']:.3f}")


if __name__ == "__main__":
    main()
