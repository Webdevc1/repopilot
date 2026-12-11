import textwrap

from repopilot.ask.evalset import from_docstrings, split_of
from repopilot.ask.improve import improve, learn_expansions
from repopilot.ask.metrics import evaluate
from repopilot.ask.rag import AskConfig, answer, retrieve
from repopilot.llm import FakeLLM
from repopilot.search.index import RepoIndex

from conftest import write


def test_answer_cites_real_sources(shop):
    idx = RepoIndex.build(shop, max_lines=8)
    llm = FakeLLM(lambda msgs: "Coupons reduce the amount in apply_discount [1].")
    a = answer(idx, "How are coupons applied?", llm, AskConfig(top_k=3))
    assert a.cited == [1] and a.sources[0].name == "apply_discount"
    assert "shop/pricing.py" in a.render()
    assert "apply_discount" in llm.calls[0][0]["content"]        # the code was in the prompt


def test_multi_query_rewriting_is_used(shop):
    idx = RepoIndex.build(shop, max_lines=8)
    llm = FakeLLM(["getUserByEmail\nfind user email\nlookup account"])
    top = retrieve(idx, "who is this person logging in?", AskConfig(top_k=2, rewrite="multi"), llm)
    assert top[0].name == "getUserByEmail"


def test_docstring_evalset_and_metrics(shop):
    idx = RepoIndex.build(shop, max_lines=8)
    items = from_docstrings(idx)
    assert len(items) >= 5 and {i["split"] for i in items} <= {"train", "dev", "test"}
    m = evaluate(idx, items, AskConfig(top_k=3))
    assert m["recall@k"] >= 0.8 and 0 < m["mrr"] <= 1


def vocabulary_gap_repo(tmp_path):
    """The code says purge/fetch/stash; questions say delete/get/save. Keyword search struggles."""
    nouns = ["cache", "session", "user", "file", "token", "order", "invoice", "report", "ticket", "profile",
             "photo", "comment", "payment", "address", "coupon", "booking", "message", "device", "playlist", "review"]
    body = []
    for n in nouns:
        body += [f"def create_{n}(store, key, value):\n    \"\"\"Create a {n}.\"\"\"\n    store[key] = value\n",
                 f"def describe_{n}(store, key):\n    \"\"\"Describe a {n}.\"\"\"\n    return repr(store.get(key))\n",
                 f"def purge_{n}(store, key):\n    store.pop(key, None)\n"]
    root = write(tmp_path / "gap", {"app/store.py": "\n\n".join(body)})
    idx = RepoIndex.build(root)
    items = []
    for c in idx.chunks:
        if c.name.startswith("purge_"):
            noun = c.name.split("_", 1)[1]
            items.append({"id": c.id, "question": f"How do we delete a {noun}?",
                          "gold": [{"path": c.path, "start": c.start, "end": c.end}]})
    return idx, items


def test_expansions_are_learned_from_failures(tmp_path):
    idx, items = vocabulary_gap_repo(tmp_path)
    cfg = AskConfig(top_k=1)
    failures = [p for p in evaluate(idx, items, cfg)["per_item"] if p["diagnosis"] != "ok"]
    exp = learn_expansions(idx, items, failures, cfg)
    assert "purge" in exp.get("delete", [])


def test_improvement_loop_promotes_only_what_helps_on_dev(tmp_path):
    idx, items = vocabulary_gap_repo(tmp_path)
    assert {split_of(i["id"]) for i in items} >= {"train", "dev"}
    cfg = AskConfig(top_k=1)
    final, history = improve(idx, items, cfg, rounds=3, log_path=tmp_path / "runs.jsonl")
    assert history[0]["change"] == "baseline"
    promoted = [h for h in history[1:] if h["promoted"]]
    assert any(h["change"] == "learned query expansions" for h in promoted)
    assert history[-1]["dev"] > history[0]["dev"] or promoted[-1]["dev"] > history[0]["dev"]
    test = [i for i in items if split_of(i["id"]) == "test"]
    if test:                                      # learned on train, checked on dev, still helps on test
        assert evaluate(idx, test, final)["mrr"] >= evaluate(idx, test, cfg)["mrr"]
    assert (tmp_path / "runs.jsonl").exists()


def test_gate_keeps_current_setup_when_nothing_helps(shop):
    idx = RepoIndex.build(shop, max_lines=8)
    items = from_docstrings(idx)
    final, history = improve(idx, items, AskConfig(top_k=3), rounds=2)
    assert all(not h["promoted"] for h in history[1:])
    assert final == AskConfig(top_k=3)
