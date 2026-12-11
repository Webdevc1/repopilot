from repopilot.llm import FakeLLM, extract_json
from repopilot.repo.chunker import chunk_python
from repopilot.repo.symbols import RepoMap
from repopilot.search.index import RepoIndex, SearchConfig
from repopilot.search.tokenize import tokenize


def test_tokenizer_understands_identifiers():
    assert {"get", "user", "email"} <= set(tokenize("getUserByEmail"))
    assert {"user", "email"} <= set(tokenize("get_user_by_email"))
    assert "getuserbyemail" in tokenize("getUserByEmail")


def test_python_chunks_follow_the_syntax_tree(shop):
    src = (shop / "shop/cart.py").read_text()
    chunks = chunk_python("shop/cart.py", src)
    kinds = {(c.kind, c.name) for c in chunks}
    assert ("class", "Cart") in kinds and ("module", "") in kinds
    small = chunk_python("shop/cart.py", src, max_lines=8)     # force the class to be split into methods
    names = {c.name for c in small}
    assert {"Cart.add_item", "Cart.remove_item", "Cart.total"} <= names
    total = next(c for c in small if c.name == "Cart.total")
    assert total.text.lstrip().startswith("def total") and "round(" in total.text


def test_hybrid_search_finds_the_right_function(shop):
    idx = RepoIndex.build(shop, max_lines=8)
    cases = {"where is the discount from a coupon applied": "apply_discount",
             "find a user by their email address": "getUserByEmail",
             "hash a password": "hash_password",
             "remove an item from the cart": "Cart.remove_item"}
    for query, name in cases.items():
        top = idx.search(query, SearchConfig(top_k=3))
        assert name in [c.name for c in top], (query, [c.name for c in top])


def test_index_round_trip(shop):
    idx = RepoIndex.build(shop)
    idx.save()
    again = RepoIndex.load(shop)
    assert [c.id for c in again.chunks] == [c.id for c in idx.chunks]
    assert again.search("hash a password")[0].name == idx.search("hash a password")[0].name


def test_repo_map_ranks_shared_code_higher(shop):
    m = RepoMap(shop)
    assert m.rank["shop/pricing.py"] > m.rank["shop/users.py"]     # cart.py uses pricing.py
    assert "def apply_discount(amount, coupon)" in m.render()


def test_extract_json_handles_fences_and_prose():
    assert extract_json('I will read it.\n```json\n{"tool": "read_file", "args": {"path": "a.py"}}\n```') == \
        {"tool": "read_file", "args": {"path": "a.py"}}
    assert extract_json('Sure: {"tool": "finish", "args": {}} done') == {"tool": "finish", "args": {}}
    assert extract_json("no json here") is None


def test_fake_llm_scripts_replies():
    llm = FakeLLM(["one", "two"])
    assert llm.chat([]) == "one" and llm.chat([]) == "two" and llm.usage["calls"] == 2
