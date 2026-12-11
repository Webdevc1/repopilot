"""Benchmark tasks: a repo with a bug, an issue describing it, and HIDDEN tests.

The agent sees the repo and the issue (and the visible tests, if any). The hidden tests are
added only after the agent finishes; the task counts as resolved if they pass. This is how
SWE-bench scores, so "resolved %" here means the same thing.

A task on disk is a folder:  task.json  {"id", "issue", "test_cmd", "hidden_tests": {path: text}}
                             repo/      the code before the fix
"""
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Task:
    id: str
    issue: str
    test_cmd: str
    hidden_tests: dict
    files: dict = field(default_factory=dict)        # path -> text (builtin tasks)
    repo_dir: str | None = None                      # or a folder (mined tasks)
    solution: dict = field(default_factory=dict)     # path -> fixed text (reference fix, for self-checks)

    def materialize(self, dest):
        dest = Path(dest)
        if self.repo_dir:
            shutil.copytree(self.repo_dir, dest, dirs_exist_ok=True)
        for p, text in self.files.items():
            (dest / p).parent.mkdir(parents=True, exist_ok=True)
            (dest / p).write_text(text, encoding="utf-8")
        return dest

    def save(self, folder):
        folder = Path(folder)
        self.materialize(folder / "repo")
        meta = {"id": self.id, "issue": self.issue, "test_cmd": self.test_cmd, "hidden_tests": self.hidden_tests,
                "solution": self.solution}
        (folder / "task.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")


def load_tasks(path):
    """A folder of task folders, or one task folder."""
    path = Path(path)
    folders = [path] if (path / "task.json").exists() else sorted(p for p in path.iterdir() if (p / "task.json").exists())
    out = []
    for f in folders:
        meta = json.loads((f / "task.json").read_text(encoding="utf-8"))
        out.append(Task(meta["id"], meta["issue"], meta["test_cmd"], meta["hidden_tests"], repo_dir=str(f / "repo"),
                        solution=meta.get("solution", {})))
    return out


def _t(id, issue, files, hidden, solution, test_cmd="pytest -q"):
    return Task(id, issue, test_cmd, hidden, files, None, solution)


BUILTIN = [
    _t("paginate-off-by-one",
       "paginate(items, page=1, per_page=10) skips the first page: page 1 returns items 10-19. Pages are 1-based.",
       {"webapp/pagination.py": "def paginate(items, page=1, per_page=10):\n    \"\"\"Return the given 1-based page of items.\"\"\"\n    start = page * per_page\n    return items[start:start + per_page]\n\n\ndef page_count(n_items, per_page=10):\n    return (n_items + per_page - 1) // per_page\n"},
       {"tests/test_pagination_hidden.py": "from webapp.pagination import paginate, page_count\n\n\ndef test_first_page():\n    assert paginate(list(range(25)), 1, 10) == list(range(10))\n\n\ndef test_last_page():\n    assert paginate(list(range(25)), 3, 10) == [20, 21, 22, 23, 24]\n\n\ndef test_count():\n    assert page_count(25) == 3 and page_count(0) == 0\n"},
       {"webapp/pagination.py": "def paginate(items, page=1, per_page=10):\n    \"\"\"Return the given 1-based page of items.\"\"\"\n    start = (page - 1) * per_page\n    return items[start:start + per_page]\n\n\ndef page_count(n_items, per_page=10):\n    return (n_items + per_page - 1) // per_page\n"}),

    _t("parse-duration-units",
       "parse_duration('1h30m') should return 5400 but raises ValueError. It should accept any combination of h, m and s, like '2h', '45s', '1m30s', '1h2m3s'.",
       {"timeutil/duration.py": "def parse_duration(text):\n    \"\"\"'90s' -> 90, '2m' -> 120.\"\"\"\n    text = text.strip()\n    if text.endswith('s'):\n        return int(text[:-1])\n    if text.endswith('m'):\n        return int(text[:-1]) * 60\n    raise ValueError(f'bad duration: {text}')\n"},
       {"tests/test_duration_hidden.py": "import pytest\nfrom timeutil.duration import parse_duration\n\n\n@pytest.mark.parametrize('text,expected', [('90s', 90), ('2m', 120), ('2h', 7200), ('1h30m', 5400), ('1m30s', 90), ('1h2m3s', 3723), (' 5m ', 300)])\ndef test_parse(text, expected):\n    assert parse_duration(text) == expected\n\n\n@pytest.mark.parametrize('bad', ['', 'abc', '5x', 'h'])\ndef test_bad(bad):\n    with pytest.raises(ValueError):\n        parse_duration(bad)\n"},
       {"timeutil/duration.py": "import re\n\n_PART = re.compile(r'(\\d+)([hms])')\n_UNITS = {'h': 3600, 'm': 60, 's': 1}\n\n\ndef parse_duration(text):\n    \"\"\"'90s' -> 90, '2m' -> 120, '1h30m' -> 5400.\"\"\"\n    text = text.strip()\n    if not text or not re.fullmatch(r'(\\d+[hms])+', text):\n        raise ValueError(f'bad duration: {text}')\n    return sum(int(n) * _UNITS[u] for n, u in _PART.findall(text))\n"}),

    _t("mutable-default-tags",
       "Tags leak between posts: Post('a').add_tag('x') makes a brand-new Post('b') also have tag 'x'.",
       {"blog/post.py": "class Post:\n    def __init__(self, title, tags=[]):\n        self.title = title\n        self.tags = tags\n\n    def add_tag(self, tag):\n        if tag not in self.tags:\n            self.tags.append(tag)\n        return self\n"},
       {"tests/test_post_hidden.py": "from blog.post import Post\n\n\ndef test_tags_not_shared():\n    Post('a').add_tag('x')\n    assert Post('b').tags == []\n\n\ndef test_given_tags_kept():\n    assert Post('c', ['y']).add_tag('z').tags == ['y', 'z']\n\n\ndef test_no_duplicates():\n    assert Post('d').add_tag('q').add_tag('q').tags == ['q']\n"},
       {"blog/post.py": "class Post:\n    def __init__(self, title, tags=None):\n        self.title = title\n        self.tags = list(tags) if tags else []\n\n    def add_tag(self, tag):\n        if tag not in self.tags:\n            self.tags.append(tag)\n        return self\n"}),

    _t("leap-year-century",
       "is_leap(1900) returns True but 1900 was not a leap year. Use the Gregorian rules.",
       {"cal/dates.py": "def is_leap(year):\n    return year % 4 == 0\n\n\ndef days_in_february(year):\n    return 29 if is_leap(year) else 28\n"},
       {"tests/test_dates_hidden.py": "from cal.dates import is_leap, days_in_february\n\n\ndef test_rules():\n    assert is_leap(2024) and is_leap(2000) and is_leap(1600)\n    assert not is_leap(1900) and not is_leap(2100) and not is_leap(2023)\n\n\ndef test_february():\n    assert days_in_february(1900) == 28 and days_in_february(2000) == 29\n"},
       {"cal/dates.py": "def is_leap(year):\n    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)\n\n\ndef days_in_february(year):\n    return 29 if is_leap(year) else 28\n"}),

    _t("deep-merge-nested",
       "config.merge(defaults, overrides) loses nested defaults: merging {'db': {'host': 'h', 'port': 1}} with {'db': {'port': 2}} gives {'db': {'port': 2}} instead of {'db': {'host': 'h', 'port': 2}}. It also must not modify its inputs.",
       {"settings/config.py": "def merge(defaults, overrides):\n    \"\"\"Overrides win; nested dicts are merged.\"\"\"\n    result = defaults\n    result.update(overrides)\n    return result\n\n\ndef load(overrides=None):\n    return merge({'debug': False, 'db': {'host': 'localhost', 'port': 5432}}, overrides or {})\n"},
       {"tests/test_config_hidden.py": "from settings.config import merge, load\n\n\ndef test_nested():\n    assert merge({'db': {'host': 'h', 'port': 1}}, {'db': {'port': 2}}) == {'db': {'host': 'h', 'port': 2}}\n\n\ndef test_deep():\n    assert merge({'a': {'b': {'c': 1, 'd': 2}}}, {'a': {'b': {'d': 3}}, 'e': 4}) == {'a': {'b': {'c': 1, 'd': 3}}, 'e': 4}\n\n\ndef test_inputs_untouched():\n    d, o = {'x': {'y': 1}}, {'x': {'z': 2}}\n    merge(d, o)\n    assert d == {'x': {'y': 1}} and o == {'x': {'z': 2}}\n\n\ndef test_non_dict_override():\n    assert merge({'a': {'b': 1}}, {'a': 5}) == {'a': 5}\n\n\ndef test_load():\n    assert load({'db': {'port': 1}})['db'] == {'host': 'localhost', 'port': 1}\n"},
       {"settings/config.py": "def merge(defaults, overrides):\n    \"\"\"Overrides win; nested dicts are merged.\"\"\"\n    result = dict(defaults)\n    for k, v in overrides.items():\n        if isinstance(v, dict) and isinstance(result.get(k), dict):\n            result[k] = merge(result[k], v)\n        else:\n            result[k] = v\n    return result\n\n\ndef load(overrides=None):\n    return merge({'debug': False, 'db': {'host': 'localhost', 'port': 5432}}, overrides or {})\n"}),

    _t("slugify-punctuation",
       "slugify('Hello, World!') returns 'hello,-world!'. Slugs must contain only lowercase letters, digits and single dashes, with no leading or trailing dash.",
       {"textkit/slug.py": "def slugify(title):\n    return title.lower().replace(' ', '-')\n"},
       {"tests/test_slug_hidden.py": "from textkit.slug import slugify\n\n\ndef test_basic():\n    assert slugify('Hello, World!') == 'hello-world'\n\n\ndef test_spaces_and_dashes():\n    assert slugify('  Many   spaces -- here ') == 'many-spaces-here'\n\n\ndef test_digits():\n    assert slugify('Top 10 Tips (2024)') == 'top-10-tips-2024'\n\n\ndef test_empty():\n    assert slugify('!!!') == ''\n"},
       {"textkit/slug.py": "import re\n\n\ndef slugify(title):\n    return re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-')\n"}),

    _t("lru-recency",
       "LRUCache evicts the wrong key: after cache.get('a'), 'a' should be the most recently used, but it still gets evicted first when the cache is full.",
       {"kv/lru.py": "from collections import OrderedDict\n\n\nclass LRUCache:\n    def __init__(self, capacity):\n        self.capacity = capacity\n        self.data = OrderedDict()\n\n    def get(self, key, default=None):\n        return self.data.get(key, default)\n\n    def put(self, key, value):\n        self.data[key] = value\n        if len(self.data) > self.capacity:\n            self.data.popitem(last=False)\n"},
       {"tests/test_lru_hidden.py": "from kv.lru import LRUCache\n\n\ndef test_get_refreshes():\n    c = LRUCache(2)\n    c.put('a', 1); c.put('b', 2)\n    assert c.get('a') == 1\n    c.put('c', 3)\n    assert c.get('b') is None and c.get('a') == 1 and c.get('c') == 3\n\n\ndef test_put_existing_refreshes():\n    c = LRUCache(2)\n    c.put('a', 1); c.put('b', 2); c.put('a', 10); c.put('c', 3)\n    assert c.get('a') == 10 and c.get('b') is None\n\n\ndef test_missing_default():\n    assert LRUCache(1).get('zz', 'd') == 'd'\n"},
       {"kv/lru.py": "from collections import OrderedDict\n\n\nclass LRUCache:\n    def __init__(self, capacity):\n        self.capacity = capacity\n        self.data = OrderedDict()\n\n    def get(self, key, default=None):\n        if key not in self.data:\n            return default\n        self.data.move_to_end(key)\n        return self.data[key]\n\n    def put(self, key, value):\n        self.data[key] = value\n        self.data.move_to_end(key)\n        if len(self.data) > self.capacity:\n            self.data.popitem(last=False)\n"}),

    _t("invoice-rounding-cross-file",
       "Invoice totals are off by a cent: an invoice with three items at 0.335 each shows 1.00 instead of 1.01. Money should be rounded half-up to cents, once, on the final total.",
       {"billing/money.py": "def to_cents(amount):\n    \"\"\"Convert a float amount to integer cents.\"\"\"\n    return int(amount * 100)\n",
        "billing/invoice.py": "from .money import to_cents\n\n\nclass Invoice:\n    def __init__(self):\n        self.items = []\n\n    def add(self, name, price, qty=1):\n        self.items.append((name, price, qty))\n\n    def total_cents(self):\n        return sum(to_cents(price) * qty for _, price, qty in self.items)\n\n    def total_display(self):\n        c = self.total_cents()\n        return f'{c // 100}.{c % 100:02d}'\n",
        "billing/__init__.py": ""},
       {"tests/test_invoice_hidden.py": "from billing.invoice import Invoice\nfrom billing.money import to_cents\n\n\ndef test_half_up():\n    assert to_cents(0.125) == 13 and to_cents(2.675) == 268 and to_cents(1.0) == 100\n\n\ndef test_invoice_total():\n    inv = Invoice()\n    inv.add('pen', 0.335, 3)\n    assert inv.total_display() == '1.01'\n\n\ndef test_simple():\n    inv = Invoice()\n    inv.add('a', 2.5); inv.add('b', 0.25, 2)\n    assert inv.total_cents() == 300\n"},
       {"billing/money.py": "from decimal import Decimal, ROUND_HALF_UP\n\n\ndef to_cents(amount):\n    \"\"\"Convert an amount to integer cents, rounding half-up.\"\"\"\n    return int((Decimal(str(amount)) * 100).quantize(Decimal('1'), rounding=ROUND_HALF_UP))\n",
        "billing/invoice.py": "from decimal import Decimal\n\nfrom .money import to_cents\n\n\nclass Invoice:\n    def __init__(self):\n        self.items = []\n\n    def add(self, name, price, qty=1):\n        self.items.append((name, price, qty))\n\n    def total_cents(self):\n        return to_cents(sum(Decimal(str(price)) * qty for _, price, qty in self.items))\n\n    def total_display(self):\n        c = self.total_cents()\n        return f'{c // 100}.{c % 100:02d}'\n"}),
]
