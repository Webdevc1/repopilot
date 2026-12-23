"""Evaluation sets: questions whose correct answer is a known piece of code.

  from_llm        the LLM reads a function and writes a question a newcomer might ask about it,
                  WITHOUT naming it. Realistic and hard. (Use this for real numbers.)
  from_docstrings no LLM: turns docstrings into questions. Easy (the words overlap), but free.

Every item has a fixed split from a hash of its id: 60% train, 20% dev, 20% test. The
improvement loop learns only from train, uses dev to decide, and test is reported once.
"""
import hashlib
import json
import random
from pathlib import Path

from ..repo.files import DISPLAY, language

GENERATE_PROMPT = """Here is code from {path} in a {lang} project:

```{fence}
{code}
```

Write ONE question that a developer new to this codebase might ask, whose answer is this code.
Describe the behavior; do NOT use the function, class, variable or file names. Reply with the question only."""


def split_of(item_id: str) -> str:
    h = int(hashlib.sha1(item_id.encode()).hexdigest()[:8], 16) % 10
    return "train" if h < 6 else "dev" if h < 8 else "test"


def _item(c, question, source):
    return {"id": c.id, "question": question, "gold": [{"path": c.path, "start": c.start, "end": c.end}],
            "source": source, "split": split_of(c.id)}


def from_docstrings(index, max_items=400):
    items, seen = [], set()
    for c in index.chunks:
        if c.kind in ("function", "method", "class") and len(c.doc.split()) >= 3:
            d = c.doc.rstrip(".").strip()
            q = f"Where in the code do we {d[0].lower() + d[1:]}?"
            if q not in seen:
                seen.add(q)
                items.append(_item(c, q, "docstring"))
    return items[:max_items]


def from_llm(index, llm, n=150, seed=0, min_lines=4):
    pool = [c for c in index.chunks if c.kind in ("function", "method", "class") and c.end - c.start + 1 >= min_lines]
    random.Random(seed).shuffle(pool)
    items = []
    for c in pool[:n]:
        lang = language(c.path)
        prompt = GENERATE_PROMPT.format(path=c.path, code=c.text[:4000], lang=DISPLAY.get(lang, "software"),
                                        fence=lang if lang in DISPLAY else "")
        q = llm.chat([{"role": "user", "content": prompt}],
                     temperature=0, max_tokens=120).strip().strip('"')
        if q:
            items.append(_item(c, q, "llm"))
    return items


def save(items, path):
    Path(path).write_text("\n".join(json.dumps(i) for i in items) + "\n", encoding="utf-8")


def load(path):
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
