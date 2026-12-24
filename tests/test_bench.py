import json
import shutil
import subprocess

import pytest

from repopilot.bench.mine import mine
from repopilot.bench.run import run_bench, self_check
from repopilot.bench.swebench import write_predictions
from repopilot.bench.tasks import BUILTIN, load_tasks
from repopilot.llm import FakeLLM

from conftest import write


def test_builtin_tasks_are_valid():
    """Every hidden test fails on the buggy code and passes with the reference fix."""
    for tid, before, after, out in self_check(BUILTIN, docker=False):
        assert not before, f"{tid}: hidden tests already pass before the fix"
        assert after, f"{tid}: reference fix doesn't pass:\n{out}"


def oracle(messages):
    """Pretends to be a perfect model: writes the reference fix, then finishes."""
    task = next(t for t in BUILTIN if t.issue in messages[1]["content"])
    done = sum(m["role"] == "assistant" for m in messages)
    files = list(task.solution.items())
    if done < len(files):
        p, text = files[done]
        return json.dumps({"thought": "fix", "tool": "write_file", "args": {"path": p, "content": text}})
    return json.dumps({"thought": "done", "tool": "finish", "args": {"summary": "fixed"}})


def test_run_bench_scores_hidden_tests(tmp_path):
    tasks = BUILTIN[:3] + [BUILTIN[-1]]
    rows = run_bench(tasks, FakeLLM(oracle), out_dir=tmp_path / "good", docker=False, log=lambda *_: None)
    assert all(r["resolved"] for r in rows)
    assert "Resolved: 4/4 (100%)" in (tmp_path / "good/summary.md").read_text()
    assert "tests/test_" not in rows[0]["patch"]                       # hidden tests aren't part of the patch
    lazy = FakeLLM(lambda m: json.dumps({"tool": "finish", "args": {"summary": "nothing to do"}}))
    rows = run_bench(tasks[:2], lazy, out_dir=tmp_path / "lazy", docker=False, log=lambda *_: None)
    assert not any(r["resolved"] for r in rows)
    preds = write_predictions(rows, tmp_path / "preds.jsonl")
    assert json.loads(open(preds).readline())["instance_id"] == tasks[0].id


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                   capture_output=True)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_mine_tasks_from_git_history(tmp_path):
    repo = write(tmp_path / "proj", {
        "cal/dates.py": "def is_leap(y):\n    return y % 4 == 0\n",
        "tests/test_dates.py": "from cal.dates import is_leap\n\n\ndef test_basic():\n    assert is_leap(2024)\n",
    })
    git(repo, "init", "-q")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "initial")
    (repo / "README.md").write_text("typo fixed\n")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "fix typo in readme")             # no tests: skipped
    (repo / "cal/dates.py").write_text("def is_leap(y):\n    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)\n")
    (repo / "tests/test_dates.py").write_text("from cal.dates import is_leap\n\n\ndef test_basic():\n    assert is_leap(2024)\n\n\ndef test_century():\n    assert not is_leap(1900) and is_leap(2000)\n")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "Fix leap years for centuries", "-m", "1900 is not a leap year.")
    (repo / "cal/dates.py").write_text("def is_leap(y):\n    \"\"\"Gregorian.\"\"\"\n    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)\n")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "docs: add docstring")
    made = mine(repo, tmp_path / "tasks", validate=True)
    assert len(made) == 1
    (task,) = load_tasks(tmp_path / "tasks")
    assert task.issue.startswith("Fix leap years") and "1900" in task.issue
    assert task.test_cmd == "pytest -q tests/test_dates.py"
    assert "y % 4 == 0\n" in (tmp_path / "tasks" / task.id / "repo/cal/dates.py").read_text()   # the buggy version
    (tid, before, after, _), = self_check([task], docker=False)
    assert not before and after


def test_summary_says_when_replies_came_from_the_cache():
    from repopilot.bench.run import summary
    row = {"id": "t", "resolved": True, "steps": 3, "seconds": 1.0,
           "usage": {"calls": 1, "cached": 2, "prompt_tokens": 10, "completion_tokens": 5}}
    assert "reused from the cache: 2 of 3" in summary([row])
    row["usage"]["cached"] = 0
    assert "cache" not in summary([row])
