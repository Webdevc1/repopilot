import json
import shutil
import subprocess

import pytest

from repopilot.cli import main
from repopilot.llm import FakeLLM
from repopilot.pipeline import run_pipeline

from conftest import write
from test_agent import BUGGY, act

APP = {
    "web/app.py": "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route('/greet')\ndef greet():\n    return 'hello ' + request.args.get('name', 'x')\n",
    "tests/test_app.py": "def test_nothing():\n    assert True\n",
}


def good_llm():
    return FakeLLM([act("edit", path="stats/mean.py", old="return total / (len(xs) + 1)", new="return total / len(xs)"),
                    act("run", command="pytest -q"), act("finish", summary="divide by len(xs)")])


def test_pipeline_writes_pr(tmp_path):
    repo = write(tmp_path / "r", BUGGY)
    r = run_pipeline(repo, "average() is wrong\nIt adds one to the length.", good_llm(), "pytest -q",
                     out_dir=tmp_path / "out", docker=False)
    assert r["ok"] and r["passed"] and not r["security"]["new"]
    md = (tmp_path / "out/PR.md").read_text()
    assert md.startswith("## average() is wrong") and "| Tests | PASSED |" in md and "+    return total / len(xs)" in md
    assert "len(xs) + 1" in (repo / "stats/mean.py").read_text()            # not applied without apply=True


def test_pipeline_blocks_new_vulnerability(tmp_path):
    repo = write(tmp_path / "r", APP)
    llm = FakeLLM([act("edit", path="web/app.py", old="    return 'hello ' + request.args.get('name', 'x')",
                       new="    os.system('echo ' + request.args.get('name', 'x'))\n    return 'ok'"),
                   act("run", command="pytest -q"),
                   act("finish", summary="log the name")])
    r = run_pipeline(repo, "log visitor names", llm, "pytest -q", out_dir=tmp_path / "out", docker=False)
    assert r["passed"] and not r["ok"]
    assert any("CWE-78" in x for x in r["security"]["new"])
    assert "BLOCKED, introduces" in (tmp_path / "out/PR.md").read_text()


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          check=True, capture_output=True, text=True).stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_pipeline_apply_commits_on_branch(tmp_path, monkeypatch):
    repo = write(tmp_path / "r", BUGGY)
    git(repo, "init", "-q"); git(repo, "add", "-A"); git(repo, "commit", "-qm", "init")
    monkeypatch.setenv("GIT_AUTHOR_NAME", "t"); monkeypatch.setenv("GIT_AUTHOR_EMAIL", "t@t")
    monkeypatch.setenv("GIT_COMMITTER_NAME", "t"); monkeypatch.setenv("GIT_COMMITTER_EMAIL", "t@t")
    r = run_pipeline(repo, "Fix average", good_llm(), "pytest -q", out_dir=tmp_path / "out", apply=True, docker=False)
    assert r["branch"] == "repopilot/fix-average"
    assert git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip() == "repopilot/fix-average"
    assert "Fix average" in git(repo, "log", "-1", "--format=%B")
    assert "return total / len(xs)" in (repo / "stats/mean.py").read_text()


def test_cli_search_scan_improve_bench(tmp_path, shop, capsys):
    assert main(["search", str(shop), "apply a coupon discount", "-k", "2"]) == 0
    assert "apply_discount" in capsys.readouterr().out.splitlines()[0]

    sarif = tmp_path / "out.sarif"
    assert main(["scan", "tests/scan_cases", "--sarif", str(sarif), "--fail-on-findings"]) == 1
    assert "18 finding(s)" in capsys.readouterr().out and json.loads(sarif.read_text())["version"] == "2.1.0"

    ev = tmp_path / "ev.jsonl"
    main(["evalset", str(shop), "--out", str(ev)])
    main(["improve", str(shop), "--evalset", str(ev), "-k", "3", "--rounds", "1"])
    out = capsys.readouterr().out
    assert "| 0 | baseline |" in out and (shop / ".repopilot/search_config.json").exists()

    main(["scan-bench", "--corpus", "benchmarks/scan_corpus", "--tools", ""])
    assert "| RepoPilot (taint analysis) | 19 | 17 | 2 | 1 |" in capsys.readouterr().out

    main(["bench", "--check", "--only", "leap-year-century,lru-recency"])
    out = capsys.readouterr().out
    assert out.count("ok ") == 2 and "BAD" not in out
