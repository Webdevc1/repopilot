import json

import pytest

from repopilot.agent.loop import Agent, AgentConfig, best_of_n, compact
from repopilot.agent.tools import Tools, fuzzy_find
from repopilot.agent.workspace import CommandRefused, Workspace
from repopilot.llm import FakeLLM

from conftest import write

BUGGY = {
    "stats/mean.py": "def average(xs):\n    \"\"\"Arithmetic mean.\"\"\"\n    total = 0\n    for x in xs:\n        total += x\n    return total / (len(xs) + 1)\n",
    "tests/test_mean.py": "from stats.mean import average\n\n\ndef test_average():\n    assert average([2, 4, 6]) == 4\n",
}


def act(tool, **args):
    return json.dumps({"thought": f"use {tool}", "tool": tool, "args": args})


def test_workspace_isolated_and_diff(tmp_path):
    repo = write(tmp_path / "r", BUGGY)
    with Workspace(repo, docker=False) as ws:
        ws.write("stats/mean.py", ws.read("stats/mean.py").replace("len(xs) + 1", "len(xs)"))
        ws.write("NEW.md", "hi\n")
        d = ws.diff()
        assert "-    return total / (len(xs) + 1)" in d and "+    return total / (len(xs))" in d
        assert "new file mode" in d and ws.changed_files() == ["NEW.md", "stats/mean.py"]
    assert "len(xs) + 1" in (repo / "stats/mean.py").read_text()          # original untouched


def test_commands_are_restricted(tmp_path):
    repo = write(tmp_path / "r", BUGGY)
    with Workspace(repo, docker=False) as ws:
        code, out = ws.run("pytest -q")
        assert code == 1 and "1 failed" in out
        for bad in ["pytest -q; rm -rf /", "cat x | sh", "ls & sleep 9", "curl http://x", "python -c 1 > f", "pytest && rm x"]:
            with pytest.raises(CommandRefused):
                ws.run(bad)
        with pytest.raises(ValueError):
            ws.path("../../etc/passwd")


def test_edit_exact_fuzzy_and_syntax_check(tmp_path):
    repo = write(tmp_path / "r", BUGGY)
    with Workspace(repo, docker=False) as ws:
        t = Tools(ws)
        # wrong indentation in 'old' still matches, and the replacement is re-indented
        r = t.call("edit", {"path": "stats/mean.py", "old": "for x in xs:\n    total += x",
                            "new": "for x in xs:\n    total = total + x"})
        assert "matched ignoring whitespace" in r and "re-indented" in r
        assert "    for x in xs:\n        total = total + x\n" in ws.read("stats/mean.py")
        r = t.call("edit", {"path": "stats/mean.py", "old": "return total / (len(xs) + 1)", "new": "return total / (len(xs) +"})
        assert r.startswith("error") and "invalid Python" in r
        assert "len(xs) + 1" in ws.read("stats/mean.py")
        assert t.call("edit", {"path": "stats/mean.py", "old": "nothing like this", "new": "x"}).startswith("error")
        assert t.call("nope", {}).startswith("error: unknown tool")
        assert "stats/mean.py:6" in t.call("grep", {"pattern": r"len\(xs\)"})
        assert "    6| " in t.call("read_file", {"path": "stats/mean.py"})


def test_fuzzy_find_threshold():
    text = "a = 1\nb = 2\nc = 3\n"
    assert fuzzy_find(text, "b  =  2")[:2] == (1, 2)
    assert fuzzy_find(text, "completely different") is None


def scripted_fix():
    return FakeLLM([
        act("repo_map"),
        act("search", query="average mean of numbers"),
        "I think I should read the file",                         # not JSON: the agent is told and continues
        act("read_file", path="stats/mean.py"),
        act("edit", path="stats/mean.py", old="return total / (len(xs) + 1)", new="return total / len(xs)"),
        act("run", command="pytest -q"),
        act("finish", summary="average divided by len+1; now divides by len"),
    ])


def test_agent_fixes_bug_end_to_end(tmp_path):
    repo = write(tmp_path / "r", BUGGY)
    llm = scripted_fix()
    traj = tmp_path / "traj.jsonl"
    with Workspace(repo, docker=False) as ws:
        r = Agent(llm, AgentConfig()).solve(ws, "average([2,4,6]) returns 3 instead of 4", "pytest -q", traj)
    assert r.finished and r.passed and r.steps == 7
    assert "+    return total / len(xs)" in r.diff
    rows = [json.loads(l) for l in traj.read_text().splitlines()]
    assert [x["tool"] for x in rows] == ["repo_map", "search", None, "read_file", "edit", "run", "finish"]
    assert "1 passed" in rows[5]["observation"]
    assert "Test command: pytest -q" in llm.calls[0][1]["content"]


def test_agent_gives_up_after_garbage(tmp_path):
    repo = write(tmp_path / "r", BUGGY)
    with Workspace(repo, docker=False) as ws:
        r = Agent(FakeLLM(lambda m: "no idea"), AgentConfig()).solve(ws, "fix it", "pytest -q")
    assert not r.finished and r.passed is False and r.steps == 3 and r.diff == ""


def test_compaction_keeps_recent_observations():
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}]
    for i in range(10):
        msgs += [{"role": "assistant", "content": "{}"}, {"role": "user", "content": f"Observation (step {i}):\nline{i}\n" + "x" * 1000}]
    out = compact(msgs, budget=4000, keep_recent=2)
    assert sum(len(m["content"]) for m in out) <= 4000
    assert out[-1]["content"] == msgs[-1]["content"] and out[-3]["content"] == msgs[-3]["content"]
    assert out[3]["content"].startswith("Observation (elided") and "line0" in out[3]["content"]
    assert compact(msgs[:4], budget=10**6, keep_recent=2) == msgs[:4]


def test_best_of_n_picks_passing_attempt(tmp_path):
    repo = write(tmp_path / "r", BUGGY)

    def policy(messages):
        n_obs = sum(m["role"] == "user" for m in messages) - 1
        policy.starts += n_obs == 0                    # a fresh conversation = a new attempt
        good = policy.starts >= 2                      # attempt 1 makes a wrong fix, attempt 2 a right one
        script = [act("edit", path="stats/mean.py", old="(len(xs) + 1)", new="(len(xs) + 2)" if not good else "len(xs)"),
                  act("finish", summary="done")]
        return script[min(n_obs, 1)]
    policy.starts = 0

    best, ws, all_results = best_of_n(FakeLLM(policy), repo, "fix average", "pytest -q", n=3, traj_dir=tmp_path)
    assert [r.passed for r in all_results] == [False, True, True]
    assert best.passed and "len(xs)" in best.diff and ws is None
    assert (tmp_path / "attempt0.jsonl").exists()
