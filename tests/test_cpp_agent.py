"""The coding agent on C and C++: syntax-checked edits, compilers in the sandbox, C++ tasks, mining."""
import json
import shutil
import subprocess

import pytest

from repopilot.agent.loop import Agent, AgentConfig
from repopilot.agent.tools import Tools
from repopilot.agent.workspace import CommandRefused, Workspace
from repopilot.bench.cpp_tasks import CPP_TASKS, RUNNER, CHECK_H, has_compiler
from repopilot.bench.mine import is_build_file, is_test, mine
from repopilot.bench.run import check_hidden, run_bench, self_check
from repopilot.bench.tasks import Task, load_tasks
from repopilot.llm import FakeLLM
from repopilot.pipeline import security_check
from repopilot.repo import cfamily

from conftest import write

needs_compiler = pytest.mark.skipif(not has_compiler(), reason="needs a C++ compiler")
needs_tree_sitter = pytest.mark.skipif(not cfamily.available(), reason="needs tree-sitter")


@needs_compiler
def test_cpp_tasks_are_valid():
    """Every hidden test fails on the buggy code and passes with the reference fix."""
    assert len(CPP_TASKS) == 8
    for tid, before, after, out in self_check(CPP_TASKS, docker=False):
        assert not before, f"{tid}: hidden tests already pass before the fix"
        assert after, f"{tid}: reference fix doesn't pass:\n{out}"


def oracle(messages):
    """A perfect model: writes the reference fix file by file, then finishes."""
    task = next(t for t in CPP_TASKS if t.issue in messages[1]["content"])
    done = sum(m["role"] == "assistant" for m in messages)
    files = list(task.solution.items())
    if done < len(files):
        p, text = files[done]
        return json.dumps({"thought": "fix", "tool": "write_file", "args": {"path": p, "content": text}})
    return json.dumps({"thought": "done", "tool": "finish", "args": {"summary": "fixed"}})


@needs_compiler
def test_run_bench_scores_cpp_tasks_with_hidden_tests(tmp_path):
    tasks = [CPP_TASKS[0], CPP_TASKS[-1]]                       # one file, and a fix across two files
    rows = run_bench(tasks, FakeLLM(oracle), out_dir=tmp_path / "good", docker=False, log=lambda *_: None)
    assert [r["resolved"] for r in rows] == [True, True]
    assert "hidden" not in rows[1]["patch"] and "src/bank.cpp" in rows[1]["patch"]
    lazy = FakeLLM(lambda m: json.dumps({"tool": "finish", "args": {"summary": "nothing to do"}}))
    rows = run_bench(tasks[:1], lazy, out_dir=tmp_path / "lazy", docker=False, log=lambda *_: None)
    assert not rows[0]["resolved"]


def test_system_prompt_names_the_language_and_how_to_test(tmp_path):
    write(tmp_path, {"src/a.cpp": "int f() { return 1; }\n", "src/a.h": "int f();\n", "run_tests.py": "print(1)\n"})
    llm = FakeLLM([json.dumps({"tool": "finish", "args": {"summary": "x"}})])
    with Workspace(tmp_path, docker=False) as ws:
        Agent(llm, AgentConfig(max_steps=2)).solve(ws, "do it")
    system = llm.calls[0][0]["content"]
    assert "copy of a C++ repository" in system and "ctest" in system and "run_tests.py" in system


@needs_tree_sitter
def test_edits_that_break_cpp_are_refused(tmp_path):
    write(tmp_path, {"src/a.cpp": "int add(int a, int b) {\n  return a + b;\n}\n",
                     # tree-sitter can't expand this macro, so the file starts with a parse error
                     "src/m.cpp": "#define DECL(x) int x\nDECL(y) = 2 *;\nint z() { return 1; }\n"})
    with Workspace(tmp_path, docker=False) as ws:
        t = Tools(ws)
        r = t.t_edit("src/a.cpp", "  return a + b;\n}", "  return a + b;\n")
        assert r.startswith("error: edit not applied") and "invalid C++" in r
        r = t.t_write_file("src/a.cpp", "int add(int a, int b) {\n  return a - ;\n}\n")
        assert r.startswith("error: not written") and "invalid C++" in r
        assert ws.read("src/a.cpp").count("a + b") == 1                      # nothing was changed
        assert t.t_edit("src/a.cpp", "a + b", "b + a").startswith("edited")
        # an existing parse error doesn't block edits that add no new ones
        assert t.t_edit("src/m.cpp", "return 1;", "return 2;").startswith("edited")


@pytest.mark.skipif(shutil.which("g++") is None, reason="needs g++")
def test_the_sandbox_runs_compilers_and_programs_built_in_it(tmp_path):
    write(tmp_path, {"hello.cpp": '#include <cstdio>\nint main() { std::puts("hi from c++"); return 3; }\n'})
    with Workspace(tmp_path, docker=False) as ws:
        assert ws.run("g++ -o hello hello.cpp")[0] == 0
        code, out = ws.run("./hello")
        assert (code, out.strip()) == (3, "hi from c++")
        with pytest.raises(CommandRefused):
            ws.run("/bin/sh -c ls")                                         # outside the workspace: still refused
        code, out = ws.run("g++ -o hello2 hello.cpp && ./hello2")           # steps run in order
        assert code == 3 and "hi from c++" in out
        with pytest.raises(CommandRefused):
            ws.run("./hello | cat")


@pytest.mark.skipif(shutil.which("g++") is None, reason="needs g++")
def test_a_test_command_can_be_several_steps(tmp_path):
    task = Task("steps", "x", "g++ -o t tests/t.cpp && ./t", {"tests/t.cpp": "int main() { return 0; }\n"})
    with Workspace(tmp_path, docker=False) as ws:
        assert check_hidden(ws, task)[0]
        task.hidden_tests["tests/t.cpp"] = "int main() { return 1; }\n"
        assert not check_hidden(ws, task)[0]
        task.hidden_tests["tests/t.cpp"] = "int main() { return 0 }\n"         # doesn't compile: stops there
        ok, out = check_hidden(ws, task)
        assert not ok and "error" in out


def test_c_and_cpp_test_files_are_recognized():
    assert is_test("tests/test_ring.cpp") and is_test("db/version_set_test.cc") and is_test("util/env_unittest.cc")
    assert is_test("test/parse.c") and is_test("src/FooTest.cpp")
    assert not is_test("src/latest.cpp") and not is_test("src/contest.c") and not is_test("src/attestation.cc")
    assert is_build_file("CMakeLists.txt") and is_build_file("cmake/deps.cmake") and not is_build_file("src/a.cpp")


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                   capture_output=True)


@pytest.mark.skipif(shutil.which("git") is None or not has_compiler(), reason="needs git and a C++ compiler")
def test_mine_cpp_tasks_from_git_history(tmp_path):
    repo = write(tmp_path / "proj", {
        "run_tests.py": RUNNER, "tests/check.h": CHECK_H,
        "src/clamp.h": "#pragma once\nint clamp(int v, int lo, int hi);\n",
        "src/clamp.cpp": '#include "clamp.h"\nint clamp(int v, int lo, int hi) {\n  return v < lo ? lo : v;\n}\n',
        "tests/test_clamp.cpp": '#include "clamp.h"\n#include "check.h"\nint main() {\n  CHECK(clamp(-5, 0, 9) == 0);\n  CHECK_DONE();\n}\n',
    })
    git(repo, "init", "-q")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "initial")
    (repo / "src/clamp.cpp").write_text('#include "clamp.h"\nint clamp(int v, int lo, int hi) {\n'
                                        '  return v < lo ? lo : v > hi ? hi : v;\n}\n')
    (repo / "tests/test_clamp.cpp").write_text('#include "clamp.h"\n#include "check.h"\nint main() {\n'
                                               '  CHECK(clamp(-5, 0, 9) == 0);\n  CHECK(clamp(50, 0, 9) == 9);\n  CHECK_DONE();\n}\n')
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "Fix clamp ignoring the upper bound")
    assert mine(repo, tmp_path / "none", validate=False) == []          # C++ needs a test command
    made = mine(repo, tmp_path / "tasks", validate=True, test_cmd="python run_tests.py")
    assert len(made) == 1
    (task,) = load_tasks(tmp_path / "tasks")
    assert task.test_cmd == "python run_tests.py" and list(task.hidden_tests) == ["tests/test_clamp.cpp"]
    assert "v > hi" not in (tmp_path / "tasks" / task.id / "repo/src/clamp.cpp").read_text()   # the buggy version
    (tid, before, after, _), = self_check([task], docker=False)
    assert not before and after


@needs_tree_sitter
def test_pipeline_security_check_covers_c(tmp_path):
    write(tmp_path, {"tool.c": '#include <stdlib.h>\nvoid run(void) {\n  system("ls");\n}\n'})
    with Workspace(tmp_path, docker=False) as ws:
        ws.write("tool.c", '#include <stdlib.h>\nvoid run(void) {\n  system(getenv("CMD"));\n}\n')
        r = security_check(ws)
    assert r["changed_files"] == ["tool.c"]
    assert len(r["new"]) == 1 and r["new"][0].startswith("CWE-78 in run()") and r["fixed"] == []
