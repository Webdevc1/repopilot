"""Guards added after the first real run (qwen2.5-coder:7b on Ollama, 3/16 solved). Each test
replays a failure seen in that run's trajectories."""
import json

import pytest

from repopilot.agent.loop import Agent, AgentConfig
from repopilot.agent.tools import Tools, loose_find
from repopilot.agent.workspace import CommandRefused, Workspace, split_command
from repopilot.llm import FakeLLM, extract_json

from conftest import write
from test_agent import BUGGY, act

LRU = {"src/lru.cpp": ('#include "lru.h"\n\nstd::optional<int> LRUCache::get(const std::string& key) {\n'
                       '  auto it = index_.find(key);\n  if (it == index_.end()) {\n    return std::nullopt;\n  }\n'
                       '  return it->second->second;\n}\n')}
POST = {"blog/post.py": ("class Post:\n    def __init__(self, title, tags=[]):\n        self.title = title\n"
                         "        self.tags = tags\n\n    def add_tag(self, tag):\n        self.tags.append(tag)\n")}


def test_edit_matches_code_quoted_on_one_line(tmp_path):
    """cpp-lru-recency: the model quoted a multi-line function as one line, 14 times."""
    write(tmp_path, LRU)
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("src/lru.cpp", "if (it == index_.end()) { return std::nullopt; } return it->second->second;",
                             "if (it == index_.end()) {\n    return std::nullopt;\n  }\n  items_.splice(items_.begin(), items_, it->second);\n"
                             "  return it->second->second;")
        assert r.startswith("edited") and "ignoring whitespace" in r
        assert "items_.splice" in ws.read("src/lru.cpp") and ws.read("src/lru.cpp").count("return std::nullopt") == 1


def test_edit_drops_line_numbers_copied_from_read_file(tmp_path):
    write(tmp_path, BUGGY)
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("stats/mean.py", "    6|     return total / (len(xs) + 1)", "    6|     return total / len(xs)")
        assert r.startswith("edited") and "    return total / len(xs)\n" in ws.read("stats/mean.py")


def test_loose_match_needs_word_breaks_and_enough_text():
    assert loose_find("int x = 1;", "intx = 1;") == []          # words stay separate words
    assert loose_find("a = 1\na = 1\n", "a = 1") == [(0, 5), (6, 11)]
    assert loose_find("x = 1", "x") == []                       # too short to place safely


def test_python_edit_is_reindented_to_fit(tmp_path):
    """mutable-default-tags: the replacement's body was indented relative to column 0, so every
    attempt broke the file (10 times)."""
    write(tmp_path, POST)
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("blog/post.py", "def __init__(self, title, tags=[]):\n        self.title = title\n        self.tags = tags",
                             "def __init__(self, title, tags=None):\n    self.title = title\n    self.tags = list(tags or [])")
        assert r.startswith("edited") and "re-indented" in r
        assert "    def __init__(self, title, tags=None):\n        self.title = title\n        self.tags = list(tags or [])\n" \
            in ws.read("blog/post.py")
        # an edit that's wrong whatever its indentation is still refused
        assert "invalid Python" in Tools(ws).t_edit("blog/post.py", "self.tags.append(tag)", "self.tags.append(tag")


def test_missing_file_names_similar_files(tmp_path):
    """12 of 16 runs started by editing a guessed path; the error showed a temp folder path."""
    write(tmp_path, {"billing/invoice.py": "x = 1\n"})
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).call("edit", {"path": "invoice.py", "old": "x = 1", "new": "x = 2"})
        assert r.startswith("error: there is no file 'invoice.py'") and "billing/invoice.py" in r
        assert "Temp" not in r and "repopilot-" not in r


def test_editing_a_test_file_gets_a_note(tmp_path):
    write(tmp_path, BUGGY)
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("tests/test_mean.py", "== 4", "== 4.0")
        assert r.startswith("edited") and "is a test file" in r


def test_commands_without_a_shell():
    """deep-merge-nested: python -c "...; ..." was refused 15 times because of the ; in quotes."""
    assert split_command('python -c "import sys; print(\'a|b\')"') == [["python", "-c", "import sys; print('a|b')"]]
    assert split_command("g++ -o t t.cpp && ./t") == [["g++", "-o", "t", "t.cpp"], ["./t"]]
    for bad, hint in [("ls | head", "grep or read_file"), ("pytest; ls", "&&"), ("python x.py > out", "write_file")]:
        with pytest.raises(CommandRefused, match=hint):
            split_command(bad)


def test_quoted_semicolons_run_and_no_tests_is_explained(tmp_path):
    write(tmp_path, {"m.py": "def f():\n    return 2\n"})
    with Workspace(tmp_path, docker=False) as ws:
        t = Tools(ws)
        assert t.t_run('python -c "from m import f; print(f() * 21)"') == "exit code 0\n42\n"
        r = t.t_run("pytest -q")                              # the Python tasks ship no visible tests
        assert r.startswith("exit code 5") and "found no tests" in r


def test_json_with_raw_newlines_in_strings():
    reply = '{"thought": "fix", "tool": "write_file", "args": {"path": "a.py", "content": "x = 1\ny = 2\n"}}'
    assert extract_json(reply)["args"]["content"] == "x = 1\ny = 2\n"


def run_agent(tmp_path, replies, test_cmd=None, **cfg):
    write(tmp_path, BUGGY)
    llm = FakeLLM(replies)
    with Workspace(tmp_path, docker=False) as ws:
        r = Agent(llm, AgentConfig(max_steps=12, **cfg)).solve(ws, "fix average()", test_cmd)
    return r, llm


def test_a_repeated_failing_action_is_warned_then_stopped(tmp_path):
    """cpp-matrix-multiply: the same refused edit, 27 times in a row."""
    same = act("edit", path="stats/mean.py", old="return total / (len(xs) + 1)", new="return total / (len(xs) +")
    r, llm = run_agent(tmp_path, [same] * 12)
    assert r.steps == 5 and not r.finished and r.summary.startswith("stopped: the same edit")
    observations = [m["content"] for m in llm.calls[-1] if m["role"] == "user"]
    assert "warning: you already did exactly this 1 time(s)" in observations[2]


def test_finishing_right_after_an_edit_is_refused_once(tmp_path):
    edit = act("edit", path="stats/mean.py", old="len(xs) + 1", new="len(xs)")
    r, llm = run_agent(tmp_path, [edit, act("finish", summary="x"), act("run", command="pytest -q"),
                                  act("finish", summary="fixed")], test_cmd="pytest -q")
    assert r.finished and r.passed and r.steps == 4
    observations = [m["content"] for m in llm.calls[-1] if m["role"] == "user"]
    assert "Run the tests (pytest -q)" in observations[2]
    assert "The tests pass. If your change fixes everything" in observations[3]


def test_finish_is_never_blocked_twice(tmp_path):
    edit = act("edit", path="stats/mean.py", old="len(xs) + 1", new="len(xs)")
    r, _ = run_agent(tmp_path, [edit, act("finish", summary="x"), act("finish", summary="x")], test_cmd="pytest -q")
    assert r.finished and r.steps == 3


def test_the_finish_check_works_without_a_test_command(tmp_path):
    """The benchmark doesn't tell the agent the test command; the check must still apply."""
    edit = act("edit", path="stats/mean.py", old="len(xs) + 1", new="len(xs)")
    r, llm = run_agent(tmp_path, [edit, act("finish", summary="x"), act("finish", summary="x")])
    assert r.finished and r.steps == 3
    assert "quick check of the task's example" in [m["content"] for m in llm.calls[-1] if m["role"] == "user"][2]


DURATION = {"timeutil/duration.py": ("def parse_duration(text):\n    \"\"\"'90s' -> 90.\"\"\"\n"
                                     "    return int(text.rstrip('s'))\n\n\ndef other():\n    return 1\n")}
FULL = ("def parse_duration(text):\n    total = 0\n    for n, unit in re.findall(r'(\\d+)([hms])', text):\n"
        "        total += int(n) * {'h': 3600, 'm': 60, 's': 1}[unit]\n    return total")


def test_a_function_header_replaced_by_a_whole_function_replaces_all_of_it(tmp_path):
    """parse-duration-units, second run: old was the def line, new a whole function, so the old
    body stayed below; then the same edit was applied 4 more times, stacking bodies."""
    write(tmp_path, DURATION)
    with Workspace(tmp_path, docker=False) as ws:
        t = Tools(ws)
        r = t.t_edit("timeutil/duration.py", "def parse_duration(text):", FULL)
        assert "replaced all of parse_duration" in r
        code = ws.read("timeutil/duration.py")
        assert "rstrip" not in code and code.count("def parse_duration") == 1 and "def other():" in code
        again = t.t_edit("timeutil/duration.py", "def parse_duration(text):", FULL)
        assert again.startswith("error:") and "already contains your new text" in again
        assert ws.read("timeutil/duration.py") == code


def test_whole_function_replacement_in_cpp(tmp_path):
    write(tmp_path, {"src/m.cpp": "int f(int x) {\n  return x;\n}\n\nint g() { return 2; }\n"})
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("src/m.cpp", "int f(int x) {", "int f(int x) {\n  return x * 2;\n}")
        assert "replaced all of f" in r
        assert ws.read("src/m.cpp") == "int f(int x) {\n  return x * 2;\n}\n\nint g() { return 2; }\n"


def test_a_header_edit_that_isnt_a_whole_function_stays_as_it_was(tmp_path):
    write(tmp_path, DURATION)
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("timeutil/duration.py", "def parse_duration(text):", "def parse_duration(text, default=0):")
        assert r == "edited timeutil/duration.py" and "rstrip" in ws.read("timeutil/duration.py")
        # lines added at the top of the body (no return at the end) are an insertion, not a new function
        r = Tools(ws).t_edit("timeutil/duration.py", "def parse_duration(text, default=0):",
                             "def parse_duration(text, default=0):\n    text = text.strip()")
        assert r == "edited timeutil/duration.py" and "rstrip" in ws.read("timeutil/duration.py")


def test_line_breaks_typed_as_backslash_n(tmp_path):
    """slugify-punctuation, second run: every line break in the replacement arrived as the two
    characters \\ and n, so each attempt was a syntax error."""
    write(tmp_path, {"textkit/slug.py": "def slugify(title):\n    return title.lower().replace(' ', '-')\n"})
    with Workspace(tmp_path, docker=False) as ws:
        r = Tools(ws).t_edit("textkit/slug.py", "def slugify(title):\\n    return title.lower().replace(' ', '-')",
                             "import re\\n\\n\\ndef slugify(title):\\n    return re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-')")
        assert r.startswith("edited") and "into line breaks" in r
        assert ws.read("textkit/slug.py").startswith("import re\n\n\ndef slugify(title):\n    return re.sub(")
        # a real \\n inside a string literal is left alone
        assert Tools(ws).t_edit("textkit/slug.py", "import re", "import re\nSEP = '\\n'").startswith("edited")
        assert "SEP = '\\n'" in ws.read("textkit/slug.py")


def test_unusable_replies_are_kept_in_the_trajectory(tmp_path):
    write(tmp_path, BUGGY)
    path = tmp_path / "t.jsonl"
    with Workspace(tmp_path / ".", docker=False) as ws:
        Agent(FakeLLM(["I think the bug is in mean.py"] * 3), AgentConfig(max_steps=5)).solve(ws, "fix it", None, path)
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    assert len(rows) == 3 and rows[0]["reply"] == "I think the bug is in mean.py"
