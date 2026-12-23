"""The C/C++ scanner: labeled development cases, the ideas it relies on, triage and fixes."""
import json
import re
import shutil
from pathlib import Path

import pytest

from repopilot.llm import FakeLLM
from repopilot.repo import cfamily
from repopilot.scan.ctaint import scan_files
from repopilot.scan.sarif import to_sarif
from repopilot.scan.taint import scan
from repopilot.scan.triage import suggest_fix, triage
from repopilot.scan_bench import compare, run_flawfinder

pytestmark = pytest.mark.skipif(not cfamily.available(), reason="needs tree-sitter-c and tree-sitter-cpp")
CASES = Path(__file__).parent / "scan_cases_c"


def expected():
    out = set()
    for f in sorted(CASES.iterdir()):
        for i, line in enumerate(f.read_text().splitlines(), 1):
            m = re.search(r"// expect: (CWE-\d+)", line)
            if m:
                out.add((f.name, i, m.group(1)))
    return out


def findings(code, name="t.c", extra=()):
    return scan_files([(name, code), *extra])


def cwes(code, name="t.c"):
    return sorted((f.line, f.cwe) for f in findings(code, name))


def test_finds_every_labeled_c_and_cpp_vulnerability_and_nothing_else():
    found = {(f.file, f.line, f.cwe) for f in scan(CASES)}
    missed, false_alarms = expected() - found, found - expected()
    assert not missed, f"missed: {sorted(missed)}"
    assert not false_alarms, f"false alarms: {sorted(false_alarms)}"


def test_out_parameters_carry_input_through_pointer_arithmetic_and_helpers():
    f = next(f for f in scan(CASES) if f.file == "interproc_sink.c" and f.line == 8)
    notes = " | ".join(s.note for s in f.path)
    assert "untrusted input: getenv()" in notes and "passed to run_it()" in notes and notes.endswith("reaches system()")
    assert f.path[0].file == "interproc_source.c"


def test_numbers_are_safe_for_commands_but_not_for_sizes():
    code = ('#include <stdlib.h>\nvoid f(void) {\n  char cmd[32];\n  int n = atoi(getenv("N"));\n'
            '  sprintf(cmd, "kill %d", n);\n  system(cmd);\n  char *p = malloc(n);\n}\n')
    assert cwes(code) == [(7, "CWE-789")]


def test_a_bounds_check_makes_a_size_safe():
    code = ('#include <stdlib.h>\nvoid f(void) {\n  int n = atoi(getenv("N"));\n'
            '  if (n > 0 && n < 100) { char *p = malloc(n); }\n}\n')
    assert cwes(code) == []


def test_constant_conditions_hide_dead_code():
    code = ('#include <stdlib.h>\n#define ON 1\nconst int OFF = 0;\nint never(void) { return 0; }\n'
            'void f(void) {\n  if (OFF) system(getenv("A"));\n  if (never()) system(getenv("B"));\n'
            '  switch (2) { case 1: system(getenv("C")); break; case 2: break; }\n'
            '  for (int i = 0; i < 1; i++) { }\n  if (ON) system(getenv("D"));\n}\n')
    assert cwes(code) == [(10, "CWE-78")]


def test_a_path_that_returns_does_not_reach_later_code():
    code = ('#include <stdlib.h>\nvoid f(int err) {\n  char *p = malloc(4);\n'
            '  if (err) { free(p); return; }\n  free(p);\n}\n'
            'void g(int err) {\n  char *p = malloc(4);\n  if (err) { free(p); }\n  free(p);\n}\n')
    assert cwes(code) == [(10, "CWE-415")]


def test_macros_name_the_real_function_and_variable():
    code = ('#include <stdlib.h>\n#include <unistd.h>\n#define RUN system\n#define CMD_ARG data\n'
            'int main(int argc, char **argv) {\n  char *data = argv[1];\n  RUN(data);\n'
            '  execl("/bin/sh", "sh", "-c", CMD_ARG, NULL);\n  return 0;\n}\n')
    assert cwes(code) == [(7, "CWE-78"), (8, "CWE-78")]


def test_references_and_pointers_to_variables_alias_them():
    code = ('#include <cstdio>\nvoid f() {\n  char *data;\n  char *&ref = data;\n  char buf[64] = "";\n'
            '  data = buf;\n  fgets(data, 64, stdin);\n  { char *data = ref; printf(data); }\n'
            '  char **pp = &data;\n  printf(*pp);\n}\n')
    assert cwes(code, "t.cpp") == [(8, "CWE-134"), (10, "CWE-134")]


def test_a_member_written_by_the_constructor_reaches_the_destructor():
    code = ('#include <cstdlib>\nclass Job {\n public:\n  Job(char *c) { cmd = c; }\n'
            '  ~Job() { system(cmd); }\n private:\n  char *cmd;\n};\n'
            'void go() { Job j(getenv("JOB")); }\n')
    (f,) = findings(code, "job.cpp")
    assert (f.line, f.cwe, f.function) == (5, "CWE-78", "Job::~Job")
    assert "stored in Job::cmd" in " | ".join(s.note for s in f.path)


def test_virtual_calls_use_the_class_of_the_object():
    code = ('#include <cstdlib>\nstruct Base { virtual void act(char *d) const = 0; };\n'
            'struct Run : Base { void act(char *d) const { system(d); } };\n'
            'struct Echo : Base { void act(char *d) const { system("echo hi"); } };\n'
            'void go() {\n  const Base &b = Echo();\n  b.act(getenv("X"));\n'
            '  const Base &r = Run();\n  r.act(getenv("Y"));\n}\n')
    assert [(f.line, f.function) for f in findings(code, "v.cpp")] == [(3, "Run::act")]


def test_memory_misuse_through_helpers_is_reported_at_the_call():
    code = ('#include <stdlib.h>\n#include <stdio.h>\nstatic void show(char *p) { printf("%s", p); }\n'
            'static void drop(char *p) { free(p); }\n'
            'void f(void) {\n  char *p = malloc(4);\n  free(p);\n  show(p);\n  drop(p);\n}\n')
    assert cwes(code) == [(8, "CWE-416"), (9, "CWE-415")]


def test_storing_a_freed_pointer_is_not_using_it():
    code = ('#include <cstdlib>\n#include <vector>\nvoid f() {\n  std::vector<char *> v;\n'
            '  char *p = (char *)malloc(4);\n  free(p);\n  v.push_back(p);\n  char *arr[2];\n  arr[0] = p;\n'
            '  char *q = arr[0];\n  q[0] = 1;\n}\n')
    assert cwes(code, "t.cpp") == [(11, "CWE-416")]


def test_following_next_loads_another_block():
    """free(n); n = n->next; reads freed memory once, but the next free() is of a different node."""
    code = ('#include <stdlib.h>\nstruct node { struct node *next; };\nvoid f(struct node *n) {\n'
            '  while (n) {\n    free(n);\n    n = n->next;\n  }\n}\n')
    assert cwes(code) == [(6, "CWE-416")]


def test_mismatched_release_of_a_member_allocated_in_the_constructor():
    code = ('#include <cstdlib>\n#include <cstring>\nclass Name {\n public:\n'
            '  Name(const char *s) { this->n = (char *)calloc(strlen(s) + 1, 1); }\n'
            '  ~Name() { delete[] n; }\n private:\n  char *n;\n};\n')
    assert cwes(code, "n.cpp") == [(6, "CWE-762")]


def test_sarif_for_c_findings():
    s = to_sarif(scan(CASES))
    results = s["runs"][0]["results"]
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert {"memory.c", "classes.cpp"} <= uris
    json.dumps(s)


def test_triage_shows_the_c_function_to_the_model():
    f = next(f for f in scan(CASES) if f.file == "format_string.c" and f.line == 8)
    llm = FakeLLM(['{"verdict": "true_positive", "confidence": 0.9, "reason": "user controls the format"}'])
    assert triage(f, llm, CASES)["verdict"] == "true_positive"
    prompt = llm.calls[0][0]["content"]
    assert "```cpp" in prompt and "void log_name(void) {" in prompt and "fgets(name" in prompt


def test_a_c_fix_is_verified_by_rescanning(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "log.c").write_text('#include <stdio.h>\nvoid f(void) {\n  char s[64];\n'
                                '  fgets(s, sizeof(s), stdin);\n  printf(s);\n}\n')
    (f,) = scan(root)
    good = FakeLLM([json.dumps({"old": "  printf(s);", "new": '  printf("%s", s);', "explanation": "constant format"})])
    assert suggest_fix(f, good, root)["verified"] is True
    broken = FakeLLM([json.dumps({"old": "  printf(s);", "new": "  printf(s;", "explanation": "oops"})])
    assert "syntax errors" in suggest_fix(f, broken, root)["error"]
    useless = FakeLLM([json.dumps({"old": "  printf(s);", "new": "  printf(s); /* reviewed */", "explanation": "no"})])
    assert suggest_fix(f, useless, root)["verified"] is False


@pytest.mark.skipif(run_flawfinder(CASES) is None, reason="flawfinder is not installed")
def test_scan_bench_compares_with_flawfinder_on_c():
    _, rows = compare(CASES, tools=("flawfinder",))
    assert {"RepoPilot (taint analysis)", "Flawfinder (all findings)", "Flawfinder (level 3+)"} <= set(rows)
    assert rows["RepoPilot (taint analysis)"]["f1"] > rows["Flawfinder (all findings)"]["f1"]
