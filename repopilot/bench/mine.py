"""Mine benchmark tasks from a repository's own git history.

A commit that (a) looks like a bug fix, (b) changes 1-3 source files and (c) adds or changes
tests becomes a task: the repo at the PARENT commit, the commit message as the issue, and the
commit's test files as hidden tests. With validate=True a task is kept only if those tests
fail before the fix and pass after it (exactly SWE-bench's FAIL_TO_PASS criterion).

Python tests are run with pytest on the commit's test files. C and C++ have no standard test
runner, so for those the test command is given (`make test`, or several steps joined with
` && ` such as `cmake -S . -B build && cmake --build build && ctest --test-dir build`).
"""
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..agent.workspace import Workspace
from ..repo.files import CODE, is_cfamily, language

from .run import check_hidden
from .tasks import Task

FIX_WORDS = re.compile(r"\b(fix(es|ed)?|bug|crash|error|wrong|incorrect|broken|regression)\b", re.I)
C_TEST_NAME = re.compile(r"(^tests?_|_tests?$|_unittests?$|Tests?$|_spec$)")
C_TEST_DIRS = ("/test/", "/tests/", "/testing/", "/unittests/", "/unit_tests/")


def _git(repo, *args, text=True):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=text, check=True).stdout


def is_test(path):
    name = path.rsplit("/", 1)[-1]
    lang = language(path)
    if lang == "python":
        return name.startswith("test_") or name.endswith("_test.py") or "/tests/" in "/" + path
    if is_cfamily(lang):
        stem = name.rsplit(".", 1)[0]
        return bool(C_TEST_NAME.search(stem)) or any(d in "/" + path for d in C_TEST_DIRS)
    return False


def is_source(path):
    return language(path) in CODE and not is_test(path)


def is_build_file(path):
    """CMakeLists.txt, Makefile, *.cmake, ...: a C/C++ commit that adds a test usually registers it here."""
    name = path.rsplit("/", 1)[-1]
    return name in ("CMakeLists.txt", "Makefile", "GNUmakefile", "meson.build") or name.endswith((".cmake", ".mk"))


def _exists(repo, rev, path):
    """False for a file the commit deleted."""
    return subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{rev}:{path}"], capture_output=True).returncode == 0


def _tree(repo, rev, max_bytes=300_000):
    files = {}
    for p in _git(repo, "ls-tree", "-r", "--name-only", rev).splitlines():
        try:
            data = subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{p}"], capture_output=True, check=True).stdout
        except subprocess.CalledProcessError:
            continue
        if len(data) <= max_bytes and b"\0" not in data[:1024]:
            files[p] = data.decode("utf-8", "replace")
    return files


def candidate_commits(repo, max_commits=500):
    log = _git(repo, "log", "--no-merges", f"-n{max_commits}", "--format=%H%x1f%P%x1f%s%x1f%b%x1e")
    for rec in log.split("\x1e"):
        parts = rec.strip("\n").split("\x1f")
        if len(parts) < 4 or not parts[1] or " " in parts[1].strip():
            continue                                     # root commit or merge
        sha, parent, subject, body = parts[0].strip(), parts[1].strip(), parts[2], parts[3]
        if not FIX_WORDS.search(subject + " " + body):
            continue
        changed = [l.split("\t")[-1] for l in _git(repo, "diff-tree", "--no-commit-id", "--name-status", "-r", sha).splitlines()]
        tests = [p for p in changed if is_test(p)]
        src = [p for p in changed if is_source(p)]
        if tests and 1 <= len(src) <= 3:
            if any(is_cfamily(language(p)) for p in src + tests):
                tests += [p for p in changed if is_build_file(p)]   # build changes go with the hidden tests
            yield sha, parent, subject, body.strip(), src, tests


def mine(repo, out_dir, max_tasks=20, validate=True, test_prefix="pytest -q", test_cmd=None, max_commits=500,
         log=lambda msg: None):
    """test_cmd: how to run the tests. Default: pytest on the commit's test files, which only works
    for Python; a C/C++ commit without a test_cmd is skipped. `log` hears why each candidate was kept or not."""
    repo, out = Path(repo), Path(out_dir)
    made = []
    for sha, parent, subject, body, src, tests in candidate_commits(repo, max_commits):
        if test_cmd is None and any(is_cfamily(language(p)) for p in src + tests):
            log(f"skip {sha[:8]}: C/C++ commit and no --test-cmd")
            continue
        before = _tree(repo, parent)
        existing = {t: _git(repo, "show", f"{sha}:{t}") for t in tests if _exists(repo, sha, t)}
        if not any(is_test(t) for t in existing):
            log(f"skip {sha[:8]}: the commit only deletes tests")
            continue
        task = Task(f"{repo.name}-{sha[:8]}", (subject + "\n\n" + body).strip(),
                    test_cmd or f"{test_prefix} {' '.join(t for t in existing if is_test(t))}",
                    existing, files=before, solution={p: _git(repo, "show", f"{sha}:{p}") for p in src if _exists(repo, sha, p)})
        if validate:
            tmp = Path(tempfile.mkdtemp())
            task.materialize(tmp)
            with Workspace(tmp, docker=False) as ws:
                fails_before = not check_hidden(ws, task)[0]
                for p, t in task.solution.items():
                    ws.write(p, t)
                passes_after = check_hidden(ws, task)[0]
            shutil.rmtree(tmp, ignore_errors=True)
            if not (fails_before and passes_after):
                log(f"skip {sha[:8]}: " + ("tests already pass before the fix" if not fails_before
                                           else "tests still fail with the fix"))
                continue
        task.save(out / task.id)
        made.append(task.id)
        log(f"task {task.id}: {subject[:70]}")
        if len(made) >= max_tasks:
            break
    return made
