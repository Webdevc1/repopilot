"""A disposable copy of the repository where the agent is allowed to do anything.

The user's repo is never touched: the agent edits a copy, and what comes back is a diff.
Commands run inside Docker (no network, capped memory/CPU) when Docker is running and the
sandbox image from docker/Dockerfile has been built. Otherwise they run as a local subprocess with a narrowed environment, a timeout, and no
shell: pipes, redirects, `;`, `&&` and `$(...)` are refused, so a command is exactly one
program with arguments.
"""
import difflib
import functools
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..repo.files import IGNORE_DIRS, iter_files, read_text

BLOCKED = set(";|&><`$\n")
ALLOWED_PROGRAMS = {"python", "python3", "pytest", "ls", "cat", "head", "tail", "grep", "find", "wc", "echo", "diff", "git",
                    # C and C++: compilers and build tools. They add no power `python` doesn't already have.
                    "make", "cmake", "ctest", "ninja", "gcc", "g++", "cc", "c++", "clang", "clang++", "cl"}
# Compiler settings passed through to commands (MSVC's cl needs INCLUDE/LIB from a developer prompt).
COMPILER_ENV = ("CC", "CXX", "CFLAGS", "CXXFLAGS", "INCLUDE", "LIB", "LIBPATH")
# Built from docker/Dockerfile (Python, pytest, g++, make, cmake): docker build -t repopilot-sandbox docker
DEFAULT_IMAGE = "repopilot-sandbox"


class CommandRefused(ValueError):
    pass


def sandbox_image() -> str:
    return os.environ.get("REPOPILOT_DOCKER_IMAGE") or DEFAULT_IMAGE


@functools.lru_cache(maxsize=4)
def docker_available(image: str | None = None) -> bool:
    """Docker is used only if its engine answers and the sandbox image has been built, not merely
    because the client is installed (Docker Desktop installed but closed, or a plain Python image
    without pytest or a compiler, would otherwise make every run fail).
    REPOPILOT_DOCKER=0 or 1 overrides the check."""
    forced = os.environ.get("REPOPILOT_DOCKER")
    if forced in ("0", "1"):
        return forced == "1"
    if shutil.which("docker") is None:
        return False
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=10).returncode != 0:
            return False
        return subprocess.run(["docker", "image", "inspect", image or sandbox_image()],
                              capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _snapshot(root):
    return {p: read_text(Path(root) / p) for p in iter_files(root)}


class Workspace:
    def __init__(self, src, docker: bool | None = None, image: str | None = None, timeout: int = 120):
        self.src = Path(src).resolve()
        # resolve(): on Windows the temp folder can be a short 8.3 name (RUNNER~1) that resolves differently
        self.tmp = Path(tempfile.mkdtemp(prefix="repopilot-")).resolve()
        self.root = self.tmp / "repo"
        shutil.copytree(self.src, self.root, ignore=shutil.ignore_patterns(*IGNORE_DIRS, ".repopilot"))
        self.original = _snapshot(self.root)
        self.image = image or sandbox_image()
        self.docker = docker_available(self.image) if docker is None else docker
        self.timeout = timeout

    # -- files ---------------------------------------------------------------------------
    def path(self, rel) -> Path:
        p = (self.root / rel).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError(f"{rel} is outside the repository")
        return p

    def read(self, rel) -> str:
        return read_text(self.path(rel))

    def write(self, rel, text):
        p = self.path(rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def changed_files(self):
        now = _snapshot(self.root)
        return sorted(p for p in set(now) | set(self.original) if now.get(p) != self.original.get(p))

    def diff(self, exclude=()) -> str:
        now = _snapshot(self.root)
        out = []
        for p in self.changed_files():
            if p in exclude:
                continue
            a, b = self.original.get(p), now.get(p)
            out.append(f"diff --git a/{p} b/{p}\n")
            if a is None:
                out.append("new file mode 100644\n")
            if b is None:
                out.append("deleted file mode 100644\n")
            out.extend(difflib.unified_diff((a or "").splitlines(True), (b or "").splitlines(True),
                                            fromfile="/dev/null" if a is None else f"a/{p}",
                                            tofile="/dev/null" if b is None else f"b/{p}"))
            if out and not out[-1].endswith("\n"):
                out[-1] += "\n\\ No newline at end of file\n"
        return "".join(out)

    def apply_to(self, dest, files=None):
        """Copy the agent's changes into another checkout (used by the pipeline after review)."""
        dest = Path(dest)
        for p in files or self.changed_files():
            src = self.root / p
            if src.exists():
                (dest / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest / p)
            elif (dest / p).exists():
                (dest / p).unlink()

    # -- commands ------------------------------------------------------------------------
    def run(self, command: str, timeout: int | None = None):
        """-> (exit_code, output). Output is stdout+stderr, trimmed to the last 6000 chars."""
        timeout = timeout or self.timeout
        if self.docker:
            argv = ["docker", "run", "--rm", "--network", "none", "--memory", "2g", "--cpus", "2",
                    "-e", "PYTHONPATH=/work", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTEST_ADDOPTS=-p no:cacheprovider",
                    *(["--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"] if hasattr(os, "getuid") else []),
                    "-v", f"{self.root}:/work", "-w", "/work", self.image, "sh", "-c", command]
            env = None
        else:
            argv = self._local_argv(command)
            env = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.tmp), "PYTHONPATH": str(self.root),
                   "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0", "LANG": "C.UTF-8", "TMPDIR": str(self.tmp)}
            env.update({k: os.environ[k] for k in COMPILER_ENV if k in os.environ})
            if os.name == "nt":                      # Windows needs these for Python and pytest to start
                env.update(SYSTEMROOT=os.environ.get("SYSTEMROOT", ""), TEMP=str(self.tmp), TMP=str(self.tmp),
                           USERPROFILE=str(self.tmp), PATHEXT=os.environ.get("PATHEXT", ""))
        try:
            p = subprocess.run(argv, cwd=self.root, env=env, capture_output=True, text=True, timeout=timeout)
            out = (p.stdout + p.stderr)
            return p.returncode, out[-6000:]
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout}s"
        except FileNotFoundError as e:
            return 127, f"command not found: {e.filename}"

    def _local_argv(self, command):
        if any(ch in BLOCKED for ch in command):
            raise CommandRefused("shell operators (; | & > < ` $) are not allowed; run one command at a time")
        argv = shlex.split(command)
        if not argv:
            raise CommandRefused("empty command")
        prog = argv[0]
        built = self._built_program(prog)
        if built:
            return [built] + argv[1:]                       # ./build/test_ring: a program built in the workspace
        if prog not in ALLOWED_PROGRAMS:
            raise CommandRefused(f"'{prog}' is not allowed here; allowed: {', '.join(sorted(ALLOWED_PROGRAMS))}")
        if prog in ("python", "python3"):
            return [sys.executable] + argv[1:]
        if prog == "pytest":
            return [sys.executable, "-m", "pytest", "-p", "no:cacheprovider"] + argv[1:]
        return argv

    def _built_program(self, prog):
        """A path to an executable file inside the workspace, or None. Bare names stay on the allow-list."""
        if "/" not in prog and "\\" not in prog:
            return None
        try:
            p = self.path(prog)
        except ValueError:
            return None
        if os.name == "nt" and not p.suffix and p.with_suffix(".exe").is_file():
            p = p.with_suffix(".exe")
        return str(p) if p.is_file() and os.access(p, os.X_OK) else None

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
