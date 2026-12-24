"""Which files in a repository are worth reading."""
import os
from collections import Counter
from pathlib import Path

IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "env", ".mypy_cache", ".pytest_cache",
               "build", "dist", ".repopilot", ".repopilot_cache", ".tox", ".idea", ".vscode", "site-packages",
               ".eggs", ".ruff_cache", "htmlcov"}
LANGUAGES = {".py": "python", ".md": "markdown", ".rst": "text", ".txt": "text", ".toml": "config",
             ".cfg": "config", ".ini": "config", ".yaml": "config", ".yml": "config", ".json": "config",
             ".java": "java", ".go": "go", ".rs": "rust",
             **{ext: "javascript" for ext in (".js", ".mjs", ".cjs", ".jsx")},
             **{ext: "typescript" for ext in (".ts", ".mts", ".cts", ".tsx")},
             ".c": "c", ".h": "c", ".sh": "shell", ".cmake": "config",
             **{ext: "cpp" for ext in (".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp",
                                       ".inl", ".tpp")}}
NAMES = {"Makefile": "make", "makefile": "make", "GNUmakefile": "make", "CMakeLists.txt": "config",
         "meson.build": "config"}
CODE = {"python", "c", "cpp", "javascript", "typescript"}   # languages we parse (the rest is searched as text)
MAX_BYTES = 300_000


DISPLAY = {"python": "Python", "c": "C", "cpp": "C++", "javascript": "JavaScript", "typescript": "TypeScript"}
FENCE = {"python": "python", "c": "c", "cpp": "cpp", "javascript": "javascript", "typescript": "typescript"}


def is_cfamily(lang) -> bool:
    return lang in ("c", "cpp")


def is_jsfamily(lang) -> bool:
    return lang in ("javascript", "typescript")


def treesitter_module(lang):
    """The tree-sitter module (cfamily or jsfamily) that parses this language, or None."""
    if is_cfamily(lang):
        from . import cfamily
        return cfamily
    if is_jsfamily(lang):
        from . import jsfamily
        return jsfamily
    return None


def main_language(paths) -> str:
    """Display name of the main language among these files: Python, C, C++ (C and C++ mixed -> C++),
    JavaScript or TypeScript (mixed -> whichever has more files). Ties go to Python."""
    counts = Counter(language(p) for p in paths)
    families = {"Python": counts["python"], "C": counts["c"] + counts["cpp"],
                "JavaScript": counts["javascript"] + counts["typescript"]}
    best = max(families, key=lambda k: (families[k], k == "Python"))
    if best == "C":
        return "C++" if counts["cpp"] else "C"
    if best == "JavaScript":
        return "TypeScript" if counts["typescript"] > counts["javascript"] else "JavaScript"
    return "Python"


def iter_files(root):
    """Relative paths (with forward slashes) of readable source files, sorted."""
    root = Path(root)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.endswith(".egg-info"))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if name.endswith((".min.js", ".min.mjs", ".bundle.js")):
                continue                                  # generated, not source
            if (p.suffix.lower() in LANGUAGES or name in NAMES) and p.stat().st_size <= MAX_BYTES:
                out.append(p.relative_to(root).as_posix())
    return out


def language(path) -> str:
    p = Path(path)
    return NAMES.get(p.name) or LANGUAGES.get(p.suffix.lower(), "text")


def read_text(path) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")
