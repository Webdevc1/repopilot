"""Which files in a repository are worth reading."""
import os
from pathlib import Path

IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "env", ".mypy_cache", ".pytest_cache",
               "build", "dist", ".repopilot", ".repopilot_cache", ".tox", ".idea", ".vscode", "site-packages",
               ".eggs", ".ruff_cache", "htmlcov"}
LANGUAGES = {".py": "python", ".md": "markdown", ".rst": "text", ".txt": "text", ".toml": "config",
             ".cfg": "config", ".ini": "config", ".yaml": "config", ".yml": "config", ".json": "config",
             ".js": "javascript", ".ts": "typescript", ".java": "java", ".go": "go", ".rs": "rust",
             ".c": "c", ".h": "c", ".cpp": "cpp", ".sh": "shell"}
MAX_BYTES = 300_000


def iter_files(root):
    """Relative paths (with forward slashes) of readable source files, sorted."""
    root = Path(root)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.endswith(".egg-info"))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix.lower() in LANGUAGES and p.stat().st_size <= MAX_BYTES:
                out.append(p.relative_to(root).as_posix())
    return out


def language(path) -> str:
    return LANGUAGES.get(Path(path).suffix.lower(), "text")


def read_text(path) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")
